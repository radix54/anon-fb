//go:build e2e

package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	protocol "github.com/radix54/anon-fb-protocol"
)

// viewerPath is the public API's route to every round.
const viewerPath = "/api/viewer/v1/rounds"

// SQLSTATE codes of the refusals below.
const (
	invalidAuthorization  = "28000" // no line of pg_hba.conf matches
	readOnlyTransaction   = "25006" // a write on a standby
	insufficientPrivilege = "42501" // no grant
)

// TestPublicDatabase connects to the published port 5432 as a visitor does,
// with the certificate the viewer site hands out (FR7): viewer reads the public
// views and tables without a password, and can neither write nor see a secret.
// Any other role, and a connection without TLS 1.3, is refused.
func TestPublicDatabase(t *testing.T) {
	ctx := context.Background()
	conn, err := pgx.ConnectConfig(ctx, visitor(t))
	if err != nil {
		t.Fatalf("a visitor cannot connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	for _, table := range []string{"rounds.public_rounds", "rounds.public_roster", "submissions.staging", "submissions.published_feedback"} {
		if _, err := conn.Exec(ctx, "SELECT * FROM "+table+" LIMIT 1"); err != nil {
			t.Errorf("a visitor cannot read %s: %v", table, err)
		}
	}
	for sql, codes := range map[string][]string{
		"INSERT INTO submissions.staging (rid) SELECT NULL::uuid WHERE false": {readOnlyTransaction, insufficientPrivilege},
		"CREATE TABLE public.probe (a int)":                                   {readOnlyTransaction, insufficientPrivilege},
		"SELECT lo_create(0)":                                                 {readOnlyTransaction},
		"ALTER ROLE viewer PASSWORD 'mine'":                                   {readOnlyTransaction},
		"SELECT * FROM rounds.rounds":                                         {insufficientPrivilege}, // who created a round
		"SELECT * FROM submissions.round_keys":                                {insufficientPrivilege},
		"SELECT * FROM enrollment.participant_keys":                           {insufficientPrivilege},
		"SELECT * FROM enrollment.public_keys":                                {insufficientPrivilege}, // whose key is whose
		"SELECT * FROM pg_stat_activity":                                      {insufficientPrivilege}, // the other visitors
		"SELECT pg_terminate_backend(0)":                                      {insufficientPrivilege},
	} {
		if _, err := conn.Exec(ctx, sql); !slices.Contains(codes, codeOf(err)) {
			t.Errorf("a visitor runs %s: got %v, want a refusal", sql, err)
		}
	}

	refused := map[string]func(*pgx.ConnConfig){
		"without TLS": func(c *pgx.ConnConfig) { c.TLSConfig = nil },
	}
	for role, secret := range map[string]string{
		"postgres": "pg_admin", "replicator": "replica_db", "enroll_svc": "enroll_db", "round_svc": "round_db",
		"submit_svc": "submit_db", "tally_svc": "tally_db", "keycloak": "kc_db",
	} {
		password, err := os.ReadFile(filepath.Join(stack.root, "secrets", secret)) //nolint:gosec // the stack's own secrets
		if err != nil {
			t.Fatal(err)
		}
		refused["as "+role] = func(c *pgx.ConnConfig) { c.User, c.Password = role, string(password) }
	}
	for name, edit := range refused {
		cfg := visitor(t)
		edit(cfg)
		if conn, err := pgx.ConnectConfig(ctx, cfg); codeOf(err) != invalidAuthorization {
			if err == nil {
				_ = conn.Close(ctx)
			}
			t.Errorf("connecting %s: got %v, want a refusal", name, err)
		}
	}
	cfg := visitor(t)
	cfg.TLSConfig.MaxVersion = tls.VersionTLS12 //nolint:gosec // the version to refuse
	if conn, err := pgx.ConnectConfig(ctx, cfg); err == nil {
		_ = conn.Close(ctx)
		t.Error("the public database accepts TLS 1.2")
	}
}

// TestKeycloakDatabase checks that only Keycloak can reach its database: they
// are alone on their network, the server asks everyone for a password, other
// containers get no connection, and the servers that hold the feedback have no
// Keycloak role, database or table.
func TestKeycloakDatabase(t *testing.T) {
	id := containerID(t, "keycloak-db")
	networks := inspect(t, id, `{{range $name, $n := .NetworkSettings.Networks}}{{$name}} {{$n.IPAddress}}{{"\n"}}{{end}}`)
	if len(networks) != 1 {
		t.Fatalf("keycloak-db is on %d networks, want 1: %q", len(networks), networks)
	}
	network, ip, _ := strings.Cut(networks[0], " ")
	peers, err := docker("network", "inspect", "-f", `{{range $id, $c := .Containers}}{{$id}}{{"\n"}}{{end}}`, network)
	if err != nil {
		t.Fatal(err)
	}
	got, want := strings.Fields(peers), []string{id, containerID(t, "keycloak")}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("containers on Keycloak's network: %q, want Keycloak and its database only", got)
	}
	if ports := inspect(t, id, `{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{$p}}{{"\n"}}{{end}}{{end}}`); len(ports) != 0 {
		t.Errorf("keycloak-db publishes %q", ports)
	}
	// Neither by name nor by address, from the containers that have a
	// PostgreSQL client; postgres-public is also on a network with the outside.
	for _, from := range []string{"postgres", "postgres-public"} {
		for _, host := range []string{"keycloak-db", ip} {
			if out, err := compose("exec", "-T", from, "pg_isready", "-t", "3", "-h", host); err == nil {
				t.Errorf("%s reaches keycloak-db at %s: %s", from, host, out)
			}
		}
	}
	if out, err := compose("exec", "-T", "keycloak-db", "psql", "-w", "-U", "keycloak", "-c", "SELECT 1"); err == nil {
		t.Errorf("keycloak-db asks for no password: %s", out)
	}
	for _, server := range []string{"postgres", "postgres-public"} {
		out, err := compose("exec", "-T", server, "psql", "-U", "postgres", "-d", "apocm", "-X", "-tA", "-c",
			`SELECT (SELECT count(*) FROM pg_roles WHERE rolname ILIKE '%keycloak%')
			      + (SELECT count(*) FROM pg_database WHERE NOT datistemplate AND datname NOT IN ('postgres', 'apocm'))
			      + (SELECT count(*) FROM pg_class WHERE relname IN ('user_entity', 'credential'))`)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.TrimSpace(string(out)); n != "0" {
			t.Errorf("%s holds %s Keycloak roles, databases or tables", server, n)
		}
	}
}

// visitor is how anyone connects to the public database: as the viewer page
// says, checking the server against the certificate that the page hands out.
func visitor(t *testing.T) *pgx.ConnConfig {
	t.Helper()
	resp := send(t, stack.client, http.MethodGet, viewerSite+"/db.crt", "", nil)
	cert := readBody(t, resp)
	roots := x509.NewCertPool()
	if resp.StatusCode != http.StatusOK || !roots.AppendCertsFromPEM(cert) {
		t.Fatalf("%s/db.crt: %d, or no certificate", viewerSite, resp.StatusCode)
	}
	// The host is looked up as 127.0.0.1, as every *.localhost name is here.
	cfg, err := pgx.ParseConfig("postgres://viewer@127.0.0.1:5432/apocm?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLSConfig = &tls.Config{RootCAs: roots, ServerName: "db.localhost", MinVersion: tls.VersionTLS12}
	cfg.Fallbacks = nil
	return cfg
}

// codeOf returns the SQLSTATE of a PostgreSQL error, or nothing.
func codeOf(err error) string {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		return pgErr.Code
	}
	return ""
}

// wantCount waits until the public API shows the round in state with n items
// (NFR4), as anyone sees it without a token.
func wantCount(t *testing.T, info protocol.RoundInfo, state string, n int) {
	t.Helper()
	eventually(t, "the live count", func() error {
		var got protocol.RoundCount
		if status, raw := call(t, http.MethodGet, viewerSite+viewerPath+"/"+info.RoundID+"/count", "", nil, &got); status != http.StatusOK {
			return fmt.Errorf("%d %s", status, raw)
		}
		if got.State != state || got.Count != n {
			return fmt.Errorf("got %d items, %s; want %d, %s", got.Count, got.State, n, state)
		}
		return nil
	})
}

// containerID returns the full ID of a service's container.
func containerID(t *testing.T, service string) string {
	t.Helper()
	out, err := compose("ps", "-q", "--no-trunc", service)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// inspect returns the lines that a docker inspect template prints for id.
func inspect(t *testing.T, id, format string) []string {
	t.Helper()
	out, err := docker("inspect", "-f", format, id)
	if err != nil {
		t.Fatal(err)
	}
	if out = strings.TrimSpace(out); out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}
