package integration

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SQLSTATE codes of the refusals below.
const (
	invalidAuthorization = "28000" // no line of pg_hba.conf matches
	readOnlyTransaction  = "25006" // a write on a standby
)

// TestPublicReplicaConnections checks who may connect to the public replica:
// only viewer, only to apocm and only over TLS 1.3. Every service role has its
// right password, so the refusals come from the replica's pg_hba.conf.
func TestPublicReplicaConnections(t *testing.T) {
	public := func(edit func(*pgx.ConnConfig)) error {
		cfg, err := pgx.ParseConfig(sys.publicURL())
		if err != nil {
			t.Fatal(err)
		}
		edit(cfg)
		return tryConnect(cfg)
	}
	if err := public(func(*pgx.ConnConfig) {}); err != nil {
		t.Fatalf("viewer cannot connect: %v", err)
	}

	refused := map[string]func(*pgx.ConnConfig){
		"viewer without TLS":        func(c *pgx.ConnConfig) { c.TLSConfig = nil },
		"viewer to postgres":        func(c *pgx.ConnConfig) { c.Database = "postgres" },
		"viewer as a replica":       func(c *pgx.ConnConfig) { c.RuntimeParams["replication"] = "true" },
		"postgres, the superuser":   func(c *pgx.ConnConfig) { c.User, c.Password = "postgres", sys.password("pg_admin") },
		"replicator, as a client":   func(c *pgx.ConnConfig) { c.User, c.Password = "replicator", sys.password("replica_db") },
		"a role that is not there":  func(c *pgx.ConnConfig) { c.User = "nobody" },
		"keycloak, which is absent": func(c *pgx.ConnConfig) { c.User, c.Database = "keycloak", "keycloak" },
	}
	for role, secret := range passwordOf {
		refused[role] = func(c *pgx.ConnConfig) { c.User, c.Password = role, sys.password(secret) }
	}
	for name, edit := range refused {
		if err := public(edit); !hasCode(err, invalidAuthorization) {
			t.Errorf("%s: got %v, want a refusal by pg_hba.conf", name, err)
		}
	}
	if err := public(func(c *pgx.ConnConfig) { c.TLSConfig.MaxVersion = tls.VersionTLS12 }); err == nil { //nolint:gosec // the version to refuse
		t.Error("the replica accepts TLS 1.2")
	}
}

// TestMainServerConnections checks who the main server refuses: viewer, which
// has no password, and any service role that asks for another database.
func TestMainServerConnections(t *testing.T) {
	for name, edit := range map[string]func(*pgx.ConnConfig){
		"viewer":                 func(c *pgx.ConnConfig) { c.User, c.Password = "viewer", "" },
		"round_svc to postgres":  func(c *pgx.ConnConfig) { c.Database = "postgres" },
		"round_svc as a replica": func(c *pgx.ConnConfig) { c.RuntimeParams["replication"] = "true" },
	} {
		cfg, err := serviceConfig("round_svc")
		if err != nil {
			t.Fatal(err)
		}
		edit(cfg)
		if err := tryConnect(cfg); !hasCode(err, invalidAuthorization) {
			t.Errorf("%s: got %v, want a refusal by pg_hba.conf", name, err)
		}
	}
}

// TestPublicReplicaIsReadOnly checks that the replica refuses writes whatever
// the grants say: even its superuser, which nobody can reach from outside,
// cannot write. As viewer the same statements fail too, and so does leaving
// read-only mode.
func TestPublicReplicaIsReadOnly(t *testing.T) {
	writes := []string{
		"INSERT INTO submissions.staging (rid) SELECT NULL::uuid WHERE false",
		"DELETE FROM submissions.published_feedback WHERE false",
		"CREATE TABLE public.probe (a int)",
		"CREATE TEMP TABLE probe (a int)",
		"SELECT lo_create(0)",
		"ALTER ROLE viewer PASSWORD 'mine'",
		"ALTER ROLE viewer SET statement_timeout = 1",
		"NOTIFY probe",
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, sys.publicURL())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, sql := range writes {
		if _, err := conn.Exec(ctx, sql); !hasCode(err, readOnlyTransaction) && !denied(err) {
			t.Errorf("viewer: %s: got %v, want a refusal", sql, err)
		}
		// With VERBOSITY=verbose psql prints an error's code: "ERROR:  25006: …".
		out, err := docker("exec", sys.replica, "psql", "-X", "-d", "apocm", "-v", "VERBOSITY=verbose", "-v", "ON_ERROR_STOP=1", "-c", sql)
		if err == nil || !strings.Contains(out, readOnlyTransaction) {
			t.Errorf("superuser: %s: got %s, want a read-only error", sql, out)
		}
	}
	if _, err := conn.Exec(ctx, "SET transaction_read_only = off"); err == nil {
		t.Error("viewer left read-only mode")
	}
}

// TestNoKeycloakData checks that the server which is published through the
// replica knows nothing of Keycloak, which has its own server in compose.yml:
// no role, no database, and no database but apocm that could hold its tables.
func TestNoKeycloakData(t *testing.T) {
	if n := count(t, "SELECT count(*) FROM pg_roles WHERE rolname ILIKE '%keycloak%'"); n != 0 {
		t.Error("the server has a Keycloak role")
	}
	if n := count(t, "SELECT count(*) FROM pg_database WHERE NOT datistemplate AND datname NOT IN ('postgres', 'apocm')"); n != 0 {
		t.Errorf("the server has %d databases besides apocm", n)
	}
}

// tryConnect connects with cfg, closes the connection and returns the error.
func tryConnect(cfg *pgx.ConnConfig) error {
	cfg.Fallbacks = nil // try exactly the settings of this case
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		return err
	}
	return conn.Close(context.Background())
}

// hasCode reports whether err is a PostgreSQL error with the SQLSTATE code.
func hasCode(err error, code string) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == code
}
