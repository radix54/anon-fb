package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// insufficientPrivilege is the SQLSTATE of every refusal below.
const insufficientPrivilege = "42501"

// passwordOf names each role's password secret, as compose.yml does.
var passwordOf = map[string]string{
	"enroll_svc":    "enroll_db",
	"round_svc":     "round_db",
	"submit_svc":    "submit_db",
	"tally_svc":     "tally_db",
	"public_reader": "public_db",
	"keycloak":      "kc_db",
}

// TestGrants connects as each service role, with the grants that init.sh
// and the services' migrations give, and checks what the role may and may
// not do. Every statement touches no row (WHERE false), so only the
// privilege checks run and the test can run at any point of the lifecycle.
func TestGrants(t *testing.T) {
	cases := []struct {
		role, sql string
		allowed   bool
	}{
		// enrollment-service: its own keys, and only whether a round is open (D5).
		{"enroll_svc", "SELECT 1 FROM enrollment.participant_keys WHERE false", true},
		{"enroll_svc", "SELECT 1 FROM rounds.open_round WHERE false", true},
		{"enroll_svc", "SELECT 1 FROM rounds.rounds WHERE false", false},
		{"enroll_svc", "SELECT 1 FROM submissions.published_feedback WHERE false", false},

		// round-service: public keys, never the wrapped secrets; published items only.
		{"round_svc", "SELECT 1 FROM enrollment.public_keys WHERE false", true},
		{"round_svc", "SELECT 1 FROM enrollment.participant_keys WHERE false", false},
		{"round_svc", "SELECT 1 FROM submissions.published_feedback WHERE false", true},
		{"round_svc", "INSERT INTO submissions.published_feedback (rid) SELECT NULL::uuid WHERE false", false},
		{"round_svc", "SELECT 1 FROM submissions.staging WHERE false", false},
		{"round_svc", "SELECT 1 FROM submissions.round_keys WHERE false", false},

		// submission-service: reads rounds and round keys, only inserts into staging.
		{"submit_svc", "SELECT 1 FROM rounds.rounds WHERE false", true},
		{"submit_svc", "SELECT 1 FROM submissions.round_keys WHERE false", true},
		{"submit_svc", "INSERT INTO submissions.staging (rid) SELECT NULL::uuid WHERE false", true},
		{"submit_svc", "SELECT 1 FROM submissions.staging WHERE false", false},
		{"submit_svc", "UPDATE submissions.staging SET blob = blob WHERE false", false},
		{"submit_svc", "DELETE FROM submissions.staging WHERE false", false},
		{"submit_svc", "INSERT INTO submissions.round_keys (rid) SELECT NULL::uuid WHERE false", false},
		{"submit_svc", "SELECT 1 FROM submissions.published_feedback WHERE false", false},
		{"submit_svc", "UPDATE rounds.rounds SET state = state WHERE false", false},
		{"submit_svc", "SELECT 1 FROM enrollment.public_keys WHERE false", false},
		{"submit_svc", "CREATE TABLE public.probe (a int)", false},

		// tally-worker: owns submissions, moves a round's state and retention only.
		{"tally_svc", "DELETE FROM submissions.staging WHERE false", true},
		{"tally_svc", "UPDATE rounds.rounds SET state = state, retention_until = retention_until WHERE false", true},
		{"tally_svc", "UPDATE rounds.rounds SET ring = ring WHERE false", false},
		{"tally_svc", "DELETE FROM rounds.rounds WHERE false", false},
		{"tally_svc", "SELECT 1 FROM enrollment.public_keys WHERE false", false},

		// public_reader: the bulletin board (D14), nothing else.
		{"public_reader", "SELECT 1 FROM submissions.published_feedback WHERE false", true},
		{"public_reader", "SELECT 1 FROM submissions.staging WHERE false", true},
		{"public_reader", "SELECT 1 FROM submissions.round_keys WHERE false", false},
		{"public_reader", "SELECT 1 FROM rounds.rounds WHERE false", false},
		{"public_reader", "SELECT 1 FROM enrollment.public_keys WHERE false", false},
	}
	conns := map[string]*pgx.Conn{}
	for _, c := range cases {
		conn, ok := conns[c.role]
		if !ok {
			var err error
			if conn, err = connect(c.role); err != nil {
				t.Fatalf("connect as %s: %v", c.role, err)
			}
			t.Cleanup(func() { _ = conn.Close(context.Background()) })
			conns[c.role] = conn
		}
		_, err := conn.Exec(context.Background(), c.sql)
		switch {
		case c.allowed && err != nil:
			t.Errorf("%s: %s: %v", c.role, c.sql, err)
		case !c.allowed && !denied(err):
			t.Errorf("%s: %s: got %v, want a refusal", c.role, c.sql, err)
		}
	}
}

// TestKeycloakCannotConnect checks that Keycloak's role, which has its own
// database, cannot connect to apocm.
func TestKeycloakCannotConnect(t *testing.T) {
	conn, err := connect("keycloak")
	if err == nil {
		_ = conn.Close(context.Background())
	}
	if !denied(err) {
		t.Fatalf("keycloak connected to apocm: %v", err)
	}
}

// connect opens a connection to apocm as role, with the password from its
// secret file.
func connect(role string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig("postgres://" + role + "@127.0.0.1:" + postgresPort + "/apocm?sslmode=disable")
	if err != nil {
		return nil, err
	}
	cfg.Password = sys.password(passwordOf[role])
	return pgx.ConnectConfig(context.Background(), cfg)
}

// denied reports whether err is PostgreSQL's insufficient_privilege.
func denied(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == insufficientPrivilege
}
