package integration

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// insufficientPrivilege is the SQLSTATE of every refusal below.
const insufficientPrivilege = "42501"

// passwordOf names each service role's password secret, as compose.yml does.
var passwordOf = map[string]string{
	"enroll_svc": "enroll_db",
	"round_svc":  "round_db",
	"submit_svc": "submit_db",
	"tally_svc":  "tally_db",
}

// TestGrants connects as each role, with the grants that init.sh and the
// services' migrations give, and checks what the role may and may not do. The
// statements touch no row (WHERE false), so only the privilege checks run and
// the test can run at any point of the lifecycle. viewer is checked on the main
// server, where nothing but its grants stops a write.
func TestGrants(t *testing.T) {
	cases := []struct {
		role, sql string
		allowed   bool
	}{
		// enrollment-service: its own tables, and only whether a round is open.
		{"enroll_svc", "SELECT 1 FROM enrollment.participant_keys WHERE false", true},
		{"enroll_svc", "INSERT INTO enrollment.removed (sub) SELECT NULL WHERE false", true},
		{"enroll_svc", "SELECT 1 FROM rounds.open_round WHERE false", true},
		{"enroll_svc", "SELECT 1 FROM rounds.rounds WHERE false", false},
		{"enroll_svc", "SELECT 1 FROM submissions.published_feedback WHERE false", false},

		// round-service: public keys, never a user id or a wrapped secret;
		// published items only.
		{"round_svc", "SELECT 1 FROM enrollment.public_keys WHERE false", true},
		{"round_svc", "SELECT 1 FROM enrollment.participant_keys WHERE false", false},
		{"round_svc", "SELECT 1 FROM enrollment.removed WHERE false", false},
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

		// tally-worker: owns submissions, reads the public keys, and changes only
		// a round's ring, state and retention.
		{"tally_svc", "DELETE FROM submissions.staging WHERE false", true},
		{"tally_svc", "UPDATE rounds.rounds SET ring = ring, state = state, retention_until = retention_until WHERE false", true},
		{"tally_svc", "UPDATE rounds.rounds SET t = t WHERE false", false},
		{"tally_svc", "UPDATE rounds.rounds SET pk_e = pk_e WHERE false", false},
		{"tally_svc", "DELETE FROM rounds.rounds WHERE false", false},
		{"tally_svc", "SELECT 1 FROM enrollment.public_keys WHERE false", true},
		{"tally_svc", "SELECT 1 FROM enrollment.participant_keys WHERE false", false},
		{"tally_svc", "SELECT 1 FROM enrollment.removed WHERE false", false},

		// viewer: the public views and tables (FR7), to read only. Not the
		// Evaluator of a round, a user id or a key, wrapped or not.
		{"viewer", "SELECT 1 FROM rounds.public_rounds WHERE false", true},
		{"viewer", "SELECT 1 FROM rounds.public_roster WHERE false", true},
		{"viewer", "SELECT 1 FROM submissions.published_feedback WHERE false", true},
		{"viewer", "SELECT 1 FROM submissions.staging WHERE false", true},
		{"viewer", "SELECT 1 FROM submissions.round_keys WHERE false", false},
		{"viewer", "SELECT 1 FROM rounds.rounds WHERE false", false},
		{"viewer", "SELECT 1 FROM enrollment.public_keys WHERE false", false},
		{"viewer", "SELECT 1 FROM enrollment.participant_keys WHERE false", false},
		{"viewer", "INSERT INTO submissions.staging (rid) SELECT NULL::uuid WHERE false", false},
		{"viewer", "UPDATE submissions.published_feedback SET receipt = receipt WHERE false", false},
		{"viewer", "DELETE FROM submissions.staging WHERE false", false},
		{"viewer", "CREATE TABLE public.probe (a int)", false},
		{"viewer", "CREATE TEMP TABLE probe (a int)", false},

		// Nor the other visitors: their addresses, their SQL, their sessions.
		{"viewer", "SELECT client_addr, query FROM pg_stat_activity", false},
		{"viewer", "SELECT pg_stat_get_backend_activity(1)", false},
		{"viewer", "SELECT pg_stat_get_backend_client_addr(1)", false},
		{"viewer", "SELECT pg_cancel_backend(0)", false},
		{"viewer", "SELECT pg_terminate_backend(0)", false},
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
	// The one view that two other services may read says nothing about whose key
	// is whose.
	if n := count(t, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'enrollment' AND table_name = 'public_keys' AND column_name <> 'pk'`); n != 0 {
		t.Errorf("enrollment.public_keys shows %d columns besides pk", n)
	}
}

// connect opens a connection to apocm on the main server as role. viewer may
// not connect there, so the superuser does and takes on its rights.
func connect(role string) (*pgx.Conn, error) {
	ctx := context.Background()
	if role != "viewer" {
		cfg, err := serviceConfig(role)
		if err != nil {
			return nil, err
		}
		return pgx.ConnectConfig(ctx, cfg)
	}
	conn, err := pgx.Connect(ctx, sys.adminURL("apocm"))
	if err != nil {
		return nil, err
	}
	_, err = conn.Exec(ctx, "SET ROLE viewer")
	return conn, err
}

// serviceConfig is how a service role connects to apocm, with the password
// from its secret file.
func serviceConfig(role string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig("postgres://" + role + "@" + mainHost + ":" + postgresPort + "/apocm?sslmode=disable")
	if err != nil {
		return nil, err
	}
	cfg.Password = sys.password(passwordOf[role])
	return cfg, nil
}

// denied reports whether err is PostgreSQL's insufficient_privilege.
func denied(err error) bool { return hasCode(err, insufficientPrivilege) }
