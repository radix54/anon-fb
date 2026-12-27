#!/bin/sh
# Run once by the migrate-init container: creates the service roles, their
# schemas and the public role. Each schema's owner then migrates it:
# enrollment-service, round-service and tally-worker. submission-service owns
# no schema, so it holds only the grants the tally-worker migration gives it.
# Keycloak has its own server: nothing of it is here.
set -eu

export PGHOST=postgres PGUSER=postgres
PGPASSWORD="$(cat /run/secrets/pg_admin)"
export PGPASSWORD

pw() { cat "/run/secrets/$1"; }

# replicator feeds the public replica. viewer is the role anyone may use there
# (FR7): it has no password, and pg_hba.conf refuses it on this server. Its
# limits are defaults that a visitor can change, except the connection limit.
psql -v ON_ERROR_STOP=1 -d postgres \
  -v enroll_pw="$(pw enroll_db)" -v round_pw="$(pw round_db)" \
  -v submit_pw="$(pw submit_db)" -v tally_pw="$(pw tally_db)" \
  -v replica_pw="$(pw replica_db)" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', r.name, r.pw)
FROM (VALUES ('enroll_svc', :'enroll_pw'), ('round_svc', :'round_pw'),
             ('submit_svc', :'submit_pw'), ('tally_svc', :'tally_pw'),
             ('replicator', :'replica_pw')) AS r(name, pw)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.name)
\gexec
SELECT 'CREATE ROLE viewer LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'viewer')
\gexec
ALTER ROLE replicator REPLICATION;
ALTER ROLE viewer CONNECTION LIMIT 50;
ALTER ROLE viewer SET statement_timeout = '30s';
ALTER ROLE viewer SET idle_in_transaction_session_timeout = '1min';

SELECT 'CREATE DATABASE apocm' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'apocm')
\gexec
SQL

psql -v ON_ERROR_STOP=1 -d apocm <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE apocm FROM PUBLIC;
GRANT CONNECT ON DATABASE apocm TO enroll_svc, round_svc, submit_svc, tally_svc, viewer;

CREATE SCHEMA IF NOT EXISTS enrollment AUTHORIZATION enroll_svc;
CREATE SCHEMA IF NOT EXISTS rounds AUTHORIZATION round_svc;
-- tally_svc owns submissions: an owner holds every right on its tables, and the
-- credential-free submission service must hold only INSERT on staging and
-- SELECT on round_keys.
CREATE SCHEMA IF NOT EXISTS submissions AUTHORIZATION tally_svc;

-- Cross-schema access; table grants come from each service's migrations.
GRANT USAGE ON SCHEMA enrollment TO round_svc;                             -- public_keys view only
GRANT USAGE ON SCHEMA rounds TO submit_svc, tally_svc, enroll_svc, viewer; -- enroll_svc: open_round view only (D5)
GRANT USAGE ON SCHEMA submissions TO submit_svc, round_svc, viewer;
-- Deliberately absent: enroll_svc on submissions; submit_svc, tally_svc and
-- viewer on enrollment.

-- PostgreSQL shows a session's address and SQL to every session of the same
-- role, and lets it end them. All visitors share viewer, so one could learn the
-- address of a Participant who looks up a receipt (SR1), or cut the others off.
REVOKE EXECUTE ON FUNCTION
    pg_stat_get_activity(integer), pg_stat_get_backend_activity(integer),
    pg_stat_get_backend_client_addr(integer), pg_stat_get_backend_client_port(integer),
    pg_cancel_backend(integer), pg_terminate_backend(integer, bigint)
FROM PUBLIC;
SQL

echo "init done"
