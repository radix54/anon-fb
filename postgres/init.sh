#!/bin/sh
# Run once by the migrate-init container: creates the service roles, their
# schemas and the Keycloak database. Each service then migrates its own schema.
set -eu

export PGHOST=postgres PGUSER=postgres
PGPASSWORD="$(cat /run/secrets/pg_admin)"
export PGPASSWORD

pw() { cat "/run/secrets/$1"; }

psql -v ON_ERROR_STOP=1 -d postgres \
  -v enroll_pw="$(pw enroll_db)" -v round_pw="$(pw round_db)" \
  -v submit_pw="$(pw submit_db)" -v tally_pw="$(pw tally_db)" \
  -v public_pw="$(pw public_db)" -v kc_pw="$(pw kc_db)" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', r.name, r.pw)
FROM (VALUES ('enroll_svc', :'enroll_pw'), ('round_svc', :'round_pw'),
             ('submit_svc', :'submit_pw'), ('tally_svc', :'tally_pw'),
             ('public_reader', :'public_pw'), ('keycloak', :'kc_pw')) AS r(name, pw)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.name)
\gexec

SELECT 'CREATE DATABASE apocm' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'apocm')
\gexec
SELECT 'CREATE DATABASE keycloak OWNER keycloak' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'keycloak')
\gexec
SQL

psql -v ON_ERROR_STOP=1 -d apocm <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE apocm FROM PUBLIC;
GRANT CONNECT ON DATABASE apocm TO enroll_svc, round_svc, submit_svc, tally_svc, public_reader;

CREATE SCHEMA IF NOT EXISTS enrollment AUTHORIZATION enroll_svc;
CREATE SCHEMA IF NOT EXISTS rounds AUTHORIZATION round_svc;
CREATE SCHEMA IF NOT EXISTS submissions AUTHORIZATION submit_svc;

-- Cross-schema access; table grants come from each service's migrations.
GRANT USAGE ON SCHEMA enrollment TO round_svc;                         -- public_keys view only
GRANT USAGE ON SCHEMA rounds TO submit_svc, tally_svc, enroll_svc;     -- enroll_svc: open_round view only (D5)
GRANT USAGE ON SCHEMA submissions TO tally_svc, round_svc, public_reader;
-- Deliberately absent: enroll_svc on submissions; submit_svc and tally_svc on enrollment.
SQL

echo "init done"
