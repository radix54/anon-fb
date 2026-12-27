#!/bin/sh
# Starts the public database (FR7): a hot standby that copies the main server
# as it changes. A standby refuses every write, whatever the role, so nothing a
# visitor does here can change the data. Runs as the image's postgres user.
set -eu

# A fresh copy at each start: a replica holds nothing of its own to keep, and
# it can never be stuck behind changes the main server no longer has. If the
# main server is not ready this fails, and Compose starts it again.
find "$PGDATA" -mindepth 1 -delete
chmod 700 "$PGDATA"
PGPASSWORD="$(cat /run/secrets/replica_db)" \
  pg_basebackup -h postgres -U replicator -D "$PGDATA" -R -X stream -c fast

# PostgreSQL wants to own its TLS key, and nobody else to read it.
tls=/var/run/postgresql/tls
mkdir -p "$tls"
install -m 0600 /run/secrets/db_tls_key "$tls/key"
install -m 0644 /run/secrets/db_tls_crt "$tls/crt"

# The last settings limit what one visitor can do to the others: a query that
# holds back the copy is cancelled after a second (NFR4), its temporary files
# are bounded, and its failed SQL is not logged.
exec postgres \
  -c hba_file=/etc/postgresql/pg_hba.conf \
  -c ssl=on -c ssl_min_protocol_version=TLSv1.3 \
  -c ssl_cert_file="$tls/crt" -c ssl_key_file="$tls/key" \
  -c max_standby_streaming_delay=1s \
  -c temp_file_limit=64MB \
  -c log_min_messages=log
