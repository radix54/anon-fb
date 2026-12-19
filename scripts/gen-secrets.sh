#!/bin/sh
# Writes fresh random keys and passwords into secrets/. Existing files are kept.
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets
# Only the owner and root can enter the folder on the host.
chmod 700 secrets

key() { [ -f "secrets/$1" ] || head -c 32 /dev/urandom > "secrets/$1"; }
password() { [ -f "secrets/$1" ] || head -c 24 /dev/urandom | base64 | tr -d '\n/+=' > "secrets/$1"; }

key k_s   # wraps x_i; enrollment only
key k_m   # wraps k_eph; submission and tally
for p in pg_admin enroll_db round_db submit_db tally_db public_db kc_db kc_admin; do
  password "$p"
done

# Compose mounts each file into its container with these host permissions, and
# the containers read them as non-root users (65532, 999, 1000), so the files
# themselves must be readable by all; the 0700 folder keeps other host users out.
chmod 0444 secrets/*
echo "secrets ready in $(pwd)/secrets"
