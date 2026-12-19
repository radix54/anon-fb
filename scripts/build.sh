#!/bin/sh
# Builds every image from the repositories cloned next to this one.
set -eu
root="$(cd "$(dirname "$0")/../.." && pwd)"
for repo in anon-fb-keycloak anon-fb-enrollment anon-fb-round anon-fb-submission \
            anon-fb-tally anon-fb-participant anon-fb-evaluator; do
  echo "== $repo"
  docker build -t "radix54/$repo:dev" "$root/$repo"
done
