[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb

Docker Compose deployment of the whole system: edge Caddy, Keycloak, Postgres, four services and two web apps.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D27) refer to it.


## Run locally

```sh
git submodule update --init   # fetch every repository (services, libraries, template)
./scripts/gen-secrets.sh      # random keys and passwords into secrets/
docker compose up -d --build  # build every image from its submodule and start
```

Then open `https://participant.localhost` and `https://evaluator.localhost`.
Caddy issues local certificates from its internal CA; trust it once with
`docker compose exec caddy caddy trust` or accept the browser warning.

## Contents

| Path | Contents |
| --- | --- |
| `compose.yml` | 11 containers on 3 networks; only Caddy publishes a port |
| `Caddyfile` | TLS 1.3 with the X25519MLKEM768 key exchange only (D20), routes, security headers |
| `postgres/init.sh` | Run once by `migrate-init`: roles, schemas (enrollment, rounds, and submissions owned by tally_svc), Keycloak database |
| `keycloak-init` (service) | Runs once after Keycloak starts: Ed25519 signing keys only in every realm, start fails otherwise (D21) |
| `scripts/gen-secrets.sh` | Writes k_S, k_M and every password into `secrets/`: folder 0700 (owner and root only), files 0444 so the non-root containers can read their mounts |

Secrets are mounted only where used: `k_s` into enrollment, `k_m` into
submission and tally, each database password into its own service.


## Development

```sh
make init        # once per clone: install Go tools, enable the commit-msg hook
make vet test    # vet and run the tests
make lint        # golangci-lint
make shellcheck  # ShellCheck (native if installed, else Docker)
make fuzz        # run every fuzz target for FUZZTIME (default 30s)
make work        # write go.work: every Go module here builds against its siblings
make integration # whole rounds through the four services (see below)
```

## Integration tests

`integration/` is a Go module whose tests run the four services as processes
against PostgreSQL 17 in Docker, set up by `postgres/init.sh` as
`migrate-init` does. A stand-in for Keycloak serves an Ed25519 key and signs
EdDSA tokens. The tests:

- run a round that reaches t and is published, and one that does not and is
  discarded, with the Evaluator verifying and decrypting every item;
- check what each step leaves in the database: a closed round keeps no k_eph
  and no staged rows, staged rows have no time column and only UUIDv4 IDs, and
  retention empties rings and keys and deletes published items;
- check that submission-service logs nothing but its start, and that no
  service logs an identity;
- connect as each database role and check what it may and may not do.

```sh
make integration  # needs Docker and a free 127.0.0.1:5432; about 30 seconds
```

The services connect to port 5432 because they have no port setting. They are
built from the working copies through `go.work`, which `make integration`
writes first. Rounds last eight seconds, not days: the tests set
`MIN_ROUND_SPAN=3s` and `R_MIN=3`, and restart tally-worker to open or close a
round at once instead of at its next minute.

## Private modules

The libraries (crypto-lrs, crypto-envelope, authkit, anon-fb-protocol) are
private Go modules, so Go must fetch `github.com/radix54/*` with git instead of
the public proxy and checksum database. Once per machine:

```sh
go env -w GOPRIVATE='github.com/radix54/*'
git config --global url."git@github.com:radix54/".insteadOf "https://github.com/radix54/"
```

The second line makes git use your SSH key for these repositories. In this
folder, a `go.work` file (never committed) can list the Go submodules, so that
`go` uses their working copies instead of fetching them.

Image builds use a token instead: a GitHub token with read-only access to the
library repositories, taken from `GO_MODULES_TOKEN` and handed to
`go mod download` as a BuildKit secret, so it never reaches an image layer.
Keep it in a file only you can read and build with:

```sh
GO_MODULES_TOKEN="$(cat ~/.config/anon-fb/go_modules_token)" docker compose up -d --build
```

CI does the same with the repository secret `GO_MODULES_TOKEN`.

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
