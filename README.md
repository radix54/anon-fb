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
| `Caddyfile` | TLS 1.3 with the X25519MLKEM768 key exchange only (D20), routes, security headers, the submit body limit, no access log and an error log without IPs, headers or times (SR9) |
| `postgres/init.sh` | Run once by `migrate-init`: roles, schemas (enrollment, rounds, and submissions owned by tally_svc), Keycloak database |
| `keycloak-init` (service) | Runs once after Keycloak starts: Ed25519 signing keys only in every realm, start fails otherwise (D21) |
| `scripts/gen-secrets.sh` | Writes k_S, k_M and every password into `secrets/`: folder 0700 (owner and root only), files 0444 so the non-root containers can read their mounts |

Secrets are mounted only where used: `k_s` into enrollment, `k_m` into
submission and tally, each database password into its own service.

## Settings

`compose.yml` sets the round rules. Each may be made stricter than the
spec's defaults (D16), never weaker: a service refuses to start below a
floor, and its message names the setting to change.

| Setting | Default | Bounds | Read by |
| --- | --- | --- | --- |
| `T` (anchor `x-threshold`) | 3 | at least 3 | round, tally |
| `R_MIN` | 10 | at least 10 and at least `T` | round |
| `R_MAX` | 1000 | from `R_MIN` to 5000; must fit `SUBMIT_MAX_BYTES` | round |
| `SUBMIT_MAX_BYTES` (anchor `x-submit-max-bytes`) | 64000 | from 5443 to 218351 | Caddy, submission, round |
| `MIN_ROUND_SPAN` | 24h | at least 24h | round |
| `RETENTION_DAYS` | 90 | from 1 to 90 | tally |

The Participant app also compiles in R_MIN = 10, so a lower server value
would not help anyway.

**Raising `R_MAX`.** A submission over a ring of n members is
19 + 4·⌈3683/3⌉ + 4·⌈32(n+2)/3⌉ bytes (`protocol.SubmitRequestSize`). The
default 64000 bytes fits rings of up to 1382 members. To allow larger rings,
first raise `x-submit-max-bytes` to at least the size at the new `R_MAX`
(for example 218351 for 5000 members), then raise `R_MAX`. The anchor feeds
Caddy's `max_size`, submission-service's limit and round-service's check, so
the three cannot disagree; round-service refuses to start if the new `R_MAX`
does not fit.

## Logs

No container writes a line per submission: Caddy keeps no access log, and
submission-service logs only its start. Caddy's error log, kept for
debugging, has no IP, port, header or time of its own (SR9). Docker's log
driver still stamps every line it stores with the time it was written. Those
stamps fall only on failed requests and on the services' own events, such as
a round opening or closing, never on a successful submission, so they are
left on. Anyone who can read `docker compose logs` sees them.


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
- connect as each database role and check what it may and may not do;
- check that a service refuses settings below the security floors;
- check that no service depends on the packages that open an item or read a
  key file (SR4).

```sh
make integration  # needs Docker and a free 127.0.0.1:5432; about 15 seconds
```

The services connect to port 5432 because they have no port setting. They are
built from the working copies through `go.work`, which `make integration`
writes first. They run with the spec's defaults, which are also the floors
(12 members, R_MIN = 10, MIN_ROUND_SPAN = 24h), so rounds are created to last
a day. The tests end a round early by moving its `closes_at` to now in the
database, as the postgres superuser, and restart tally-worker to open or close
a round at once instead of at its next minute. One more test starts round,
submission and tally with a setting below its floor and checks that each
stops at once.

## End-to-end tests

`integration/e2e/` tests the compose stack from outside, as the two clients
use it: through Caddy's TLS, Keycloak's login (PKCE) and the public routes,
with the realm's twelve development Participants and t = 3. The tests:

- run a round that is published and one that is discarded, and try the
  attacks of the security requirements while each is open: a forged
  signature, a ring with an outsider in it, a flipped bit in the signature,
  the ciphertext or the header, a replay, an oversized body, a key file sent
  as pk_E, and a submission after the close (SR2 to SR5, SR8);
- check that the staged rows hold no item in the clear and that a closed
  round keeps no k_eph and no staged rows (SR9);
- check TLS 1.3 with X25519MLKEM768 on all three sites, and that a TLS 1.2 or
  classical-only client gets no connection (SR8);
- check the tokens: EdDSA, audience `apocm-api`, the realm role; and refuse an
  ID token, a flipped bit, `alg: none`, a foreign key and a wrong role (SR6,
  SR7);
- fetch both clients' pages, scripts and WebAssembly modules, and check their
  types and the security headers;
- run one round through the real pages in headless Chromium: the Evaluator
  creates it and saves its key file, three Participants send from their own
  browsers, and the Evaluator reads the result with the key file. The
  submissions must carry no Authorization header and no cookie (SR1), and no
  page may log an error;
- after the run, check the containers' logs: submission-service logs nothing
  but its start, Caddy logs no submission and no request time, and nothing
  logs a user name, a client address or the tests' User-Agent (SR9).

```sh
docker compose up -d --build
make e2e  # needs Chromium (set CHROMIUM if it is not on PATH); about a minute
```

The stack must have no round scheduled or open: the tests create their own,
and end any they leave open if they fail. As the integration tests do, they
end a round early by moving its times in the database, as the postgres
superuser, and restart tally-worker. Chromium trusts Caddy's certificates by
the hash of their public keys, read from Caddy's local root at the start.

Docker's log driver stamps every container line with the time it was written,
outside the containers (see "Logs"). The tests cannot see that stamp, so they
do not check it.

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
