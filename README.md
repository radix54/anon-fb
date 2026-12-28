[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb

Docker Compose deployment of the whole system: edge Caddy, Keycloak, Postgres with a public read-only copy, five services and two web apps.

Part of the anonymous feedback system (anon-fb).

## Run locally

```sh
git submodule update --init   # fetch every repository (services, libraries, template)
./scripts/gen-secrets.sh      # random keys, passwords and a certificate into secrets/
docker compose up -d --build  # build every image from its submodule and start
```

Then open `https://participant.localhost` and `https://evaluator.localhost`, or
`https://viewer.localhost`, which needs no account. Ports 443 and 5432 must be
free. There are no accounts yet: see "Employees", or "Test users" to try things
out.

Caddy issues the certificates of the sites from a certificate authority of its
own. Save that authority's certificate, then import it into your browser, or
accept the browser's warning:

```sh
docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > caddy-root.crt
```

A stack made before the public database existed must start over, because its
database holds Keycloak's data and lacks the new roles. This deletes every
round, enrollment and Keycloak user in it:

```sh
docker compose down -v && ./scripts/gen-secrets.sh && docker compose up -d --build
```

A newer stack keeps its data. If it still has the old development users
(`participant01` to `participant12` and `evaluator01`), remove them as described
below: their password was published in this project.

## Employees

An administrator adds and removes people with one command, while the stack runs:

```sh
docker compose run --rm employees add participant anna bruno
docker compose run --rm employees add evaluator carla
docker compose run --rm employees remove anna
docker compose run --rm employees list
```

- `add` creates the accounts and prints a random first password for each person,
  who must change it at the first sign-in. A Participant then enrolls on the
  Participant page and takes part in every round that opens later.
- `remove` deletes the signing key and the account together. From then on the
  person can neither sign in nor be in a ring, even with a copy of the key.
- Both refuse while a round is open, because who may take part cannot change
  during a round (A1).

Before you remove an Evaluator, let them read their results: nobody else can.

Always remove people this way. Deleting an account in Keycloak's own console
leaves its signing key in every later round.

A Participant can also leave by themselves, on the Participant page. That deletes
the key and keeps the account, so they can enroll again.

### Test users

```sh
make test-users N=50    # test-001 to test-050, enrolled, and test-evaluator
make remove-test-users  # removes them all
```

They share one random password, which the command prints and keeps in
`secrets/test_users`. Calling it again with a larger `N` adds only the missing
ones. It needs Go, and the stack running without an open round.

## Rounds

- **The ring is fixed when the round opens**: everyone enrolled at that moment is
  in it. If they are fewer than `R_MIN` or more than `R_MAX`, the round is
  discarded.
- **A round keeps its rules.** t and the ring's bounds are stored with the round
  when it is created, and anyone can read its t. A changed setting is for new
  rounds only.
- **A round lasts at least 24 hours and at most 90 days**, and nobody can cancel
  it. So check the dates before you create one.
- **After the retention period the whole round is deleted**: its items, its ring,
  its times and who created it (NFR2).

## Public access

Anyone may read the feedback database and follow each round live (FR7, NFR4),
with no account, in two ways:

- the page `https://viewer.localhost`: every round with its parameters, its
  roster, its stored records and the live count of its items;
- PostgreSQL itself, on port 5432, as the user `viewer`, without a password:

```sh
curl --cacert caddy-root.crt -O https://viewer.localhost/db.crt   # the server's certificate
psql "host=db.localhost dbname=apocm user=viewer sslmode=verify-full sslrootcert=db.crt"
```

`caddy-root.crt` comes from "Run locally". If `db.localhost` does not resolve, add `hostaddr=127.0.0.1` to the connection
string. The public views and tables are:

| Name | Contents |
| --- | --- |
| `rounds.public_rounds` | Each round's times, state, t, pk_E, ring and retention, without its Evaluator |
| `rounds.public_roster` | One row per ring member: a position and a public key, never a user |
| `submissions.staging` | The items of an open round, encrypted under k_eph |
| `submissions.published_feedback` | The items of a published round, encrypted for the Evaluator |

**The count.** While a round is open the count is every well-formed item, valid
or not. Signatures are checked when the round closes: tally-worker drops the
invalid items, and only the valid ones are published and count toward t.

**Read-only.** Port 5432 is not the main server but `postgres-public`, a hot
standby that copies it as it changes, usually within milliseconds. A standby
refuses every write, whatever the role. Its `pg_hba.conf` admits only `viewer`,
only over TLS 1.3, and the role's grants cover only the names above. Its key
exchange is not post-quantum, unlike Caddy's: PostgreSQL 17 has no such option,
and what it sends is public anyway.

**Visitors do not see each other.** They share one role, and PostgreSQL shows a
session's address and SQL to every session of the same role. `init.sh` revokes
the functions behind that, so nobody learns the address of a Participant who
looks up a receipt (SR1), and nobody can end another visitor's session.

**Keycloak's data is not here.** Keycloak has its own server, `keycloak-db`, on
a network with nothing else on it. Neither the main server nor its public copy
holds any of its data.

## Contents

| Path | Contents |
| --- | --- |
| `compose.yml` | 14 containers on 6 networks (below), and the `employees` command; only Caddy and `postgres-public` publish a port |
| `Caddyfile` | TLS 1.3 with the X25519MLKEM768 key exchange only, no HTTP/3 because its 0-RTT data can be replayed (SR8), routes, security headers, the submit body limit, no access log and an error log without IPs, headers or times (SR9) |
| `postgres/init.sh` | Run once by `migrate-init`: roles, schemas (enrollment, rounds, and submissions owned by tally_svc), what `viewer` may not see |
| `postgres/pg_hba.conf` | Who may connect to the main server: each service role to `apocm` only, never `viewer` |
| `postgres/public/` | The public copy: `start.sh` takes a fresh copy at each start and follows the main server; `pg_hba.conf` admits only `viewer`, over TLS |
| `keycloak-init` (service) | Runs once after Keycloak starts: Ed25519 signing keys only in every realm, start fails otherwise |
| `scripts/gen-secrets.sh` | Writes k_S, k_M, every password and the public database's TLS key and certificate into `secrets/`: folder 0700 (owner and root only), files 0444 so the non-root containers can read their mounts. Needs `openssl` |
| `integration/` | The integration and end-to-end tests, and the command behind `make test-users` |

Secrets are mounted only where used: `k_s` into enrollment, `k_m` into
submission and tally, each database password into its own service. `viewer` gets
none: it mounts only the public database's certificate. `employees` gets
enrollment's database password and Keycloak's admin password, but not `k_s`: it
can delete signing keys and open none.

| Network | Containers | Reaches the outside |
| --- | --- | --- |
| `edge` | caddy | yes, port 443 |
| `app` | caddy, both web apps, keycloak, keycloak-init, enrollment, employees, round, submission, viewer | no |
| `db` | postgres, migrate-init, enrollment, employees, round, submission, tally, postgres-public | no |
| `keycloak_db` | keycloak, keycloak-db | no |
| `viewer` | viewer, postgres-public | no |
| `public` | postgres-public | yes, port 5432 |

## Settings

`compose.yml` sets these. Each may be made stricter than its default, never
weaker: a service refuses to start below a floor, and its message names the
setting to change. The first four apply to rounds created afterwards.

| Setting | Default | Bounds | Read by |
| --- | --- | --- | --- |
| `T` | 3 | at least 3 | round |
| `R_MIN` | 10 | at least 10 and at least `T` | round |
| `R_MAX` | 1000 | from `R_MIN` to 5000; must fit `SUBMIT_MAX_BYTES` | round |
| `MIN_ROUND_SPAN` | 24h | from 24h to 2160h (90 days) | round |
| `SUBMIT_MAX_BYTES` (anchor `x-submit-max-bytes`) | 64000 | from 5443 to 218351 | Caddy, submission, round |
| `RETENTION_DAYS` | 90 | from 1 to 90 | tally |

The Participant app also compiles in R_MIN = 10, so a lower server value
would not help anyway.

**Raising `R_MAX`.** `R_MAX` is the most Participants a round may have. It has a
limit because a ring signature holds one number of 32 bytes per member of the
ring, so every submission grows with the ring. For a ring of n members the
request is

> 19 + 4·⌈3683/3⌉ + 4·⌈32(n+2)/3⌉ bytes

- 19 bytes are the JSON around the two values, `{"c":"","sigma":""}`.
- 3683 bytes are the envelope c, always the same size. Base64 turns every 3 bytes
  into 4 characters, hence 4·⌈…/3⌉.
- 32(n+2) bytes are the signature σ: n numbers, one more to start the chain, and
  the linkage tag.

| Members | Request in bytes |
| --- | --- |
| 10 | 5443 |
| 1000 (default `R_MAX`) | 47683 |
| 1382 | 63983, the most that fits the default `SUBMIT_MAX_BYTES` |
| 5000 (highest `R_MAX`) | 218351 |

To allow more than 1382 members, first raise `x-submit-max-bytes` to at least
the size at the new `R_MAX`, then raise `R_MAX`. The anchor feeds Caddy,
submission-service and round-service, so the three cannot disagree, and
round-service refuses to start if the new `R_MAX` does not fit.

## Quantum attackers

What somebody with a large quantum computer could do, today or later with data
that they saved today:

| | Safe? | Why |
| --- | --- | --- |
| The text of a feedback | Yes | ML-KEM-1024 and AES-256-GCM |
| Recorded traffic to the four sites | Yes | Caddy accepts only the hybrid X25519MLKEM768 key exchange |
| Wrapped keys and staged records in the database | Yes | AES-256-GCM under random 256-bit keys |
| **Who wrote an item** | **No** | The roster is public (FR7) and LSAG rests on elliptic curves. From a public key they compute the private key, then its linkage tag in any published round, and see which items carry it |
| **Whether an item is genuine** | **No** | With the same private key they can sign as that Participant |
| **Who signs in** | **No** | From Keycloak's public Ed25519 key they compute its private key and can sign tokens for anyone, until the key is replaced |
| **Which server answers** | **No** | The sites' certificates are signed with elliptic curves too. This needs an attack on a live connection |

So a copy of the public database, saved now, may one day show who wrote what.
Deleting rounds after the retention period does not reach such copies. No
post-quantum linkable ring signature is ready for use here: `crypto-lrs` has one
interface for the scheme, so that it can be exchanged when there is.

## Residual risks

- **Flooding.** Submitting needs no account (SR1) and no signature is checked
  before the close (NFR4), so anyone who can reach the site can raise the count
  and fill the disk. The result stays correct: the invalid items are dropped at
  the close. Attacks on availability are outside the threat model (A7).
- **The count shows when items arrive.** Someone who watches it learns the moment
  each item was stored, though not whose it is or which published item it
  became: k_eph is destroyed at the close and the batch is shuffled. Someone who
  can also see when a Participant uses the network could match the two.
- **Visitors share 50 connections.** One of them can use them all, and the page
  then has none until they are closed. Rounds are not affected: the services use
  the main server.
- **A replica is a full copy.** Its files also hold the wrapped private keys,
  which `viewer` cannot read, so its volume needs the same care as the main one.
- **A closed round's key stays a while in the write-ahead log.** Closing a round
  deletes its k_eph, wrapped under k_M, from the database. PostgreSQL's recent log
  files still hold it until they are reused, and at least 128 MB of them are kept
  for the public copy (`wal_keep_size`). Somebody with those files, k_M and a copy
  of the staged records could match records to published items, and so learn when
  each item arrived.

## Logs

No container writes a line per submission: Caddy keeps no access log, and
submission-service logs only its start. Caddy's error log, kept for
debugging, has no IP, port, header or time of its own (SR9). Docker's log
driver still stamps every line it stores with the time it was written. Those
stamps fall only on failed requests and on the services' own events, such as
a round opening or closing, never on a successful submission, so they are
left on. Anyone who can read `docker compose logs` sees them.

`postgres-public` does not log what visitors do, but it logs a refused
connection, such as one without TLS, with its address. The viewer logs nothing
about its visitors.


## Development

```sh
make init        # once per clone: install Go tools, enable the commit-msg hook
make vet test    # vet and run the tests
make lint        # golangci-lint
make shellcheck  # ShellCheck (native if installed, else Docker)
make fuzz        # run every fuzz target for FUZZTIME (default 30s)
make work        # write go.work: every Go module here builds against its siblings
make integration # whole rounds through the five services (see below)
```

## Integration tests

`integration/` is a Go module whose tests run the five services as processes
against PostgreSQL 17 and its public copy in Docker, set up by the files in
`postgres/` as in Compose. A stand-in for Keycloak serves an Ed25519 key and
signs EdDSA tokens. The tests:

- run a round that reaches t and is published, and one that does not and is
  discarded, with the Evaluator verifying and decrypting every item;
- enroll and leave between a round's creation and its opening, and check that the
  ring is whoever is enrolled at the opening. If they are fewer than ten, the
  round is discarded;
- change `T` while a round is open and check that no existing round notices;
- create a round of 90 days, and check that a longer or a shorter one than allowed
  is refused;
- send forged items to both: each is stored and counted, then dropped at the
  close, and never counts toward t (NFR4);
- follow both rounds through the viewer, without a token: the live count, the
  roster, the records, and nothing left after retention (FR7);
- check what each step leaves in the database: a closed round keeps no k_eph
  and no staged rows, staged rows have no time column and only UUIDv4 IDs, and
  after retention no row of a round is left;
- check that submission-service logs nothing but its start, and that no
  service logs an identity;
- connect as each database role and check what it may and may not do;
- check that the public copy admits only `viewer` over TLS 1.3, refuses writes
  even from its own superuser, and that nothing of Keycloak is on the server;
- check that a service refuses settings below the security floors;
- check that no service depends on the packages that open an item or read a
  key file (SR4).

```sh
make integration  # needs Docker and port 5432 free; about 20 seconds
```

The services connect to port 5432 because they have no port setting: the main
server is published on 127.0.0.1 and the public copy on 127.0.0.2, which Linux
has by default. The Compose stack publishes 5432 on every address, so stop it
first with `docker compose stop postgres-public`. The services are
built from the working copies through `go.work`, which `make integration`
writes first. They run with the default settings, which are also the floors, so
rounds are created to last a day. The tests end a round early by moving its `closes_at` to now in the
database, as the postgres superuser, and restart tally-worker to open or close
a round at once instead of at its next minute. One more test starts round,
submission and tally with a setting below its floor and checks that each
stops at once.

## End-to-end tests

`integration/e2e/` tests the compose stack from outside, as the two clients
use it: through Caddy's TLS, Keycloak's login (PKCE) and the public routes. They
add their own people with the `employees` command, sign each of them in with the
first password, and remove them at the end. The tests:

- run a round that is published and one that is discarded, and try the
  attacks of the security requirements while each is open. A replay, a flipped
  bit in the header, an oversized body, a key file sent as pk_E and a submission
  after the close are refused at once. A ring with an outsider in it and a
  flipped bit in the signature or the ciphertext are stored and counted, then
  dropped at the close (SR2 to SR5, SR8, NFR4);
- check that the staged rows hold no item in the clear and that a closed
  round keeps no k_eph and no staged rows (SR9);
- check that nobody can be added or removed during a round. Then remove an
  employee who keeps their key and a valid token: they can neither sign in nor
  enroll again, the next ring is without them, and an item they sign is dropped
  at the close (SR2);
- check TLS 1.3 with X25519MLKEM768 on all four sites, that a TLS 1.2 or
  classical-only client gets no connection, and that no site offers HTTP/3 (SR8);
- connect to port 5432 as a visitor: reading works, while writing, reading a
  secret, any other role, TLS 1.2 and no TLS are refused (FR7);
- check that only Keycloak shares a network with `keycloak-db`, that other
  containers cannot reach it, and that no other server holds its data;
- check the tokens: EdDSA, audience `apocm-api`, the realm role; and refuse an
  ID token, a flipped bit, `alg: none`, a foreign key and a wrong role (SR6,
  SR7);
- fetch every site's pages, scripts and WebAssembly modules, and check their
  types and the security headers;
- run one round through the real pages in headless Chromium: the Evaluator
  creates it and saves its key file, three Participants send from their own
  browsers, and the Evaluator reads the result with the key file. A visitor
  who never signs in must see the count rise within two seconds of each item,
  and the receipts after the close. A new employee sets a password and enrolls,
  and a Participant leaves and enrolls again. When the server fails to take an
  item, the page must keep it and send it again; when an access token expires,
  the page must renew it. The submissions must carry no Authorization header and no cookie (SR1), and
  no page may log an error;
- add fifty test users with `make test-users`, twice, and remove them;
- after the run, check the containers' logs: submission-service logs nothing
  but its start, Caddy logs no submission and no request time, and nothing
  logs a user name, a client address or the tests' User-Agent (SR9).

```sh
docker compose up -d --build
make e2e  # needs Chromium (set CHROMIUM if it is not on PATH); about a minute and a half
```

The stack must have no round scheduled or open: the tests create their own,
and end any they leave open if they fail. As the integration tests do, they
end a round early by moving its times in the database, as the postgres
superuser, and restart tally-worker. If the stack has test users already, the
tests leave them alone and skip that check. Chromium trusts Caddy's certificates by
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
