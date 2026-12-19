[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb

Docker Compose deployment of the whole system: edge Caddy, Keycloak, Postgres, four services and two web apps.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D20) refer to it.


    ## Run locally

    ```sh
    # Clone every anon-fb repository side by side with this one, then:
    ./scripts/gen-secrets.sh      # random keys and passwords into secrets/
    ./scripts/build.sh            # build every image from the sibling folders
    docker compose up -d
    ```

    Then open `https://participant.localhost` and `https://evaluator.localhost`.
    Caddy issues local certificates from its internal CA; trust it once with
    `docker compose exec caddy caddy trust` or accept the browser warning.

    ## Contents

    | Path | Contents |
    | --- | --- |
    | `compose.yaml` | 10 containers on 3 networks; only Caddy publishes a port |
    | `Caddyfile` | TLS 1.3 with the X25519MLKEM768 key exchange only (D20), routes, security headers |
    | `postgres/init.sh` | Run once by `migrate-init`: roles, schemas, Keycloak database |
    | `scripts/gen-secrets.sh` | Writes k_S, k_M and every password into `secrets/` |
    | `scripts/build.sh` | Builds every image as `radix54/<repo>:dev` |

    Secrets are mounted only where used: `k_s` into enrollment, `k_m` into
    submission and tally, each database password into its own service.


## Development

```sh
make hooks      # once per clone: enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

For local work across repositories, clone them side by side and use the
`go.work` file in the parent folder.

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
