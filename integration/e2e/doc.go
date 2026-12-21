// Package e2e holds the end-to-end tests. They drive the compose stack that
// `docker compose up -d --build` started, from outside, as the two clients
// do: through Caddy's TLS, Keycloak's login and the public routes. Only the
// round clock is moved, in the database, so a round need not last a day.
//
// The tests build only with the e2e tag: run them with `make e2e`.
package e2e
