// Package integration runs anon-fb's four services as processes against a
// real PostgreSQL 17, set up by the repository's own postgres/init.sh, and
// drives whole rounds through their HTTP APIs (PLAN 26). The tests need
// Docker; the services are built from the sibling checkouts through go.work.
// The package has no code of its own: everything is in the tests.
package integration
