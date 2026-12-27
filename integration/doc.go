// Package integration runs anon-fb's five services as processes against a
// real PostgreSQL 17 and its public replica, set up by the repository's own
// files in postgres/, and drives whole rounds through their HTTP APIs (PLAN 26). The tests need
// Docker; the services are built from the sibling checkouts through go.work.
// The package has no code of its own: everything is in the tests.
package integration
