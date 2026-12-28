//go:build e2e

package e2e

import (
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/radix54/anon-fb/integration/accounts"
)

// TestTestUsers adds fifty test users with make, twice, and removes them. The
// second call finds them all there and changes nothing.
func TestTestUsers(t *testing.T) {
	names, err := stack.Employees("list")
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, "test-") }) {
		t.Skip("the stack has test users already: run `make remove-test-users` first")
	}
	enrolled := func() int {
		n, err := strconv.Atoi(mustSQL(t, "SELECT count(*) FROM enrollment.public_keys"))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := enrolled()
	t.Cleanup(func() { runMake(t, "remove-test-users") })
	var passwords [2]string
	for i := range passwords {
		out := runMake(t, "test-users", "N=50")
		m := regexp.MustCompile(`Password of all: (\S+)`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("make test-users prints no password:\n%s", out)
		}
		passwords[i] = m[1]
		if n := enrolled(); n != before+50 {
			t.Errorf("%d are enrolled, want %d", n, before+50)
		}
	}
	if passwords[0] != passwords[1] {
		t.Error("the second call prints another password")
	}
	for user, app := range map[string]accounts.App{"test-050": accounts.ParticipantApp, "test-evaluator": accounts.EvaluatorApp} {
		if _, err := accounts.Login(t.Context(), stack.client, app, user, passwords[0], ""); err != nil {
			t.Error(err)
		}
	}
	runMake(t, "remove-test-users")
	if n := enrolled(); n != before {
		t.Errorf("%d are enrolled after the removal, want %d", n, before)
	}
}

// runMake runs make in the main repository and returns what it prints.
func runMake(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("make", args...) //nolint:gosec // this repository's own targets
	cmd.Dir = stack.Dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
