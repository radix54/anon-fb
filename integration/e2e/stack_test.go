//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radix54/anon-fb/integration/accounts"
)

// The four sites Caddy serves.
const (
	participantSite = accounts.ParticipantSite
	evaluatorSite   = accounts.EvaluatorSite
	viewerSite      = "https://viewer.localhost"
	authSite        = accounts.AuthSite
)

// userAgent marks every request the tests send, so the log check can look
// for it: no log line may carry it (SR9).
const userAgent = "anon-fb-e2e-sentinel"

// stack is what every test shares.
var stack struct {
	*accounts.Stack
	client *http.Client // trusts Caddy's root, follows no redirect
	start  time.Time    // when the run began, for the log check
}

// TestMain checks that the stack is up and idle, adds the people, runs the
// tests and removes the people again. Then it checks what the containers logged
// meanwhile.
func TestMain(m *testing.M) {
	if err := setup(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		os.Exit(1)
	}
	code := m.Run()
	if err := errors.Join(removePeople(), checkLogs()); err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		code = 1
	}
	os.Exit(code)
}

// setup connects to the stack and adds the people. It refuses to start while a
// round is scheduled or open: the tests create their own.
func setup() error {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		return err
	}
	stack.start = time.Now()
	if stack.Stack, err = accounts.Open(root); err != nil {
		return err
	}
	stack.client = newClient(nil)
	busy, err := psql("SELECT count(*) FROM rounds.rounds WHERE state IN ('scheduled', 'open')")
	if err != nil {
		return err
	}
	if busy != "0" {
		return fmt.Errorf("%s rounds are scheduled or open; the tests need none", busy)
	}
	return addPeople()
}

// newClient returns the client of accounts.Stack, which also sends the tests'
// User-Agent.
func newClient(conf *tls.Config) *http.Client {
	c := stack.NewClient(conf)
	c.Transport = marked{c.Transport}
	return c
}

// marked adds the tests' User-Agent to every request.
type marked struct{ http.RoundTripper }

// RoundTrip implements http.RoundTripper.
func (m marked) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("User-Agent", userAgent)
	return m.RoundTripper.RoundTrip(req)
}

// compose runs docker compose in the main repository and returns its output.
func compose(args ...string) ([]byte, error) { return stack.Compose(nil, args...) }

// docker runs a docker command and returns its output.
func docker(args ...string) (string, error) {
	out, err := stack.Docker(nil, args...)
	return string(out), err
}

// psql runs one SQL statement as the postgres superuser inside its container
// and returns the output, trimmed. vars are psql variables, "name=value",
// read in the statement as :'name'.
func psql(sql string, vars ...string) (string, error) {
	args := []string{"exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "apocm", "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1"}
	for _, v := range vars {
		args = append(args, "-v", v)
	}
	out, err := stack.Compose(strings.NewReader(sql+";\n"), args...)
	return strings.TrimSpace(string(out)), err
}

// mustSQL runs psql and fails the test on an error.
func mustSQL(t *testing.T, sql string, vars ...string) string {
	t.Helper()
	out, err := psql(sql, vars...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// restartTally restarts tally-worker, which opens and closes due rounds as
// soon as it starts instead of at its next minute.
func restartTally(t *testing.T) {
	t.Helper()
	if _, err := compose("restart", "tally"); err != nil {
		t.Fatal(err)
	}
}

// endOnCleanup ends the round when the test finishes, if a failure left it
// scheduled or open, so that the next run can create its own. It moves the
// round's closes_at to now and lets tally-worker close it, as closeRound does.
func endOnCleanup(t *testing.T, rid string) {
	t.Helper()
	t.Cleanup(func() {
		left, err := psql("UPDATE rounds.rounds SET closes_at = now() WHERE rid = :'rid' AND state IN ('scheduled', 'open') RETURNING rid", "rid="+rid)
		if err != nil {
			t.Errorf("end round %s: %v", rid, err)
			return
		}
		if left == "" {
			return
		}
		if _, err := compose("restart", "tally"); err != nil {
			t.Errorf("end round %s: %v", rid, err)
		}
	})
}

// call sends a JSON request with an optional bearer token and decodes a
// successful answer into out. It returns the status and the raw body.
func call(t *testing.T, method, url, token string, in, out any) (int, []byte) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	resp := send(t, stack.client, method, url, token, body)
	raw := readBody(t, resp)
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
	}
	return resp.StatusCode, raw
}

// send makes one request. A body is sent as JSON.
func send(t *testing.T, c *http.Client, method, url, token string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

// readBody reads and closes a response body.
func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// eventually retries check every half second for up to a minute and fails
// the test with its last error.
func eventually(t *testing.T, what string, check func() error) {
	t.Helper()
	var err error
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if err = check(); err == nil {
			return
		}
	}
	t.Fatalf("%s: %v", what, err)
}

// checkLogs reads what the services and Caddy logged since the run began.
// submission-service may log only its start line; no container may log the
// test's User-Agent, a user name, a client address or a failure, and Caddy may
// log neither the time of a request nor a successful submission (SR9). Docker's
// own log timestamps are a residual risk, outside the containers.
func checkLogs() error {
	since := stack.start.UTC().Format(time.RFC3339)
	out, err := compose("logs", "--no-color", "--no-log-prefix", "--since", since, "submission")
	if err != nil {
		return err
	}
	var problems []string
	for line := range strings.Lines(string(out)) {
		if !strings.Contains(line, `"msg":"listening"`) {
			problems = append(problems, "submission logged: "+line)
		}
	}
	for _, svc := range []string{"caddy", "enrollment", "round", "submission", "tally", "viewer"} {
		out, err := compose("logs", "--no-color", "--no-log-prefix", "--since", since, svc)
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(out)) {
			for _, bad := range []string{userAgent, "e2e-participant", "e2e-evaluator", "remote_ip", "client_ip", "127.0.0.1"} {
				if strings.Contains(line, bad) {
					problems = append(problems, fmt.Sprintf("%s logged %q: %s", svc, bad, line))
				}
			}
			if strings.Contains(line, `"level":"ERROR"`) || strings.Contains(line, `"level":"WARN"`) {
				problems = append(problems, svc+" logged a failure: "+line)
			}
			// Caddy's own events keep their time; its request lines may not.
			if svc == "caddy" && strings.Contains(line, "http.log.error") && strings.Contains(line, `"ts":`) {
				problems = append(problems, "caddy logged the time of a request: "+line)
			}
			// The only submission Caddy may log is the oversized one, which
			// it refuses itself.
			if svc == "caddy" && strings.Contains(line, "/api/submit/") && !strings.Contains(line, `"status":413`) {
				problems = append(problems, "caddy logged a submission: "+line)
			}
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	return nil
}
