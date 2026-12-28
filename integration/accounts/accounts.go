// Package accounts adds people to the running Compose stack and signs them in
// from outside, as the web clients do. The end-to-end tests and cmd/test-users
// share it. Nothing of it enters an image.
package accounts

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// The sites that people sign in to, and Keycloak's.
const (
	ParticipantSite = "https://participant.localhost"
	EvaluatorSite   = "https://evaluator.localhost"
	AuthSite        = "https://auth.localhost"
)

// App is a web client: its Keycloak client and its site.
type App struct{ ClientID, Site string }

// The two web clients that people sign in to.
var (
	ParticipantApp = App{"apocm-participant", ParticipantSite}
	EvaluatorApp   = App{"apocm-evaluator", EvaluatorSite}
)

// Tokens is what Keycloak returns at the end of a sign-in.
type Tokens struct {
	Access string `json:"access_token"`
	ID     string `json:"id_token"`
}

// Stack is the running Compose stack.
type Stack struct {
	Dir   string         // where compose.yml is
	Roots *x509.CertPool // Caddy's local root certificate
}

// Open reads Caddy's root certificate out of the stack in dir.
func Open(dir string) (*Stack, error) {
	s := &Stack{Dir: dir, Roots: x509.NewCertPool()}
	pem, err := s.Compose(nil, "exec", "-T", "caddy", "cat", "/data/caddy/pki/authorities/local/root.crt")
	if err != nil {
		return nil, fmt.Errorf("is the stack up (docker compose up -d --build)? %w", err)
	}
	if !s.Roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("caddy's root certificate does not parse")
	}
	return s, nil
}

// Compose runs docker compose with stdin and returns its output.
func (s *Stack) Compose(stdin io.Reader, args ...string) ([]byte, error) {
	return s.Docker(stdin, append([]string{"compose"}, args...)...)
}

// Docker runs docker with stdin and returns its output; the error carries what
// it wrote to stderr.
func (s *Stack) Docker(stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.Command("docker", args...) //nolint:gosec // fixed program, arguments from this module
	cmd.Dir = s.Dir
	cmd.Stdin = stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("docker %s: %w: %s", strings.Join(args[:min(len(args), 6)], " "), err, stderr.String())
	}
	return out, nil
}

// Employees runs the employees command and returns its output, one line per
// person.
func (s *Stack) Employees(args ...string) ([]string, error) {
	out, err := s.Compose(nil, append([]string{"run", "--rm", "-T", "employees"}, args...)...)
	return strings.Split(strings.TrimSpace(string(out)), "\n"), err
}

// Add creates an account with the role for each name and returns their first
// passwords by name.
func (s *Stack) Add(role string, names ...string) (map[string]string, error) {
	lines, err := s.Employees(append([]string{"add", role}, names...)...)
	if err != nil {
		return nil, err
	}
	first := map[string]string{}
	for _, line := range lines {
		name, password, _ := strings.Cut(line, "\t")
		first[name] = password
	}
	if len(first) != len(names) {
		return nil, fmt.Errorf("%d accounts were created, want %d", len(first), len(names))
	}
	return first, nil
}

// NewClient returns a client that trusts Caddy's root certificate, sends every
// name to 127.0.0.1 (the stack's names all end in .localhost) and follows no
// redirect. conf, if not nil, replaces the default TLS settings.
func (s *Stack) NewClient(conf *tls.Config) *http.Client {
	if conf == nil {
		conf = &tls.Config{}
	}
	conf.RootCAs = s.Roots
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   conf,
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// formAction finds where a page of Keycloak's posts its form.
var formAction = regexp.MustCompile(`action="([^"]+)"`)

// Login signs user in as the page of app does: the authorization code flow with
// PKCE (S256) through Caddy, then the token request with the site's Origin,
// which Keycloak must allow (CORS). Keycloak asks for a new password at the first
// sign-in: Login then sets next. c needs no cookie jar.
func Login(ctx context.Context, c *http.Client, app App, user, password, next string) (Tokens, error) {
	tokens, err := login(ctx, c, app, user, password, next)
	if err != nil {
		return Tokens{}, fmt.Errorf("sign-in of %s: %w", user, err)
	}
	return tokens, nil
}

func login(ctx context.Context, c *http.Client, app App, user, password, next string) (Tokens, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return Tokens{}, err
	}
	b := browser{client: &http.Client{Transport: c.Transport, Timeout: c.Timeout, CheckRedirect: c.CheckRedirect, Jar: jar}}
	oidc := AuthSite + "/realms/apocm/protocol/openid-connect"
	verifier, state := rand.Text()+rand.Text(), rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	page, err := b.get(ctx, oidc+"/auth?"+url.Values{
		"client_id":             {app.ClientID},
		"redirect_uri":          {app.Site + "/"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		return Tokens{}, err
	}
	back, err := b.submit(ctx, page, url.Values{"username": {user}, "password": {password}})
	if err != nil {
		return Tokens{}, err
	}
	if strings.HasPrefix(back, AuthSite+"/") { // the page that asks for a new password
		if page, err = b.get(ctx, back); err != nil {
			return Tokens{}, err
		}
		if !bytes.Contains(page, []byte(`name="password-new"`)) {
			return Tokens{}, errors.New("keycloak asks for something else than a new password")
		}
		if back, err = b.submit(ctx, page, url.Values{"password-new": {next}, "password-confirm": {next}}); err != nil {
			return Tokens{}, err
		}
	}
	u, err := url.Parse(back)
	if err != nil || !strings.HasPrefix(back, app.Site+"/") || u.Query().Get("state") != state {
		return Tokens{}, fmt.Errorf("sent to %q, or with another state", back)
	}
	a, err := b.post(ctx, oidc+"/token", app.Site, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {app.ClientID},
		"code":          {u.Query().Get("code")},
		"redirect_uri":  {app.Site + "/"},
		"code_verifier": {verifier},
	})
	if err != nil {
		return Tokens{}, err
	}
	if a.status != http.StatusOK {
		return Tokens{}, fmt.Errorf("token: %d %s", a.status, a.body)
	}
	if origin := a.header.Get("Access-Control-Allow-Origin"); origin != app.Site {
		return Tokens{}, fmt.Errorf("the token endpoint allows origin %q, want %q", origin, app.Site)
	}
	var tokens Tokens
	return tokens, json.Unmarshal(a.body, &tokens)
}

// browser keeps the cookies of one sign-in.
type browser struct{ client *http.Client }

// answer is a response that has been read.
type answer struct {
	status int
	header http.Header
	body   []byte
}

// get fetches a page.
func (b browser) get(ctx context.Context, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	a, err := b.do(req)
	if err == nil && a.status != http.StatusOK {
		err = fmt.Errorf("keycloak's page: %d", a.status)
	}
	return a.body, err
}

// submit posts the form on a page of Keycloak's and returns where it leads.
// Keycloak answers a wrong password with the form again, not with a redirect.
func (b browser) submit(ctx context.Context, page []byte, form url.Values) (string, error) {
	m := formAction.FindSubmatch(page)
	if m == nil {
		return "", errors.New("keycloak's page has no form")
	}
	a, err := b.post(ctx, html.UnescapeString(string(m[1])), "", form)
	if err != nil {
		return "", err
	}
	if a.status != http.StatusFound {
		return "", fmt.Errorf("keycloak refused the form: %d", a.status)
	}
	return a.header.Get("Location"), nil
}

// post sends a form, with an Origin header if origin is not empty.
func (b browser) post(ctx context.Context, target, origin string, form url.Values) (answer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return b.do(req)
}

// do sends a request and reads the whole answer.
func (b browser) do(req *http.Request) (answer, error) {
	resp, err := b.client.Do(req)
	if err != nil {
		return answer{}, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return answer{resp.StatusCode, resp.Header, body}, err
}
