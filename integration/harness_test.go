package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The settings every service gets: the defaults, which are also the floors the
// services accept. Rounds still end in seconds: the tests move a round's
// closes_at in the database instead of waiting a day.
const (
	issuerName     = "https://issuer.invalid/realms/apocm"
	audience       = "apocm-api"
	threshold      = 3
	rMin           = 10
	rMax           = 1000
	submitMaxBytes = 64000
	minSpan        = 24 * time.Hour
	postgresPort   = "5432"
	image          = "postgres:17"
)

// The services have no port setting, so the main server and the public replica
// both use port 5432, on two loopback addresses.
const (
	mainHost   = "127.0.0.1"
	publicHost = "127.0.0.2"
)

// serviceNames are the services in the order they start: viewer reads tables
// that round and tally create.
var serviceNames = []string{"enrollment", "round", "submission", "tally", "viewer"}

// sys is the running system, shared by every test.
var sys *system

// system is the two database containers and the five services.
type system struct {
	root     string            // the anon-fb checkout
	dir      string            // secrets and binaries
	secrets  map[string]string // secret file paths by name
	admin    *pgxpool.Pool     // the postgres superuser, to look inside
	issuer   *issuer           // the test OIDC issuer
	services map[string]*service
	replica  string // the public replica's container
	cleanup  []func()
}

// TestMain starts the system once for every test and stops it afterwards. It
// fails without Docker rather than skip: these tests run only when asked for.
// On a failure it prints every service's output.
func TestMain(m *testing.M) {
	if _, err := exec.LookPath("docker"); err != nil {
		fmt.Println("integration: the tests need docker:", err)
		os.Exit(1)
	}
	s, err := start()
	if err != nil {
		fmt.Println("integration: setup failed:", err)
		if s != nil {
			s.dumpLogs()
			s.stop()
		}
		os.Exit(1)
	}
	sys = s
	code := m.Run()
	if code != 0 {
		s.dumpLogs()
	}
	s.stop()
	os.Exit(code)
}

// start builds the services, starts PostgreSQL and its public replica, runs
// postgres/init.sh and starts every service.
func start() (*system, error) {
	root, err := filepath.Abs("..")
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "anon-fb-it-")
	if err != nil {
		return nil, err
	}
	s := &system{root: root, dir: dir, services: map[string]*service{}}
	s.cleanup = append(s.cleanup, func() { _ = os.RemoveAll(dir) })
	if err := s.writeSecrets(); err != nil {
		return s, err
	}
	if err := s.startPostgres(); err != nil {
		return s, err
	}
	if s.issuer, err = newIssuer(); err != nil {
		return s, err
	}
	s.cleanup = append(s.cleanup, s.issuer.srv.Close)
	for _, name := range serviceNames {
		if err := s.addService(name); err != nil {
			return s, err
		}
	}
	for _, name := range serviceNames {
		if err := s.services[name].start(); err != nil {
			return s, err
		}
	}
	return s, nil
}

// stop stops the services and removes the containers, the network and the
// temporary files, last made first.
func (s *system) stop() {
	for _, svc := range s.services {
		svc.halt()
	}
	if s.admin != nil {
		s.admin.Close()
	}
	for i := len(s.cleanup) - 1; i >= 0; i-- {
		s.cleanup[i]()
	}
}

// dumpLogs prints every service's output, to explain a failure.
func (s *system) dumpLogs() {
	for name, svc := range s.services {
		fmt.Printf("---- %s\n%s\n", name, svc.logs.String())
	}
}

// writeSecrets writes random secrets under the names compose.yml uses: the
// database passwords as hex, k_S and k_M as 32 raw bytes, and the replica's TLS
// key and certificate. The files are world readable so that the postgres user
// in the containers can read them.
func (s *system) writeSecrets() error {
	sdir := filepath.Join(s.dir, "secrets")
	if err := os.Mkdir(sdir, 0o755); err != nil { //nolint:gosec // test secrets, read by the container's postgres user
		return err
	}
	s.secrets = map[string]string{}
	write := func(name string, value []byte) error {
		path := filepath.Join(sdir, name)
		s.secrets[name] = path
		return os.WriteFile(path, value, 0o644) //nolint:gosec // test secrets, see above
	}
	for _, name := range []string{"pg_admin", "enroll_db", "round_db", "submit_db", "tally_db", "replica_db"} {
		if err := write(name, []byte(hex.EncodeToString(randomBytes(16)))); err != nil {
			return err
		}
	}
	for _, name := range []string{"k_s", "k_m"} {
		if err := write(name, randomBytes(32)); err != nil {
			return err
		}
	}
	key, cert, err := certificate()
	if err != nil {
		return err
	}
	return errors.Join(write("db_tls_key", key), write("db_tls_crt", cert))
}

// certificate makes the replica's key and self-signed certificate in PEM, as
// scripts/gen-secrets.sh does, but for the address the replica has here.
func certificate() (key, cert []byte, err error) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "anon-fb integration tests"},
		IPAddresses:  []net.IP{net.ParseIP(publicHost)},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	crt, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, sk.Public(), sk)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt}), nil
}

// url returns the address of path on an HTTP service.
func (s *system) url(service, path string) string { return s.services[service].url + path }

// password returns the content of a password secret.
func (s *system) password(name string) string {
	b, err := os.ReadFile(s.secrets[name])
	if err != nil {
		panic(err)
	}
	return string(b)
}

// startPostgres starts postgres:17 on a private network, where the init
// script finds it as "postgres", and runs postgres/init.sh in a second
// container, as compose's migrate-init does. Then it starts the public replica
// with postgres/public/start.sh. Both servers use the repository's own
// pg_hba.conf files.
func (s *system) startPostgres() error {
	for _, host := range []string{mainHost, publicHost} {
		ln, err := net.Listen("tcp", host+":"+postgresPort)
		if err != nil {
			return fmt.Errorf("%s:%s is taken, stop the local PostgreSQL or the Compose stack: %w", host, postgresPort, err)
		}
		_ = ln.Close()
	}
	suffix := hex.EncodeToString(randomBytes(4))
	network, container := "anon-fb-it-"+suffix, "anon-fb-it-pg-"+suffix
	if _, err := docker("network", "create", network); err != nil {
		return err
	}
	s.cleanup = append(s.cleanup, func() { _, _ = docker("network", "rm", network) })
	secretsMount := filepath.Join(s.dir, "secrets") + ":/run/secrets:ro"
	conf := filepath.Join(s.root, "postgres")
	const hba = ":/etc/postgresql/pg_hba.conf:ro"
	if _, err := docker("run", "-d", "--name", container, "--network", network, "--network-alias", "postgres",
		"-e", "POSTGRES_PASSWORD_FILE=/run/secrets/pg_admin", "-v", secretsMount,
		"-v", filepath.Join(conf, "pg_hba.conf")+hba, "-p", mainHost+":"+postgresPort+":5432",
		image, "postgres", "-c", "hba_file=/etc/postgresql/pg_hba.conf"); err != nil {
		return err
	}
	s.cleanup = append(s.cleanup, func() { _, _ = docker("rm", "-f", "-v", container) })

	// The image's first start runs a server on a socket only, then restarts:
	// a TCP connection from here works only once the real server is up.
	ctx := context.Background()
	if err := waitFor(60*time.Second, func() error { return ping(ctx, s.adminURL("postgres")) }); err != nil {
		return fmt.Errorf("postgres did not start: %w", err)
	}
	out, err := docker("run", "--rm", "--network", network, "-v", conf+":/init:ro",
		"-v", secretsMount, "--entrypoint", "/bin/sh", image, "/init/init.sh")
	if err != nil {
		return fmt.Errorf("init.sh: %w", err)
	}
	if !strings.Contains(out, "init done") {
		return fmt.Errorf("init.sh did not finish:\n%s", out)
	}
	admin, err := pgxpool.New(ctx, s.adminURL("apocm"))
	if err != nil {
		return err
	}
	s.admin = admin

	s.replica = container + "-public"
	if _, err := docker("run", "-d", "--name", s.replica, "--network", network, "--user", "postgres",
		"-v", secretsMount, "-v", filepath.Join(conf, "public")+":/public:ro",
		"-v", filepath.Join(conf, "public", "pg_hba.conf")+hba, "-p", publicHost+":"+postgresPort+":5432",
		"--entrypoint", "/bin/sh", image, "/public/start.sh"); err != nil {
		return err
	}
	s.cleanup = append(s.cleanup, func() { _, _ = docker("rm", "-f", "-v", s.replica) })
	if err := waitFor(60*time.Second, func() error { return ping(ctx, s.publicURL()) }); err != nil {
		logs, _ := docker("logs", s.replica)
		return fmt.Errorf("the public replica did not start: %w\n%s", err, logs)
	}
	return nil
}

// adminURL is the postgres superuser's connection string for database db.
func (s *system) adminURL(db string) string {
	return "postgres://postgres:" + s.password("pg_admin") + "@" + mainHost + ":" + postgresPort + "/" + db + "?sslmode=disable"
}

// publicURL is the connection string anyone may use on the public replica: no
// password, and the server's certificate to check.
func (s *system) publicURL() string {
	return "postgres://viewer@" + publicHost + ":" + postgresPort + "/apocm?sslmode=verify-full&sslrootcert=" + s.secrets["db_tls_crt"]
}

// ping connects once to url.
func ping(ctx context.Context, url string) error {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	return pool.Ping(ctx)
}

// docker runs the docker command and returns its output.
func docker(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput() //nolint:gosec // only this file's own docker commands
	if err != nil {
		return string(out), fmt.Errorf("docker %s: %w: %s", args[0], err, out)
	}
	return string(out), nil
}

// waitFor calls f until it succeeds or timeout passes, and returns f's last
// error.
func waitFor(timeout time.Duration, f func() error) error {
	deadline := time.Now().Add(timeout)
	for {
		err := f()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// randomBytes returns n bytes from crypto/rand.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// issuer is a stand-in for Keycloak: it serves an Ed25519 JWKS and mints
// EdDSA tokens that the services' authkit accepts.
type issuer struct {
	srv *httptest.Server
	key ed25519.PrivateKey
}

// newIssuer draws the issuer's signing key and starts its JWKS server.
func newIssuer() (*issuer, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	jwks := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"it","x":%q}]}`,
		base64.RawURLEncoding.EncodeToString(pub))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, jwks)
	}))
	return &issuer{srv: srv, key: key}, nil
}

// token mints a token for sub with the given realm roles, valid for an hour.
func (is *issuer) token(sub string, roles ...string) string {
	enc := base64.RawURLEncoding.EncodeToString
	claims, err := json.Marshal(map[string]any{
		"iss": issuerName, "aud": audience, "sub": sub,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"realm_access": map[string]any{"roles": roles},
	})
	if err != nil {
		panic(err)
	}
	signed := enc([]byte(`{"alg":"EdDSA","kid":"it","typ":"JWT"}`)) + "." + enc(claims)
	return signed + "." + enc(ed25519.Sign(is.key, []byte(signed)))
}

// service is one service binary and its process.
type service struct {
	name string
	bin  string
	env  []string
	url  string // empty for tally, which serves no HTTP
	logs *syncBuffer
	cmd  *exec.Cmd
	done chan struct{}
}

// addService builds the service and prepares its environment, as compose.yml
// gives it, but with the test's secrets and issuer.
func (s *system) addService(name string) error {
	bin := filepath.Join(s.dir, "anon-fb-"+name)
	build := exec.Command("go", "build", "-o", bin, "./cmd/anon-fb-"+name) //nolint:gosec // one of the services, by name
	build.Dir = filepath.Join(s.root, "anon-fb-"+name)
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("build %s: %w\n%s", name, err, out)
	}
	// The service sees only its configuration: no variable of the test's own
	// environment reaches it.
	role := map[string]string{"enrollment": "enroll", "round": "round", "submission": "submit", "tally": "tally"}[name]
	env := []string{
		"DB_HOST=" + mainHost, "DB_NAME=apocm",
		"DB_USER=" + role + "_svc", "DB_PASSWORD_FILE=" + s.secrets[role+"_db"],
		"OIDC_ISSUER=" + issuerName, "OIDC_AUDIENCE=" + audience, "OIDC_JWKS_URL=" + s.issuer.srv.URL,
	}
	if name == "viewer" { // the public replica, no password and no sign-in
		env = []string{"DB_HOST=" + publicHost, "DB_NAME=apocm", "DB_USER=viewer", "DB_CA_FILE=" + s.secrets["db_tls_crt"]}
	}
	svc := &service{name: name, bin: bin, logs: &syncBuffer{}}
	if name != "tally" {
		addr, err := freeAddr()
		if err != nil {
			return err
		}
		env = append(env, "ADDR="+addr)
		svc.url = "http://" + addr
	}
	switch name {
	case "enrollment":
		env = append(env, "K_S_FILE="+s.secrets["k_s"])
	case "round":
		env = append(env, fmt.Sprintf("R_MIN=%d", rMin), fmt.Sprintf("R_MAX=%d", rMax),
			fmt.Sprintf("SUBMIT_MAX_BYTES=%d", submitMaxBytes), fmt.Sprintf("T=%d", threshold),
			"MIN_ROUND_SPAN="+minSpan.String())
	case "submission":
		env = append(env, "K_M_FILE="+s.secrets["k_m"], fmt.Sprintf("SUBMIT_MAX_BYTES=%d", submitMaxBytes))
	case "tally":
		env = append(env, "K_M_FILE="+s.secrets["k_m"], "RETENTION_DAYS=90")
	}
	svc.env = env
	s.services[name] = svc
	return nil
}

// freeAddr returns a loopback address with a port that was free a moment ago.
func freeAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	return addr, ln.Close()
}

// start starts the process and waits until it is ready: an HTTP service
// answers /healthz, tally-worker has migrated its schema. tally-worker then
// runs its first open and close pass at once.
func (svc *service) start() error {
	from := svc.logs.Len()
	svc.cmd = exec.Command(svc.bin) //nolint:gosec // the binary this test just built
	svc.cmd.Env = svc.env
	svc.cmd.Stdout, svc.cmd.Stderr = svc.logs, svc.logs
	if err := svc.cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func(cmd *exec.Cmd) { _ = cmd.Wait(); close(done) }(svc.cmd)
	svc.done = done
	return waitFor(30*time.Second, func() error {
		select {
		case <-done:
			return fmt.Errorf("%s exited:\n%s", svc.name, svc.logs.String())
		default:
		}
		if svc.url == "" {
			if !strings.Contains(svc.logs.String()[from:], `"msg":"schema migrated"`) {
				return errors.New(svc.name + " has not migrated yet")
			}
			return nil
		}
		return healthy(svc.url)
	})
}

// healthy asks an HTTP service's /healthz once.
func healthy(url string) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("healthz: %d", resp.StatusCode)
	}
	return nil
}

// halt stops the process with SIGTERM, then SIGKILL after five seconds.
func (svc *service) halt() {
	if svc.cmd == nil || svc.cmd.Process == nil {
		return
	}
	_ = svc.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-svc.done:
	case <-time.After(5 * time.Second):
		_ = svc.cmd.Process.Kill()
		<-svc.done
	}
	svc.cmd = nil
}

// restart stops and starts the service. For tally-worker this runs one open
// and close pass at once, instead of at the next minute.
func (svc *service) restart(t *testing.T) {
	t.Helper()
	svc.halt()
	if err := svc.start(); err != nil {
		t.Fatalf("restart %s: %v", svc.name, err)
	}
}

// set changes one setting of the service and restarts it.
func (svc *service) set(t *testing.T, key, value string) {
	t.Helper()
	svc.env = append(slices.DeleteFunc(svc.env, func(kv string) bool {
		return strings.HasPrefix(kv, key+"=")
	}), key+"="+value)
	svc.restart(t)
}

// syncBuffer is a bytes.Buffer that a process's two output streams can
// write at once.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write appends p.
func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns everything written so far.
func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Len returns how many bytes were written so far.
func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

// call sends a JSON request with token (if not empty) and decodes a JSON
// answer into out (if not nil). It returns the status and the raw body.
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
	req, err := http.NewRequestWithContext(context.Background(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: body %s: %v", method, url, raw, err)
		}
	}
	return resp.StatusCode, raw
}
