//go:build e2e

package e2e

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/keyfile"
	"github.com/radix54/crypto-envelope/pad"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// devPassword is the password of every development user in
// anon-fb-keycloak/realm/apocm-realm.json.
const devPassword = "dev-only-change-me" //nolint:gosec // published in the realm file, for development users only

// participants is how many development Participants the realm has.
const participants = 12

// The routes of api/openapi.yaml that take no round ID.
const (
	enrollPath = "/api/enroll/v1/me"
	keyPath    = "/api/enroll/v1/me/key"
	roundsPath = "/api/rounds/v1/rounds"
	openPath   = "/api/rounds/v1/rounds/open"
)

// roundSpan is how long a test round is created to last: just above the
// stack's MIN_ROUND_SPAN of 24 hours. closeRound ends it early.
const roundSpan = 24*time.Hour + 5*time.Minute

// tokens is what Keycloak returns at the end of a login.
type tokens struct {
	Access string `json:"access_token"`
	ID     string `json:"id_token"`
}

// member is an enrolled Participant: a user, a token and the LSAG key pair
// that enrollment-service handed out.
type member struct {
	user   string
	token  string
	pk, sk []byte
}

// evaluator is the Evaluator with the key file of the last round it created.
type evaluator struct {
	token string
	seed  []byte // the 64-byte key file
	ek    []byte // pk_E
}

// members are the Participants, logged in and enrolled by the first test
// that needs them. The tests run one at a time.
var members []*member

// login signs user in as the client clientID of site does: the authorization
// code flow with PKCE (S256) through Caddy, then the token request with the
// site's Origin, which Keycloak must allow (CORS).
func login(t *testing.T, clientID, site, user string) tokens {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(nil)
	c.Jar = jar
	oidc := authSite + "/realms/apocm/protocol/openid-connect"
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	state := rand.Text()
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {site + "/"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	resp := send(t, c, http.MethodGet, oidc+"/auth?"+q.Encode(), "", nil)
	page := readBody(t, resp)
	m := regexp.MustCompile(`action="([^"]+)"`).FindSubmatch(page)
	if resp.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("login page of %s: %d", user, resp.StatusCode)
	}
	form := url.Values{"username": {user}, "password": {devPassword}}
	resp = post(t, c, html.UnescapeString(string(m[1])), form, "")
	readBody(t, resp)
	back, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || !strings.HasPrefix(back.String(), site+"/") {
		t.Fatalf("login of %s: %d, sent to %q", user, resp.StatusCode, resp.Header.Get("Location"))
	}
	if back.Query().Get("state") != state {
		t.Fatalf("login of %s: the state does not match", user)
	}
	form = url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {back.Query().Get("code")},
		"redirect_uri":  {site + "/"},
		"code_verifier": {verifier},
	}
	resp = post(t, c, oidc+"/token", form, site)
	raw := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token of %s: %d %s", user, resp.StatusCode, raw)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != site {
		t.Errorf("token endpoint allows origin %q, want %q", got, site)
	}
	var tok tokens
	if err := json.Unmarshal(raw, &tok); err != nil {
		t.Fatal(err)
	}
	return tok
}

// post sends a form, with an Origin header if origin is not empty.
func post(t *testing.T, c *http.Client, target string, form url.Values, origin string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", userAgent)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// participantName is the realm user name of Participant i, counted from 1.
func participantName(i int) string {
	return fmt.Sprintf("participant%02d", i)
}

// enrolled logs in all the realm's Participants, enrolls those not enrolled
// yet and fetches every key pair, the first time a test needs them.
func enrolled(t *testing.T) []*member {
	t.Helper()
	if members != nil {
		return members
	}
	all := make([]*member, participants)
	for i := range all {
		m := &member{user: participantName(i + 1)}
		m.token = login(t, "apocm-participant", participantSite, m.user).Access
		status, raw := call(t, http.MethodPost, participantSite+enrollPath, m.token, nil, nil)
		if status != http.StatusCreated && !isError(raw, protocol.CodeEnrolled) {
			t.Fatalf("enroll %s: %d %s", m.user, status, raw)
		}
		var key protocol.KeyResponse
		if status, raw := call(t, http.MethodGet, participantSite+keyPath, m.token, nil, &key); status != http.StatusOK {
			t.Fatalf("key of %s: %d %s", m.user, status, raw)
		}
		m.pk, m.sk = key.PublicKey, key.SecretKey
		all[i] = m
	}
	members = all
	return members
}

// newEvaluator logs in the realm's Evaluator.
func newEvaluator(t *testing.T) *evaluator {
	t.Helper()
	return &evaluator{token: login(t, "apocm-evaluator", evaluatorSite, "evaluator01").Access}
}

// createRound draws a new key pair, as the evaluator client does for each
// round, and creates a round that opens now and lasts roundSpan.
func (e *evaluator) createRound(t *testing.T) protocol.RoundInfo {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	e.seed, e.ek = keyfile.Encode(dk), dk.EncapsulationKey().Bytes()
	now := time.Now()
	req := protocol.CreateRoundRequest{OpensAt: now, ClosesAt: now.Add(roundSpan), EvaluatorKey: e.ek}
	var info protocol.RoundInfo
	if status, raw := call(t, http.MethodPost, evaluatorSite+roundsPath, e.token, req, &info); status != http.StatusCreated {
		t.Fatalf("create round: %d %s", status, raw)
	}
	endOnCleanup(t, info.RoundID)
	if info.State != "scheduled" || !bytes.Equal(info.EvaluatorKey, e.ek) {
		t.Fatalf("the new round is %s, or shows another key", info.State)
	}
	return info
}

// item builds what the participant client sends for msg: the padded message
// sealed to pk_E under the round's header, and an LSAG signature over the
// round's ring in its link scope.
func (m *member) item(t *testing.T, info protocol.RoundInfo, msg string) protocol.SubmitRequest {
	t.Helper()
	return signWith(t, info, sealed(t, info, msg), ringOf(t, info), m.pk, m.sk)
}

// sealed returns the envelope c of msg for the round.
func sealed(t *testing.T, info protocol.RoundInfo, msg string) []byte {
	t.Helper()
	rid := roundID(t, info)
	p, err := pad.Pad([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	h := protocol.Header{Version: protocol.Version, Suite: protocol.SuiteV1, RoundID: rid, PKEHash: protocol.PKEHash(info.EvaluatorKey)}
	hdr, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	c0, ct, err := kem.Seal(info.EvaluatorKey, p, hdr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := protocol.BuildEnvelope(h, c0, ct)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signWith signs c over ring in the round's link scope with the key pair
// (pk, sk), which must be in ring.
func signWith(t *testing.T, info protocol.RoundInfo, c []byte, ring lrs.Ring, pk, sk []byte) protocol.SubmitRequest {
	t.Helper()
	signer := ring.Index(pk)
	if signer < 0 {
		t.Fatal("the signer is not in the ring")
	}
	sigma, err := lsag.Scheme{}.Sign(protocol.SignedMessage(c), ring, scope(t, info), signer, sk)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SubmitRequest{Envelope: c, Signature: sigma}
}

// tagOf verifies req over the round's ring and returns its linkage tag.
func tagOf(t *testing.T, info protocol.RoundInfo, req protocol.SubmitRequest) lrs.Tag {
	t.Helper()
	tag, err := lsag.Scheme{}.Verify(protocol.SignedMessage(req.Envelope), ringOf(t, info), scope(t, info), req.Signature)
	if err != nil {
		t.Fatalf("an item does not verify: %v", err)
	}
	return tag
}

// open verifies and decrypts one published item as the evaluator client
// does, and returns its message and its linkage tag.
func (e *evaluator) open(t *testing.T, round protocol.RoundInfo, it protocol.Item) (string, lrs.Tag) {
	t.Helper()
	tag := tagOf(t, round, protocol.SubmitRequest{Envelope: it.Envelope, Signature: it.Signature})
	if d := protocol.Receipt(it.Envelope, it.Signature); !bytes.Equal(d[:], it.Receipt) {
		t.Fatal("a published receipt is not H(c ‖ σ)")
	}
	env, err := protocol.ParseEnvelope(it.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if env.Header.RoundID != roundID(t, round) || env.Header.PKEHash != protocol.PKEHash(e.ek) {
		t.Fatal("a published item names another round or key")
	}
	hdr, err := env.Header.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	p, err := kem.Open(e.seed, env.C0, env.CT, hdr)
	if err != nil {
		t.Fatalf("a published item does not open: %v", err)
	}
	msg, err := pad.Unpad(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := protocol.ValidateMessage(msg); err != nil {
		t.Fatal(err)
	}
	return string(msg), tag
}

// isError reports whether raw is an API error with the code.
func isError(raw []byte, code string) bool {
	var e protocol.APIError
	return json.Unmarshal(raw, &e) == nil && e.Code == code
}

// wantError checks an error answer: its status and its protocol code.
func wantError(t *testing.T, status int, raw []byte, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus || !isError(raw, wantCode) {
		t.Errorf("got %d %s; want %d %s", status, raw, wantStatus, wantCode)
	}
}

// roundID parses the round's ID.
func roundID(t *testing.T, info protocol.RoundInfo) uuid.UUID {
	t.Helper()
	rid, err := uuid.Parse(info.RoundID)
	if err != nil {
		t.Fatal(err)
	}
	return rid
}

// scope is the round's LSAG link scope.
func scope(t *testing.T, info protocol.RoundInfo) []byte {
	t.Helper()
	rid := roundID(t, info)
	return lrs.Scope(protocol.TagLink, rid[:])
}

// ringOf rebuilds the round's ring in its canonical order.
func ringOf(t *testing.T, info protocol.RoundInfo) lrs.Ring {
	t.Helper()
	ring, err := lrs.NewRing(info.Ring, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}
