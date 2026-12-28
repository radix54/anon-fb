//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/anon-fb/integration/accounts"
	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/keyfile"
	"github.com/radix54/crypto-envelope/pad"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// The people of the tests. The employees command adds them before the first test
// and removes them after the last.
const (
	peoplePrefix  = "e2e-"
	participants  = 12
	newcomer      = "e2e-participant-new" // has not signed in yet
	evaluatorName = "e2e-evaluator"
)

// participantName is the username of Participant i, counted from 1.
func participantName(i int) string { return fmt.Sprintf("e2e-participant-%02d", i) }

// password is everybody's password after the first sign-in.
var password = rand.Text()

// newcomerPassword is the newcomer's first password.
var newcomerPassword string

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

// addPeople creates the accounts and signs everybody in once, except the
// newcomer, which sets their passwords.
func addPeople() error {
	if err := removePeople(); err != nil { // left by a run that was stopped
		return err
	}
	names := []string{newcomer}
	for i := range participants {
		names = append(names, participantName(i+1))
	}
	first, err := stack.Add("participant", names...)
	if err != nil {
		return err
	}
	newcomerPassword = first[newcomer]
	for _, name := range names[1:] {
		if _, err := accounts.Login(context.Background(), stack.client, accounts.ParticipantApp, name, first[name], password); err != nil {
			return err
		}
	}
	if first, err = stack.Add("evaluator", evaluatorName); err != nil {
		return err
	}
	_, err = accounts.Login(context.Background(), stack.client, accounts.EvaluatorApp, evaluatorName, first[evaluatorName], password)
	return err
}

// removePeople removes the accounts of the tests that exist.
func removePeople() error {
	names, err := stack.Employees("list")
	if err != nil {
		return err
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !strings.HasPrefix(name, peoplePrefix) })
	if len(names) == 0 {
		return nil
	}
	_, err = stack.Employees(append([]string{"remove"}, names...)...)
	return err
}

// login signs user in to app.
func login(t *testing.T, app accounts.App, user string) accounts.Tokens {
	t.Helper()
	tok, err := accounts.Login(t.Context(), stack.client, app, user, password, "")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// enrolled signs in all Participants but the newcomer, enrolls those not
// enrolled yet and fetches every key pair, the first time a test needs them.
func enrolled(t *testing.T) []*member {
	t.Helper()
	if members != nil {
		return members
	}
	all := make([]*member, participants)
	for i := range all {
		m := &member{user: participantName(i + 1)}
		m.token = login(t, accounts.ParticipantApp, m.user).Access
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

// newEvaluator signs in the Evaluator.
func newEvaluator(t *testing.T) *evaluator {
	t.Helper()
	return &evaluator{token: login(t, accounts.EvaluatorApp, evaluatorName).Access}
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
	if info.State != "scheduled" || !bytes.Equal(info.EvaluatorKey, e.ek) || len(info.Ring) != 0 {
		t.Fatalf("the new round is %s with %d ring members, or shows another key", info.State, len(info.Ring))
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

// outsiderItem builds an item of somebody who is not in the round's ring but
// signs over a ring of the same size where they take a member's place.
func outsiderItem(t *testing.T, info protocol.RoundInfo, pk, sk []byte) protocol.SubmitRequest {
	t.Helper()
	ring, err := lrs.NewRing(append(slices.Clone(info.Ring[1:]), pk), lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	return signWith(t, info, sealed(t, info, "Not a member."), ring, pk, sk)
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
