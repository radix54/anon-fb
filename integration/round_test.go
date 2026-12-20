package integration

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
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

// roundSpan is how long each test round is created to last: just above
// MIN_ROUND_SPAN. closeRound then ends it early in the database.
const roundSpan = minSpan + time.Minute

// The routes of api/openapi.yaml that take no round ID.
const (
	enrollPath = "/api/enroll/v1/me"
	keyPath    = "/api/enroll/v1/me/key"
	roundsPath = "/api/rounds/v1/rounds"
	openPath   = "/api/rounds/v1/rounds/open"
)

// member is a Participant: a subject, a token and, once enrolled, the LSAG
// key pair that enrollment-service handed out.
type member struct {
	sub, token string
	pk, sk     []byte
}

// evaluator is an Evaluator with the key file of the last round it created.
type evaluator struct {
	sub, token string
	seed       []byte // the 64-byte key file
	ek         []byte // pk_E
}

// TestRoundLifecycle runs two rounds through the four services: one that
// reaches the threshold and is published, one that does not and is
// discarded. Then it moves both past retention and checks that the purges
// erase them. Each step needs the ones before it, so a failure stops the run.
func TestRoundLifecycle(t *testing.T) {
	members := make([]*member, rMin+2)
	for i := range members {
		sub := fmt.Sprintf("participant-%d", i)
		members[i] = &member{sub: sub, token: sys.issuer.token(sub, "participant")}
	}
	eve := &evaluator{sub: "evaluator-eve", token: sys.issuer.token("evaluator-eve", "evaluator")}
	mallory := sys.issuer.token("evaluator-mallory", "evaluator")

	var published, discarded protocol.RoundInfo
	steps := []struct {
		name string
		run  func(t *testing.T)
	}{
		{"enroll", func(t *testing.T) { testEnroll(t, members[:rMin+1], eve) }},
		{"publish", func(t *testing.T) { published = testPublish(t, eve, mallory, members) }},
		{"discard", func(t *testing.T) { discarded = testDiscard(t, eve, members) }},
		{"retention", func(t *testing.T) { testRetention(t, eve, published, discarded) }},
		{"logs", testLogs},
	}
	for _, s := range steps {
		if !t.Run(s.name, s.run) {
			return
		}
	}
}

// testEnroll enrolls members. A second enrollment, a key read before
// enrolling and an Evaluator's token are refused.
func testEnroll(t *testing.T, members []*member, eve *evaluator) {
	status, raw := call(t, http.MethodGet, sys.url("enrollment", keyPath), members[0].token, nil, nil)
	wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)
	for _, m := range members {
		m.enroll(t)
	}
	status, raw = call(t, http.MethodPost, sys.url("enrollment", enrollPath), members[0].token, nil, nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeEnrolled)
	if status, _ := call(t, http.MethodPost, sys.url("enrollment", enrollPath), eve.token, nil, nil); status != http.StatusForbidden {
		t.Errorf("an Evaluator enrolled: %d, want 403", status)
	}
}

// testPublish runs a round in which three members submit four items, so it
// reaches t = 3 and is published. The Evaluator then verifies and decrypts
// every item. It returns the round.
func testPublish(t *testing.T, eve *evaluator, mallory string, members []*member) protocol.RoundInfo {
	info := eve.createRound(t)
	if len(info.Ring) != rMin+1 {
		t.Fatalf("the ring has %d members, want the %d enrolled", len(info.Ring), rMin+1)
	}
	rid := roundID(t, info)

	// Until tally-worker opens the round, nothing can be submitted to it.
	items := []struct {
		m   *member
		msg string
	}{
		{members[0], "The lectures were clear."},
		{members[1], "More exercises, please."},
		{members[2], "The lab sessions ran late."},
		{members[0], "The slides came out too late."},
	}
	reqs := make([]protocol.SubmitRequest, len(items))
	for i, it := range items {
		reqs[i] = it.m.item(t, info, it.msg)
	}
	status, raw := call(t, http.MethodPost, feedbackURL(info), "", reqs[0], nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundNotOpen)
	status, raw = call(t, http.MethodGet, sys.url("round", openPath), members[0].token, nil, nil)
	wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)

	openRound(t, info, members[0].token)
	status, raw = call(t, http.MethodPost, sys.url("enrollment", enrollPath), members[rMin+1].token, nil, nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundIsOpen)

	sent := map[string]string{} // message by receipt
	for i, req := range reqs {
		sent[string(submit(t, info, req))] = items[i].msg
	}
	status, raw = call(t, http.MethodPost, feedbackURL(info), "", reqs[1], nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeDuplicate)
	forged := protocol.SubmitRequest{Envelope: reqs[2].Envelope, Signature: bytes.Clone(reqs[2].Signature)}
	forged.Signature[len(forged.Signature)-1] ^= 1
	status, raw = call(t, http.MethodPost, feedbackURL(info), "", forged, nil)
	wantError(t, status, raw, http.StatusBadRequest, protocol.CodeInvalidSig)

	// SR9: the staged rows carry no time and random record IDs.
	if n := count(t, "SELECT count(*) FROM submissions.staging WHERE rid = $1", rid); n != len(reqs) {
		t.Errorf("%d staged rows, want %d", n, len(reqs))
	}
	if n := count(t, "SELECT count(*) FROM submissions.staging WHERE rid = $1 AND uuid_extract_version(rec_id) <> 4", rid); n != 0 {
		t.Errorf("%d record IDs are not UUIDv4", n)
	}
	if n := count(t, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'submissions' AND (data_type LIKE 'time%' OR data_type IN ('date', 'interval'))`); n != 0 {
		t.Errorf("the submissions schema has %d time columns", n)
	}

	result := closeRound(t, info, eve, "published")
	if result.Threshold != threshold || len(result.Items) != len(items) {
		t.Fatalf("result: t = %d, %d items; want t = %d, %d items", result.Threshold, len(result.Items), threshold, len(items))
	}
	ring := ringOf(t, result.Round)
	got, authors := map[string]string{}, map[string]bool{}
	for _, it := range result.Items {
		msg, tag := eve.open(t, result.Round, ring, it)
		got[string(it.Receipt)] = msg
		authors[string(tag)] = true
	}
	if !maps.Equal(got, sent) {
		t.Errorf("the decrypted items do not match the submitted ones")
	}
	if len(authors) != 3 {
		t.Errorf("%d distinct authors, want 3", len(authors))
	}

	// Only the Evaluator who created the round reads its result (SR7).
	status, raw = call(t, http.MethodGet, resultURL(info), mallory, nil, nil)
	wantError(t, status, raw, http.StatusForbidden, protocol.CodeForbidden)
	if status, _ := call(t, http.MethodGet, resultURL(info), members[0].token, nil, nil); status != http.StatusForbidden {
		t.Errorf("a Participant read a result: %d, want 403", status)
	}

	// The closed round takes nothing more, and its k_eph and staged rows are
	// gone (SR9).
	status, raw = call(t, http.MethodPost, feedbackURL(info), "", members[2].item(t, info, "Too late."), nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundNotOpen)
	checkShredded(t, rid)
	if n := count(t, "SELECT count(*) FROM submissions.published_feedback WHERE rid = $1", rid); n != len(items) {
		t.Errorf("%d published rows, want %d", n, len(items))
	}
	return info
}

// testDiscard runs a round in which two members submit three items: below
// t = 3 signers, so tally-worker discards it and publishes nothing. It
// returns the round.
func testDiscard(t *testing.T, eve *evaluator, members []*member) protocol.RoundInfo {
	// No round is open now, so the last member can enroll.
	last := members[rMin+1]
	last.enroll(t)
	info := eve.createRound(t)
	if len(info.Ring) != rMin+2 {
		t.Fatalf("the ring has %d members, want the %d enrolled", len(info.Ring), rMin+2)
	}
	openRound(t, info, last.token)
	submit(t, info, members[3].item(t, info, "First thought."))
	submit(t, info, members[3].item(t, info, "Second thought."))
	submit(t, info, last.item(t, info, "Short and sweet."))

	result := closeRound(t, info, eve, "discarded")
	if len(result.Items) != 0 {
		t.Errorf("a discarded round shows %d items", len(result.Items))
	}
	rid := roundID(t, info)
	checkShredded(t, rid)
	if n := count(t, "SELECT count(*) FROM submissions.published_feedback WHERE rid = $1", rid); n != 0 {
		t.Errorf("a discarded round has %d published rows", n)
	}
	return info
}

// testRetention moves both rounds past retention_until and restarts the two
// services that purge: round-service empties ring and pk_E, tally-worker
// deletes the published items. Both purges run at start, then daily.
func testRetention(t *testing.T, eve *evaluator, rounds ...protocol.RoundInfo) {
	for _, info := range rounds {
		rid := roundID(t, info)
		if n := count(t, "SELECT count(*) FROM rounds.rounds WHERE rid = $1 AND retention_until = closes_at + interval '90 days'", rid); n != 1 {
			t.Fatalf("round %s: retention_until is not closes_at + RETENTION_DAYS", info.RoundID)
		}
		if _, err := sys.admin.Exec(context.Background(),
			"UPDATE rounds.rounds SET retention_until = now() - interval '1 second' WHERE rid = $1", rid); err != nil {
			t.Fatal(err)
		}
	}
	sys.services["round"].restart(t)
	sys.services["tally"].restart(t)
	eventually(t, "the purges", func() error {
		if n := count(t, "SELECT count(*) FROM rounds.rounds WHERE octet_length(ring) > 0 OR octet_length(pk_e) > 0"); n != 0 {
			return fmt.Errorf("%d rounds keep their ring or pk_E", n)
		}
		if n := count(t, "SELECT count(*) FROM submissions.published_feedback"); n != 0 {
			return fmt.Errorf("%d published items remain", n)
		}
		return nil
	})

	// The round still answers, with its state and nothing else.
	var result protocol.RoundResult
	status, raw := call(t, http.MethodGet, resultURL(rounds[0]), eve.token, nil, &result)
	if status != http.StatusOK {
		t.Fatalf("result past retention: %d %s", status, raw)
	}
	if result.Round.State != "published" || len(result.Round.Ring) != 0 || len(result.Round.EvaluatorKey) != 0 || len(result.Items) != 0 {
		t.Errorf("past retention the result still shows a ring, a key or items")
	}
}

// testLogs checks what the services wrote: submission-service only its start
// line, whatever it was sent (SR9), and no service an identity or an error.
func testLogs(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(sys.services["submission"].logs.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], `"msg":"listening"`) {
		t.Errorf("submission-service logged more than its start:\n%s", strings.Join(lines, "\n"))
	}
	for name, svc := range sys.services {
		logs := svc.logs.String()
		if strings.Contains(logs, "participant-") || strings.Contains(logs, "evaluator-") {
			t.Errorf("%s logged a subject", name)
		}
		if strings.Contains(logs, `"level":"ERROR"`) || strings.Contains(logs, `"level":"WARN"`) {
			t.Errorf("%s logged a failure", name)
		}
	}
}

// enroll enrolls m and fetches its key pair, as the participant client does
// after login.
func (m *member) enroll(t *testing.T) {
	t.Helper()
	var enrolled protocol.EnrollResponse
	if status, raw := call(t, http.MethodPost, sys.url("enrollment", enrollPath), m.token, nil, &enrolled); status != http.StatusCreated {
		t.Fatalf("enroll %s: %d %s", m.sub, status, raw)
	}
	var key protocol.KeyResponse
	if status, raw := call(t, http.MethodGet, sys.url("enrollment", keyPath), m.token, nil, &key); status != http.StatusOK {
		t.Fatalf("key of %s: %d %s", m.sub, status, raw)
	}
	if !bytes.Equal(key.PublicKey, enrolled.PublicKey) || len(key.SecretKey) == 0 {
		t.Fatalf("the key of %s does not match its enrollment", m.sub)
	}
	m.pk, m.sk = key.PublicKey, key.SecretKey
}

// item builds what the participant client sends for msg: the padded message
// sealed to pk_E under the round's header, and an LSAG signature over the
// round's ring in its link scope.
func (m *member) item(t *testing.T, info protocol.RoundInfo, msg string) protocol.SubmitRequest {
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
	ring := ringOf(t, info)
	signer := ring.Index(m.pk)
	if signer < 0 {
		t.Fatalf("%s is not in the ring", m.sub)
	}
	sigma, err := lsag.Scheme{}.Sign(protocol.SignedMessage(c), ring, lrs.Scope(protocol.TagLink, rid[:]), signer, m.sk)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SubmitRequest{Envelope: c, Signature: sigma}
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
	if status, raw := call(t, http.MethodPost, sys.url("round", roundsPath), e.token, req, &info); status != http.StatusCreated {
		t.Fatalf("create round: %d %s", status, raw)
	}
	hash := protocol.PKEHash(e.ek)
	if info.State != "scheduled" || !bytes.Equal(info.EvaluatorKey, e.ek) || !bytes.Equal(info.EvaluatorKeyHash, hash[:]) {
		t.Fatalf("the new round is %s, or shows another key", info.State)
	}
	return info
}

// open verifies and decrypts one published item as the evaluator client
// does, and returns its message and its linkage tag.
func (e *evaluator) open(t *testing.T, round protocol.RoundInfo, ring lrs.Ring, it protocol.Item) (string, lrs.Tag) {
	t.Helper()
	rid := roundID(t, round)
	tag, err := lsag.Scheme{}.Verify(protocol.SignedMessage(it.Envelope), ring, lrs.Scope(protocol.TagLink, rid[:]), it.Signature)
	if err != nil {
		t.Fatalf("a published item does not verify: %v", err)
	}
	if d := protocol.Receipt(it.Envelope, it.Signature); !bytes.Equal(d[:], it.Receipt) {
		t.Fatal("a published receipt is not H(c ‖ σ)")
	}
	env, err := protocol.ParseEnvelope(it.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if env.Header.RoundID != rid || env.Header.PKEHash != protocol.PKEHash(e.ek) {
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

// openRound restarts tally-worker, which opens the due round at once, and
// waits until round-service shows it open.
func openRound(t *testing.T, info protocol.RoundInfo, token string) {
	t.Helper()
	sys.services["tally"].restart(t)
	eventually(t, "the round opens", func() error {
		var open protocol.RoundInfo
		status, raw := call(t, http.MethodGet, sys.url("round", openPath), token, nil, &open)
		if status != http.StatusOK {
			return fmt.Errorf("%d %s", status, raw)
		}
		if open.RoundID != info.RoundID || open.State != "open" {
			return fmt.Errorf("round %s is %s", open.RoundID, open.State)
		}
		return nil
	})
}

// closeRound ends the round now instead of a day from now: as the postgres
// superuser it moves closes_at to the database clock, which only the test
// may do. Then it restarts tally-worker, which closes the round at once, and
// returns the result once the round reaches state.
func closeRound(t *testing.T, info protocol.RoundInfo, e *evaluator, state string) protocol.RoundResult {
	t.Helper()
	if _, err := sys.admin.Exec(context.Background(),
		"UPDATE rounds.rounds SET closes_at = now() WHERE rid = $1", roundID(t, info)); err != nil {
		t.Fatal(err)
	}
	sys.services["tally"].restart(t)
	var result protocol.RoundResult
	eventually(t, "the round closes", func() error {
		var r protocol.RoundResult
		status, raw := call(t, http.MethodGet, resultURL(info), e.token, nil, &r)
		if status != http.StatusOK {
			return fmt.Errorf("%d %s", status, raw)
		}
		if r.Round.State != state {
			return fmt.Errorf("the round is %s", r.Round.State)
		}
		result = r
		return nil
	})
	return result
}

// submit posts an item, as anyone may without a token, and checks the 202
// and the receipt. It returns the receipt.
func submit(t *testing.T, info protocol.RoundInfo, req protocol.SubmitRequest) []byte {
	t.Helper()
	var resp protocol.SubmitResponse
	if status, raw := call(t, http.MethodPost, feedbackURL(info), "", req, &resp); status != http.StatusAccepted {
		t.Fatalf("submit: %d %s", status, raw)
	}
	if d := protocol.Receipt(req.Envelope, req.Signature); !bytes.Equal(resp.Receipt, d[:]) {
		t.Fatal("the receipt is not H(c ‖ σ)")
	}
	return resp.Receipt
}

// checkShredded checks that a closed round left no k_eph and no staged row.
func checkShredded(t *testing.T, rid uuid.UUID) {
	t.Helper()
	if n := count(t, "SELECT count(*) FROM submissions.round_keys WHERE rid = $1", rid); n != 0 {
		t.Errorf("the closed round keeps its k_eph")
	}
	if n := count(t, "SELECT count(*) FROM submissions.staging WHERE rid = $1", rid); n != 0 {
		t.Errorf("the closed round keeps %d staged rows", n)
	}
}

// wantError checks an error answer: its status and its protocol code.
func wantError(t *testing.T, status int, raw []byte, wantStatus int, wantCode string) {
	t.Helper()
	var e protocol.APIError
	if status != wantStatus || json.Unmarshal(raw, &e) != nil || e.Code != wantCode {
		t.Fatalf("got %d %s; want %d %s", status, raw, wantStatus, wantCode)
	}
}

// count runs a count query as the database superuser.
func count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := sys.admin.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// eventually retries check for up to 30 seconds and fails the test with its
// last error.
func eventually(t *testing.T, what string, check func() error) {
	t.Helper()
	if err := waitFor(30*time.Second, check); err != nil {
		t.Fatalf("%s: %v", what, err)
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

// ringOf rebuilds the round's ring in its canonical order.
func ringOf(t *testing.T, info protocol.RoundInfo) lrs.Ring {
	t.Helper()
	ring, err := lrs.NewRing(info.Ring, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// feedbackURL is where items for the round are submitted.
func feedbackURL(info protocol.RoundInfo) string {
	return sys.url("submission", "/api/submit/v1/rounds/"+info.RoundID+"/feedback")
}

// resultURL is where the round's Evaluator reads its result.
func resultURL(info protocol.RoundInfo) string {
	return sys.url("round", roundsPath+"/"+info.RoundID+"/result")
}
