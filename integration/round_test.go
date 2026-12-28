package integration

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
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
	viewerPath = "/api/viewer/v1/rounds"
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

// TestRoundLifecycle runs three rounds through the five services: one that
// reaches the threshold and is published, one that does not and is discarded,
// and one discarded at its opening, because too few Participants are enrolled.
// Then it moves all of them past retention and checks that nothing is left.
// Each step needs the ones before it, so a failure stops the run.
func TestRoundLifecycle(t *testing.T) {
	members := make([]*member, rMin+3)
	for i := range members {
		sub := fmt.Sprintf("participant-%d", i)
		members[i] = &member{sub: sub, token: sys.issuer.token(sub, "participant")}
	}
	eve := &evaluator{sub: "evaluator-eve", token: sys.issuer.token("evaluator-eve", "evaluator")}
	mallory := sys.issuer.token("evaluator-mallory", "evaluator")

	var rounds [3]protocol.RoundInfo
	steps := []struct {
		name string
		run  func(t *testing.T)
	}{
		{"enroll", func(t *testing.T) { testEnroll(t, members[:rMin+1], eve) }},
		{"length", func(t *testing.T) { testLength(t, eve) }},
		{"publish", func(t *testing.T) { rounds[0] = testPublish(t, eve, mallory, members) }},
		{"discard", func(t *testing.T) { rounds[1] = testDiscard(t, eve, members) }},
		{"too few", func(t *testing.T) { rounds[2] = testTooFew(t, eve, members) }},
		{"retention", func(t *testing.T) { testRetention(t, eve, rounds[:]...) }},
		{"logs", testLogs},
	}
	for _, s := range steps {
		if !t.Run(s.name, s.run) {
			return
		}
	}
}

// testEnroll enrolls members. A second enrollment, a key read or a departure
// before enrolling and an Evaluator's token are refused.
func testEnroll(t *testing.T, members []*member, eve *evaluator) {
	status, raw := call(t, http.MethodGet, sys.url("enrollment", keyPath), members[0].token, nil, nil)
	wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)
	status, raw = call(t, http.MethodDelete, sys.url("enrollment", enrollPath), members[0].token, nil, nil)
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

// testLength checks the bounds of a round's length: from 24 hours to 90 days.
func testLength(t *testing.T, eve *evaluator) {
	opens := time.Now().Add(10 * 24 * time.Hour)
	_, ek := newRoundKey(t)
	for _, tc := range []struct {
		span time.Duration
		code string
	}{
		{minSpan - time.Second, protocol.CodeRoundTooShort},
		{90*24*time.Hour + time.Second, protocol.CodeRoundTooLong},
	} {
		req := protocol.CreateRoundRequest{OpensAt: opens, ClosesAt: opens.Add(tc.span), EvaluatorKey: ek}
		status, raw := call(t, http.MethodPost, sys.url("round", roundsPath), eve.token, req, nil)
		wantError(t, status, raw, http.StatusUnprocessableEntity, tc.code)
	}
	req := protocol.CreateRoundRequest{OpensAt: opens, ClosesAt: opens.Add(90 * 24 * time.Hour), EvaluatorKey: ek}
	var info protocol.RoundInfo
	if status, raw := call(t, http.MethodPost, sys.url("round", roundsPath), eve.token, req, &info); status != http.StatusCreated {
		t.Fatalf("a round of 90 days: %d %s", status, raw)
	}
	// Nobody can cancel a round: only the superuser can make room for the next.
	if _, err := sys.admin.Exec(context.Background(), "DELETE FROM rounds.rounds WHERE rid = $1", roundID(t, info)); err != nil {
		t.Fatal(err)
	}
}

// testPublish runs a round in which three members submit four items, so it
// reaches t = 3 and is published. Its ring is whoever is enrolled when it opens,
// and its t the one it was created with. A forged fifth item is counted while
// the round is open (NFR4) and dropped when it closes. The Evaluator then
// verifies and decrypts every item. It returns the round.
func testPublish(t *testing.T, eve *evaluator, mallory string, members []*member) protocol.RoundInfo {
	created := eve.createRound(t)
	rid := roundID(t, created)

	// Between the creation and the opening, one Participant joins and one leaves.
	joined, gone, late := members[rMin+1], members[5], members[rMin+2]
	joined.enroll(t)
	gone.leave(t)

	// Until tally-worker opens the round, nothing can be submitted to it.
	guess := created
	for _, m := range members[:rMin+1] {
		guess.Ring = append(guess.Ring, m.pk)
	}
	status, raw := call(t, http.MethodPost, feedbackURL(created), "", members[0].item(t, guess, "Too early."), nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundNotOpen)
	status, raw = call(t, http.MethodGet, sys.url("round", openPath), members[0].token, nil, nil)
	wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)

	info := openRound(t, created, members[0].token)
	if len(info.Ring) != rMin+1 || !inRing(info, joined) || inRing(info, gone) {
		t.Fatalf("the ring has %d members, want the %d enrolled at the opening", len(info.Ring), rMin+1)
	}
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

	// While the round is open nobody enrolls or leaves, and a new t is for later
	// rounds only.
	wantCount(t, info, "open", 0)
	sys.services["round"].set(t, "T", "4")
	status, raw = call(t, http.MethodPost, sys.url("enrollment", enrollPath), late.token, nil, nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundIsOpen)
	status, raw = call(t, http.MethodDelete, sys.url("enrollment", enrollPath), members[4].token, nil, nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundIsOpen)

	sent := map[string]string{} // message by receipt
	for i, req := range reqs {
		sent[string(submit(t, info, req))] = items[i].msg
	}
	status, raw = call(t, http.MethodPost, feedbackURL(info), "", reqs[1], nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeDuplicate)
	wantCount(t, info, "open", len(reqs))

	// NFR4: a forged item is stored and counted like any other.
	submit(t, info, forge(reqs[2]))
	wantCount(t, info, "open", len(reqs)+1)

	// SR9: the staged rows carry no time and random record IDs.
	if n := count(t, "SELECT count(*) FROM submissions.staging WHERE rid = $1", rid); n != len(reqs)+1 {
		t.Errorf("%d staged rows, want %d", n, len(reqs)+1)
	}
	if n := count(t, "SELECT count(*) FROM submissions.staging WHERE rid = $1 AND uuid_extract_version(rec_id) <> 4", rid); n != 0 {
		t.Errorf("%d record IDs are not UUIDv4", n)
	}
	if n := count(t, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'submissions' AND (data_type LIKE 'time%' OR data_type IN ('date', 'interval'))`); n != 0 {
		t.Errorf("the submissions schema has %d time columns", n)
	}
	checkPublicRound(t, info, eve, len(reqs)+1, threshold)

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

	// Anyone sees the same items, in the same order, and no forged one.
	wantCount(t, info, "published", len(items))
	page := publicRecords(t, info)
	if len(page.Staged) != 0 || !slices.EqualFunc(page.Items, result.Items, func(a, b protocol.Item) bool {
		return bytes.Equal(a.Receipt, b.Receipt) && bytes.Equal(a.Envelope, b.Envelope) && bytes.Equal(a.Signature, b.Signature)
	}) {
		t.Errorf("the public page shows %d items and %d staged records, not the Evaluator's %d items", len(page.Items), len(page.Staged), len(result.Items))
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

// testDiscard runs a round created with t = 4, in which three members submit
// four items: tally-worker discards it and publishes nothing. Neither a forged
// item of a fourth member nor setting t back to 3 changes that. It returns the
// round.
func testDiscard(t *testing.T, eve *evaluator, members []*member) protocol.RoundInfo {
	created := eve.createRound(t) // round-service still has T=4
	sys.services["round"].set(t, "T", strconv.Itoa(threshold))
	info := openRound(t, created, members[3].token)
	submit(t, info, members[3].item(t, info, "First thought."))
	submit(t, info, members[3].item(t, info, "Second thought."))
	submit(t, info, members[4].item(t, info, "Short and sweet."))
	submit(t, info, members[rMin+1].item(t, info, "Third signer."))
	submit(t, info, forge(members[6].item(t, info, "Fourth signer?")))
	wantCount(t, info, "open", 5)
	checkPublicRound(t, info, eve, 5, 4)

	result := closeRound(t, info, eve, "discarded")
	wantCount(t, info, "discarded", 0)
	if page := publicRecords(t, info); len(page.Items)+len(page.Staged) != 0 {
		t.Error("the public page shows records of a discarded round")
	}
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

// testTooFew creates a round while enough Participants are enrolled, then lets
// all but nine leave: tally-worker discards the round instead of opening it.
// The next round may take the same time. It returns the discarded round.
func testTooFew(t *testing.T, eve *evaluator, members []*member) protocol.RoundInfo {
	info := eve.createRound(t)
	left := []*member{members[0], members[1]} // of rMin+1 enrolled
	for _, m := range left {
		m.leave(t)
	}
	sys.services["tally"].restart(t)
	wantCount(t, info, "discarded", 0)
	status, raw := call(t, http.MethodGet, sys.url("round", openPath), members[3].token, nil, nil)
	wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)
	checkShredded(t, roundID(t, info))

	// With nine enrolled no round can be created at all.
	_, ek := newRoundKey(t)
	now := time.Now()
	req := protocol.CreateRoundRequest{OpensAt: now, ClosesAt: now.Add(roundSpan), EvaluatorKey: ek}
	status, raw = call(t, http.MethodPost, sys.url("round", roundsPath), eve.token, req, nil)
	wantError(t, status, raw, http.StatusUnprocessableEntity, protocol.CodeRingTooSmall)

	for _, m := range left {
		m.enroll(t)
	}
	next := openRound(t, eve.createRound(t), members[3].token)
	closeRound(t, next, eve, "discarded")
	return info
}

// testRetention moves every round past retention_until and restarts the two
// services that purge: tally-worker deletes the published items, then
// round-service the rounds (NFR2). Both purges run at start, then every hour.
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
	// round-service deletes the discarded rounds, but not yet the published one,
	// whose items are still there.
	sys.services["round"].restart(t)
	eventually(t, "the purge of the discarded round", func() error {
		if n := count(t, "SELECT count(*) FROM rounds.rounds WHERE rid = $1", roundID(t, rounds[1])); n != 0 {
			return errors.New("it is still there")
		}
		return nil
	})
	if n := count(t, "SELECT count(*) FROM rounds.rounds WHERE rid = $1", roundID(t, rounds[0])); n != 1 {
		t.Error("round-service deleted a round before its items")
	}
	for _, purge := range []struct{ service, table string }{
		{"tally", "submissions.published_feedback"},
		{"round", "rounds.rounds"},
	} {
		sys.services[purge.service].restart(t)
		eventually(t, "the purge of "+purge.table, func() error {
			ids := make([]uuid.UUID, len(rounds))
			for i, info := range rounds {
				ids[i] = roundID(t, info)
			}
			if n := count(t, "SELECT count(*) FROM "+purge.table+" WHERE rid = ANY($1)", ids); n != 0 {
				return fmt.Errorf("%d rows remain", n)
			}
			return nil
		})
	}

	// Neither the Evaluator nor the public finds the rounds any more.
	for _, info := range rounds {
		status, raw := call(t, http.MethodGet, resultURL(info), eve.token, nil, nil)
		wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)
		eventually(t, "the public page forgets the round", func() error {
			if status, raw := call(t, http.MethodGet, publicURL(info, ""), "", nil, nil); status != http.StatusNotFound {
				return fmt.Errorf("%d %s", status, raw)
			}
			return nil
		})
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

// leave deletes m's key pair, as the participant client does between rounds:
// the key is gone, and there is nothing left to leave.
func (m *member) leave(t *testing.T) {
	t.Helper()
	if status, raw := call(t, http.MethodDelete, sys.url("enrollment", enrollPath), m.token, nil, nil); status != http.StatusNoContent {
		t.Fatalf("leave %s: %d %s", m.sub, status, raw)
	}
	status, raw := call(t, http.MethodGet, sys.url("enrollment", keyPath), m.token, nil, nil)
	wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)
	status, raw = call(t, http.MethodDelete, sys.url("enrollment", enrollPath), m.token, nil, nil)
	wantError(t, status, raw, http.StatusNotFound, protocol.CodeNotFound)
	if n := count(t, "SELECT count(*) FROM enrollment.participant_keys WHERE sub = $1", m.sub); n != 0 {
		t.Errorf("%s left and still has %d keys", m.sub, n)
	}
}

// forge returns req with one bit of its signature flipped: every size and
// header is right, so only the check at the close can tell.
func forge(req protocol.SubmitRequest) protocol.SubmitRequest {
	sig := bytes.Clone(req.Signature)
	sig[len(sig)-1] ^= 1
	return protocol.SubmitRequest{Envelope: req.Envelope, Signature: sig}
}

// wantCount waits until the viewer, which needs no token, shows the round in
// state with n items (NFR4). The replica and the viewer's cache are a moment
// behind the main server.
func wantCount(t *testing.T, info protocol.RoundInfo, state string, n int) {
	t.Helper()
	eventually(t, "the live count", func() error {
		var got protocol.RoundCount
		if status, raw := call(t, http.MethodGet, publicURL(info, "/count"), "", nil, &got); status != http.StatusOK {
			return fmt.Errorf("%d %s", status, raw)
		}
		if want := (protocol.RoundCount{RoundID: info.RoundID, State: state, Count: n}); got != want {
			return fmt.Errorf("got %+v, want %+v", got, want)
		}
		return nil
	})
}

// checkPublicRound checks what anyone sees of an open round (FR7): the
// parameters and the roster of info, its threshold, n encrypted records, and
// nothing that names the Evaluator or a Participant.
func checkPublicRound(t *testing.T, info protocol.RoundInfo, eve *evaluator, n, threshold int) {
	t.Helper()
	var got protocol.RoundInfo
	status, raw := call(t, http.MethodGet, publicURL(info, ""), "", nil, &got)
	if status != http.StatusOK {
		t.Fatalf("the public round: %d %s", status, raw)
	}
	if got.State != "open" || !got.OpensAt.Equal(info.OpensAt) || !got.ClosesAt.Equal(info.ClosesAt) ||
		!bytes.Equal(got.EvaluatorKey, info.EvaluatorKey) || !bytes.Equal(got.EvaluatorKeyHash, info.EvaluatorKeyHash) ||
		!slices.EqualFunc(got.Ring, info.Ring, bytes.Equal) {
		t.Errorf("the public round differs from the one the Evaluator created: %s", raw)
	}
	var list []protocol.PublicRound
	status, rawList := call(t, http.MethodGet, sys.url("viewer", viewerPath), "", nil, &list)
	i := slices.IndexFunc(list, func(r protocol.PublicRound) bool { return r.RoundID == info.RoundID })
	if status != http.StatusOK || i < 0 || list[i].Count != n || list[i].RingSize != len(info.Ring) || list[i].Threshold != threshold {
		t.Errorf("the public list: %d %s", status, rawList)
	}
	if all := string(raw) + string(rawList); strings.Contains(all, eve.sub) || strings.Contains(all, "participant-") {
		t.Error("the public API names a user")
	}
	page := publicRecords(t, info)
	if len(page.Staged) != n || len(page.Items) != 0 {
		t.Errorf("the public page shows %d staged records and %d items, want %d and 0", len(page.Staged), len(page.Items), n)
	}
}

// publicRecords reads a round's first page of records, which holds all of them
// in these tests.
func publicRecords(t *testing.T, info protocol.RoundInfo) protocol.RecordPage {
	t.Helper()
	var page protocol.RecordPage
	if status, raw := call(t, http.MethodGet, publicURL(info, "/records"), "", nil, &page); status != http.StatusOK {
		t.Fatalf("the public records: %d %s", status, raw)
	}
	if page.Next != "" {
		t.Errorf("the page of %d records names a next one", len(page.Staged)+len(page.Items))
	}
	return page
}

// publicURL is a viewer route of the round: "", "/count" or "/records".
func publicURL(info protocol.RoundInfo, route string) string {
	return sys.url("viewer", viewerPath+"/"+info.RoundID+route)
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

// newRoundKey draws a round's key pair, as the evaluator client does, and
// returns its key file and pk_E.
func newRoundKey(t *testing.T) (seed, ek []byte) {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	return keyfile.Encode(dk), dk.EncapsulationKey().Bytes()
}

// createRound creates a round with a new key pair that opens now and lasts
// roundSpan. It has no ring until tally-worker opens it.
func (e *evaluator) createRound(t *testing.T) protocol.RoundInfo {
	t.Helper()
	e.seed, e.ek = newRoundKey(t)
	now := time.Now()
	req := protocol.CreateRoundRequest{OpensAt: now, ClosesAt: now.Add(roundSpan), EvaluatorKey: e.ek}
	var info protocol.RoundInfo
	if status, raw := call(t, http.MethodPost, sys.url("round", roundsPath), e.token, req, &info); status != http.StatusCreated {
		t.Fatalf("create round: %d %s", status, raw)
	}
	hash := protocol.PKEHash(e.ek)
	if info.State != "scheduled" || !bytes.Equal(info.EvaluatorKey, e.ek) || !bytes.Equal(info.EvaluatorKeyHash, hash[:]) || len(info.Ring) != 0 {
		t.Fatalf("the new round is %s with %d ring members, or shows another key", info.State, len(info.Ring))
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

// inRing reports whether m's key is in the round's ring.
func inRing(info protocol.RoundInfo, m *member) bool {
	return slices.ContainsFunc(info.Ring, func(pk []byte) bool { return bytes.Equal(pk, m.pk) })
}

// openRound restarts tally-worker, which opens the due round at once, waits
// until round-service shows it open, and returns it with its ring.
func openRound(t *testing.T, info protocol.RoundInfo, token string) protocol.RoundInfo {
	t.Helper()
	sys.services["tally"].restart(t)
	var open protocol.RoundInfo
	eventually(t, "the round opens", func() error {
		status, raw := call(t, http.MethodGet, sys.url("round", openPath), token, nil, &open)
		if status != http.StatusOK {
			return fmt.Errorf("%d %s", status, raw)
		}
		if open.RoundID != info.RoundID || open.State != "open" {
			return fmt.Errorf("round %s is %s", open.RoundID, open.State)
		}
		return nil
	})
	return open
}

// closeRound ends the round now instead of a day from now: as the postgres
// superuser it moves closes_at to the database clock, which only the test
// may do. Until tally-worker closes the round, it shows as closing. The test
// starts it again, which closes the round at once, and returns the result once
// the round reaches state.
func closeRound(t *testing.T, info protocol.RoundInfo, e *evaluator, state string) protocol.RoundResult {
	t.Helper()
	sys.services["tally"].halt()
	if _, err := sys.admin.Exec(context.Background(),
		"UPDATE rounds.rounds SET closes_at = now() WHERE rid = $1", roundID(t, info)); err != nil {
		t.Fatal(err)
	}
	if status, raw := call(t, http.MethodGet, resultURL(info), e.token, nil, nil); status != http.StatusOK || !strings.Contains(string(raw), `"state":"closing"`) {
		t.Errorf("past closes_at the round is not closing: %d %s", status, raw)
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
