//go:build e2e

package e2e

import (
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"testing"
	"time"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/keyfile"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// threshold is the stack's t (compose.yml).
const threshold = 3

// TestRounds runs two rounds through the stack with the realm's twelve
// Participants: one reaches t = 3 signers and is published, the other has two
// and is discarded. While each round is open it tries the attacks of the
// spec's security requirements against the live services.
func TestRounds(t *testing.T) {
	all := enrolled(t)
	eve := newEvaluator(t)
	published := t.Run("publish", func(t *testing.T) { testPublish(t, eve, all) })
	if !published {
		return
	}
	t.Run("discard", func(t *testing.T) { testDiscard(t, eve, all) })
}

// firstRound is the published round and what member 0 sent in it, which the
// discard round compares tags with (SR5).
var firstRound struct {
	info protocol.RoundInfo
	tag  lrs.Tag
}

// testPublish runs the round that is published: three members send four
// items, and the Evaluator verifies and decrypts all of them.
func testPublish(t *testing.T, eve *evaluator, all []*member) {
	// SR4: round-service takes a public key only, never a key file.
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	status, raw := call(t, http.MethodPost, evaluatorSite+roundsPath, eve.token,
		protocol.CreateRoundRequest{OpensAt: now, ClosesAt: now.Add(roundSpan), EvaluatorKey: keyfile.Encode(dk)}, nil)
	wantError(t, status, raw, http.StatusUnprocessableEntity, protocol.CodeInvalidKey)

	info := eve.createRound(t)
	enrolledCount, err := strconv.Atoi(mustSQL(t, "SELECT count(*) FROM enrollment.public_keys"))
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Ring) != enrolledCount || len(info.Ring) < participants {
		t.Fatalf("the ring has %d members, want all %d enrolled", len(info.Ring), enrolledCount)
	}
	items := []struct {
		m   *member
		msg string
	}{
		{all[0], "The lectures were clear."},
		{all[1], "More exercises, please."},
		{all[2], "The lab sessions ran late."},
		{all[0], "The slides came out too late."},
	}
	reqs := make([]protocol.SubmitRequest, len(items))
	for i, it := range items {
		reqs[i] = it.m.item(t, info, it.msg)
	}

	// Nothing is taken before tally-worker opens the round.
	status, raw = call(t, http.MethodPost, feedbackURL(info), "", reqs[0], nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundNotOpen)
	openRound(t, info, all[0].token)

	// SR1: every item is sent with no token, cookie or account.
	sent := map[string]string{} // message by receipt
	for i, req := range reqs {
		sent[string(submit(t, info, req))] = items[i].msg
	}
	firstRound.info, firstRound.tag = info, tagOf(t, info, reqs[0])

	wantCount(t, info, "open", len(reqs))

	// NFR4: the invalid items are stored and counted too, until the close.
	stored := len(reqs) + attackOpenRound(t, info, all, reqs)
	wantCount(t, info, "open", stored)
	checkStaging(t, info, reqs, stored)

	result := closeRound(t, info, eve, "published")
	wantCount(t, info, "published", len(items))
	if result.Threshold != threshold || len(result.Items) != len(items) {
		t.Fatalf("result: t = %d, %d items; want t = %d, %d items", result.Threshold, len(result.Items), threshold, len(items))
	}
	got, authors := map[string]string{}, map[string]bool{}
	for _, it := range result.Items {
		msg, tag := eve.open(t, result.Round, it)
		got[string(it.Receipt)] = msg
		authors[string(tag)] = true
	}
	if !maps.Equal(got, sent) {
		t.Errorf("the decrypted items do not match the submitted ones")
	}
	if len(authors) != threshold {
		t.Errorf("%d distinct authors, want %d", len(authors), threshold)
	}

	// SR7: a Participant cannot read the result; SR8: a closed round takes
	// nothing more.
	status, _ = call(t, http.MethodGet, resultURL(info), all[0].token, nil, nil)
	if status != http.StatusForbidden {
		t.Errorf("a Participant read a result: %d, want 403", status)
	}
	status, raw = call(t, http.MethodPost, feedbackURL(info), "", all[3].item(t, info, "Too late."), nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeRoundNotOpen)
	checkShredded(t, info)
}

// attackOpenRound tries, against the open round, what the security
// requirements forbid. reqs were all accepted. An item whose signature is
// invalid is stored like any other and dropped when the round closes: that the
// result holds only reqs proves it (SR2, SR3). It returns how many it stored.
func attackOpenRound(t *testing.T, info protocol.RoundInfo, all []*member, reqs []protocol.SubmitRequest) int {
	t.Helper()
	// SR8: the same item twice.
	status, raw := call(t, http.MethodPost, feedbackURL(info), "", reqs[1], nil)
	wantError(t, status, raw, http.StatusConflict, protocol.CodeDuplicate)

	// SR2: an outsider swaps itself into the ring in place of a member.
	pk, sk, err := lsag.Scheme{}.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	replaced := info.Ring[0]
	swapped := make([][]byte, 0, len(info.Ring))
	for _, k := range info.Ring {
		if !bytes.Equal(k, replaced) {
			swapped = append(swapped, k)
		}
	}
	ring, err := lrs.NewRing(append(swapped, pk), lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	submit(t, info, signWith(t, info, sealed(t, info, "Not a member."), ring, pk, sk))

	// SR2, SR3: one flipped bit in σ or in the ciphertext.
	flipped := func() protocol.SubmitRequest {
		r := all[4].item(t, info, "Flip me.")
		return protocol.SubmitRequest{Envelope: bytes.Clone(r.Envelope), Signature: bytes.Clone(r.Signature)}
	}
	r := flipped()
	r.Signature[len(r.Signature)-1] ^= 1
	submit(t, info, r)
	r = flipped()
	r.Envelope[len(r.Envelope)-1] ^= 1
	submit(t, info, r)

	// One in the header names another round or key: it is refused at once.
	r = flipped()
	r.Envelope[20] ^= 1
	status, raw = call(t, http.MethodPost, feedbackURL(info), "", r, nil)
	wantError(t, status, raw, http.StatusBadRequest, protocol.CodeInvalidHeader)

	// The body limit: one byte over SUBMIT_MAX_BYTES is refused by Caddy.
	resp := send(t, stack.client, http.MethodPost, feedbackURL(info), "", bytes.NewReader(make([]byte, 64001)))
	readBody(t, resp)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("a 64001-byte body: %d, want 413", resp.StatusCode)
	}
	return 3
}

// checkStaging checks the open round's staged rows (SR9): one per stored item,
// a random record ID, and none holds the bytes of an item of reqs in the clear.
func checkStaging(t *testing.T, info protocol.RoundInfo, reqs []protocol.SubmitRequest, stored int) {
	t.Helper()
	rid := "rid=" + info.RoundID
	if n := mustSQL(t, "SELECT count(*) FROM submissions.staging WHERE rid = :'rid'", rid); n != strconv.Itoa(stored) {
		t.Errorf("%s staged rows, want %d", n, stored)
	}
	if n := mustSQL(t, "SELECT count(*) FROM submissions.staging WHERE rid = :'rid' AND uuid_extract_version(rec_id) <> 4", rid); n != "0" {
		t.Errorf("%s record IDs are not UUIDv4", n)
	}
	for _, req := range reqs {
		// The signature's first 64 bytes and the envelope's last 64 are
		// random-looking: finding either in a blob means it is not encrypted.
		for _, part := range [][]byte{req.Signature[:64], req.Envelope[len(req.Envelope)-64:]} {
			n := mustSQL(t, "SELECT count(*) FROM submissions.staging WHERE position(decode(:'part', 'hex') IN blob) > 0", "part="+hex.EncodeToString(part))
			if n != "0" {
				t.Fatal("a staged row holds an item in the clear")
			}
		}
	}
	if n := mustSQL(t, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'submissions' AND (data_type LIKE 'time%' OR data_type IN ('date', 'interval'))`); n != "0" {
		t.Errorf("the submissions schema has %s time columns", n)
	}
}

// testDiscard runs the round that is discarded: two members send three
// items, below t = 3 signers. A forged item of a third does not count.
func testDiscard(t *testing.T, eve *evaluator, all []*member) {
	info := eve.createRound(t)
	openRound(t, info, all[0].token)
	first := all[0].item(t, info, "First thought.")
	submit(t, info, first)
	submit(t, info, all[0].item(t, info, "Second thought."))
	submit(t, info, all[5].item(t, info, "Short and sweet."))
	forged := all[6].item(t, info, "Third signer?")
	forged.Signature[len(forged.Signature)-1] ^= 1
	submit(t, info, forged)
	wantCount(t, info, "open", 4)

	// SR5: the same member's tags differ from one round to the next.
	if bytes.Equal(tagOf(t, info, first), firstRound.tag) {
		t.Error("a member has the same linkage tag in two rounds")
	}

	result := closeRound(t, info, eve, "discarded")
	wantCount(t, info, "discarded", 0)
	if len(result.Items) != 0 {
		t.Errorf("a discarded round shows %d items", len(result.Items))
	}
	checkShredded(t, info)
	if n := mustSQL(t, "SELECT count(*) FROM submissions.published_feedback WHERE rid = :'rid'", "rid="+info.RoundID); n != "0" {
		t.Errorf("a discarded round has %s published rows", n)
	}
}

// openRound restarts tally-worker, which opens the due round at once, and
// waits until round-service shows it open to a Participant.
func openRound(t *testing.T, info protocol.RoundInfo, token string) {
	t.Helper()
	restartTally(t)
	eventually(t, "the round opens", func() error {
		var open protocol.RoundInfo
		status, raw := call(t, http.MethodGet, participantSite+openPath, token, nil, &open)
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
	mustSQL(t, "UPDATE rounds.rounds SET closes_at = now() WHERE rid = :'rid'", "rid="+info.RoundID)
	restartTally(t)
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

// submit posts an item with no token and checks the 202 and the receipt. It
// returns the receipt.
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
func checkShredded(t *testing.T, info protocol.RoundInfo) {
	t.Helper()
	rid := "rid=" + info.RoundID
	if n := mustSQL(t, "SELECT count(*) FROM submissions.round_keys WHERE rid = :'rid'", rid); n != "0" {
		t.Errorf("the closed round keeps its k_eph")
	}
	if n := mustSQL(t, "SELECT count(*) FROM submissions.staging WHERE rid = :'rid'", rid); n != "0" {
		t.Errorf("the closed round keeps %s staged rows", n)
	}
}

// feedbackURL is where items for the round are submitted.
func feedbackURL(info protocol.RoundInfo) string {
	return participantSite + "/api/submit/v1/rounds/" + info.RoundID + "/feedback"
}

// resultURL is where the round's Evaluator reads its result.
func resultURL(info protocol.RoundInfo) string {
	return evaluatorSite + roundsPath + "/" + info.RoundID + "/result"
}
