//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	cdplog "github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// TestBrowser runs one round through the real pages in headless Chromium:
// the Evaluator creates it and saves its key file, three Participants send
// feedback from their own browsers, and after the close the Evaluator reads
// the result with the key file. Before that, somebody new signs in for the first
// time, sets a password and enrolls. A visitor who never signs in sees the count
// rise with each item (NFR4) and, after the close, the receipts (FR7). Then a
// Participant leaves and enrolls again. The submissions must go out with no
// token and no cookie (SR1), and no page may log an error, such as a blocked
// resource under the Content Security Policy.
//
// Two failures are staged in the page itself: the server fails to take an item,
// which must then wait there to be sent again, and an access token expires,
// which the page must renew.
//
// CHROMIUM, if set, is the browser to run; otherwise chromedp looks for one.
func TestBrowser(t *testing.T) {
	enrolled(t) // the ring needs R_MIN enrolled Participants
	b := newBrowsers(t)

	// The newcomer's first sign-in.
	n := b.start(t)
	b.signIn(n, t, participantSite, newcomer, newcomerPassword)
	b.do(n, t,
		chromedp.WaitVisible(css("#password-new")),
		chromedp.SendKeys(css("#password-new"), password),
		chromedp.SendKeys(css("#password-confirm"), password),
		chromedp.Click(css("[type=submit]")),
		chromedp.WaitVisible(css("#enroll")),
		chromedp.Click(css("#enroll-button")),
		chromedp.WaitVisible(css("#leave")),
	)

	// The Evaluator creates the round and saves its key file.
	eve := b.open(t, evaluatorSite, evaluatorName)
	keyDir := t.TempDir()
	if _, err := chromedp.CallBrowser(eve, browser.SetDownloadBehavior, browser.SetDownloadBehaviorParams{
		Behavior: browser.SetDownloadBehaviorBehaviorAllow, DownloadPath: keyDir,
	}); err != nil {
		t.Fatal(err)
	}
	// The form takes whole minutes. The round opens at the next one, so that
	// it cannot overlap a round that closed earlier in this minute.
	opens := time.Now().Truncate(time.Minute).Add(time.Minute)
	b.do(eve, t,
		chromedp.Click(css("#new-round")),
		chromedp.WaitVisible(css("#create")),
		chromedp.SetValue(css("#opens-at"), opens.Format("2006-01-02T15:04")),
		chromedp.SetValue(css("#closes-at"), opens.Add(roundSpan).Format("2006-01-02T15:04")),
		chromedp.Click(css("#make-key")),
		chromedp.WaitVisible(css("#key-step")),
	)
	fingerprint := b.text(eve, t, "#new-fingerprint")
	b.do(eve, t, chromedp.Click(css("#save-key")))
	keyFile := waitKeyFile(t, keyDir)
	b.do(eve, t,
		chromedp.Click(css("#saved")),
		chromedp.Click(css("#create-round")),
		chromedp.WaitVisible(css("#created")),
	)
	rid := b.text(eve, t, "#created-rid")
	if fingerprint == "" || rid == "" {
		t.Fatal("the page shows no fingerprint or round ID")
	}
	endOnCleanup(t, rid)
	// Rather than wait for the next minute, the test opens the round now.
	mustSQL(t, "UPDATE rounds.rounds SET opens_at = now() WHERE rid = :'rid'", "rid="+rid)
	restartAndSettle(t, rid, "open")

	// Anyone may watch: this browser never signs in.
	visitor := b.start(t)
	b.watch(visitor, t, rid, "0", time.Minute)

	// Three Participants check the fingerprint and send one item each.
	messages, receipts := make([]string, 3), make([]string, 3)
	for i := range messages {
		user := participantName(i + 1)
		messages[i] = fmt.Sprintf("Browser feedback from Participant %d.", i+1)
		p := b.open(t, participantSite, user)
		b.do(p, t, chromedp.WaitVisible(css("#write")))
		if shown := b.text(p, t, "#fingerprint"); shown != fingerprint {
			t.Errorf("%s sees fingerprint %q, the Evaluator %q", user, shown, fingerprint)
		}
		b.do(p, t, chromedp.SendKeys(css("#message"), messages[i]))
		if i == 0 {
			b.eval(p, t, failOnce("/api/submit/", http.StatusBadGateway))
			b.do(p, t,
				chromedp.Click(css("#send")),
				chromedp.WaitVisible(css("#retry")),
				chromedp.Click(css("#retry-button")),
			)
		} else {
			b.do(p, t, chromedp.Click(css("#send")))
		}
		b.do(p, t, chromedp.WaitVisible(css("#sent")))
		receipts[i] = b.text(p, t, "#receipt")
		b.live(visitor, t, strconv.Itoa(i+1), 2*time.Second)
		if receipts[i] == "" || b.eval(p, t, `!document.getElementById("receipt-warning").hidden`) {
			t.Errorf("%s got no receipt, or one that differs from its own", user)
		}
	}

	// The visitor's page asks for the count every second: it must not while a
	// container restarts (see navigate).
	navigate(visitor, t, "about:blank")

	// The round closes; the Evaluator opens the result with the key file.
	mustSQL(t, "UPDATE rounds.rounds SET closes_at = now() WHERE rid = :'rid'", "rid="+rid)
	restartAndSettle(t, rid, "published")
	b.do(eve, t,
		chromedp.Click(css("#created-back")),
		chromedp.WaitVisible(css("#rounds")),
	)
	clicked := b.eval(eve, t, fmt.Sprintf(`(() => {
		for (const tr of document.querySelectorAll("#round-list tr")) {
			if (tr.children[3].textContent === %q) { tr.querySelector("button").click(); return true; }
		}
		return false;
	})()`, fingerprint))
	if !clicked {
		t.Fatal("the round list does not show the new round")
	}
	b.do(eve, t,
		chromedp.WaitVisible(css("#open-key")),
		chromedp.SetUploadFiles(css("#key-file"), []string{keyFile}),
		chromedp.WaitVisible(css("#download-csv")),
	)
	output := b.text(eve, t, "#output")
	if !strings.Contains(output, "3 items from 3 authors") {
		t.Errorf("the result reads %q", output)
	}
	for _, msg := range messages {
		if !strings.Contains(output, msg) {
			t.Errorf("the result does not show %q", msg)
		}
	}

	// The visitor finds every receipt among the published items.
	b.watch(visitor, t, rid, "3", time.Minute)
	b.do(visitor, t, chromedp.WaitVisible(css("#records details")))
	records := b.text(visitor, t, "#records")
	for i, receipt := range receipts {
		if !strings.Contains(records, strings.ReplaceAll(receipt, " ", "")) {
			t.Errorf("the public page does not show receipt %d, %s", i+1, receipt)
		}
	}

	// Between rounds a Participant may leave, after confirming, and come back,
	// even if their access token expired meanwhile.
	p := b.open(t, participantSite, participantName(participants))
	members = nil // this one is about to get a new key
	b.do(p, t, chromedp.WaitVisible(css("#leave")))
	b.eval(p, t, `(() => { window.confirm = () => (window.asked = true); return true; })()`)
	b.eval(p, t, failOnce(enrollPath, http.StatusUnauthorized))
	b.do(p, t, chromedp.Click(css("#leave-button")), chromedp.WaitVisible(css("#enroll")))
	if !b.eval(p, t, `performance.getEntriesByType("resource").filter((e) => e.name.endsWith("/token")).length === 2`) {
		t.Error("the page did not renew its access token once")
	}
	if !b.eval(p, t, `window.asked === true`) {
		t.Error("the page deleted a key without asking")
	}
	b.do(p, t, chromedp.Click(css("#enroll-button")), chromedp.WaitVisible(css("#leave")))
	b.check(t, len(messages))
}

// failOnce is JavaScript that makes the page's next request to path fail with
// status, without sending it.
func failOnce(path string, status int) string {
	return fmt.Sprintf(`(() => {
		const real = window.fetch;
		window.fetch = (url, init) => {
			if (!String(url).includes(%q)) return real(url, init);
			window.fetch = real;
			return Promise.resolve(new Response("", { status: %d }));
		};
		return true;
	})()`, path, status)
}

// watch opens the public page, which shows the open round, or else the newest,
// and waits until it shows round rid with the count.
func (b *browsers) watch(ctx context.Context, t *testing.T, rid, count string, within time.Duration) {
	t.Helper()
	navigate(ctx, t, viewerSite+"/")
	b.do(ctx, t, chromedp.WaitVisible(css("#round")))
	if shown := b.text(ctx, t, "#rid"); shown != rid {
		t.Fatalf("the public page shows round %s, want %s", shown, rid)
	}
	b.live(ctx, t, count, within)
}

// live waits until the count on the public page is want.
func (b *browsers) live(ctx context.Context, t *testing.T, want string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		got := b.text(ctx, t, "#live")
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the public page shows %q items after %s, want %s", got, within, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// browsers starts one Chromium per user, each with a fresh profile, and
// records what the pages log and what the submissions send.
type browsers struct {
	alloc context.Context

	mu       sync.Mutex
	problems []string                              // errors the pages logged
	submits  map[network.RequestID]bool            // the submission requests
	sent     map[network.RequestID]network.Headers // headers as sent, cookies included
}

// newBrowsers prepares the browser options: Chromium trusts exactly the
// certificates Caddy serves now, by the hash of their public keys.
func newBrowsers(t *testing.T) *browsers {
	t.Helper()
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("ignore-certificate-errors-spki-list", strings.Join(leafKeyHashes(t), ",")),
	)
	if path := os.Getenv("CHROMIUM"); path != "" {
		opts = append(opts, chromedp.ExecPath(path))
	}
	alloc, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	t.Cleanup(cancel)
	return &browsers{
		alloc:   alloc,
		submits: map[network.RequestID]bool{},
		sent:    map[network.RequestID]network.Headers{},
	}
}

// start starts a browser with a fresh profile and records what its pages do.
func (b *browsers) start(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := chromedp.NewContext(b.alloc)
	t.Cleanup(cancel)
	// Listen starts the browser with ctx, which has no timeout: a timeout on
	// it would stop the whole browser. Each step gets its own in do.
	if err := chromedp.Listen(ctx, b.listen); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, cdplog.Enable, cdp.Empty{}); err != nil {
		t.Fatal(err)
	}
	return ctx
}

// open starts a browser, opens site and signs user in through Keycloak's
// login page. It returns once the page shows the user signed in.
func (b *browsers) open(t *testing.T, site, user string) context.Context {
	t.Helper()
	ctx := b.start(t)
	b.signIn(ctx, t, site, user, password)
	b.do(ctx, t, chromedp.WaitVisible(css("#sign-out")))
	return ctx
}

// signIn opens site and sends user's password on Keycloak's login page.
func (b *browsers) signIn(ctx context.Context, t *testing.T, site, user, password string) {
	t.Helper()
	navigate(ctx, t, site+"/")
	b.do(ctx, t,
		chromedp.WaitVisible(css("#sign-in")),
		chromedp.Click(css("#sign-in")),
		chromedp.WaitVisible(css("#username")),
		chromedp.SendKeys(css("#username"), user),
		chromedp.SendKeys(css("#password"), password),
		chromedp.Click(css("#kc-login")),
	)
}

// navigate loads url. Chromium aborts a load when the host's network
// changes (ERR_NETWORK_CHANGED) and then reconfigures its certificate
// verifier (ERR_CERT_VERIFIER_CHANGED). Restarting a container changes the
// host's network: Docker replaces its virtual interface. Only those two errors
// are retried, a few times; any other error, a certificate one included,
// fails the test.
func navigate(ctx context.Context, t *testing.T, url string) {
	t.Helper()
	var err error
	for range 5 {
		stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
		err = chromedp.Do(stepCtx, chromedp.Navigate(url))
		cancel()
		if err == nil {
			break
		}
		transient := strings.Contains(err.Error(), "ERR_NETWORK_CHANGED") || strings.Contains(err.Error(), "ERR_CERT_VERIFIER_CHANGED")
		if !transient {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		t.Fatalf("load %s: %v", url, err)
	}
}

// restartAndSettle restarts tally-worker, waits for the round to reach state,
// then gives Chromium time to see the network change that the restart made
// (see navigate), so that no request of a page is in flight when it does.
func restartAndSettle(t *testing.T, rid, state string) {
	t.Helper()
	restartTally(t)
	waitState(t, rid, state)
	time.Sleep(3 * time.Second)
}

// stepTimeout bounds each group of browser steps.
const stepTimeout = time.Minute

// do runs steps in a browser and fails the test with the page's status line
// if one fails.
func (b *browsers) do(ctx context.Context, t *testing.T, steps ...chromedp.Action[chromedp.Void]) {
	t.Helper()
	stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	if err := chromedp.Do(stepCtx, steps...); err != nil {
		t.Fatalf("%v (%s)", err, b.status(ctx))
	}
}

// text returns the text of the element that sel selects.
func (b *browsers) text(ctx context.Context, t *testing.T, sel string) string {
	t.Helper()
	stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	text, err := chromedp.Run(stepCtx, chromedp.Text(css(sel)))
	if err != nil {
		t.Fatalf("%s: %v (%s)", sel, err, b.status(ctx))
	}
	return text
}

// eval evaluates a JavaScript expression that yields a boolean.
func (b *browsers) eval(ctx context.Context, t *testing.T, expr string) bool {
	t.Helper()
	stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	v, err := chromedp.Run(stepCtx, chromedp.Evaluate[bool](expr))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// status returns where the page is, its visible sections and its status
// line, to explain a failure.
func (b *browsers) status(ctx context.Context) string {
	stepCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s, _ := chromedp.Run(stepCtx, chromedp.Evaluate[string](`location.origin + location.pathname + " shows [" +
		[...document.querySelectorAll("section:not([hidden])")].map((e) => e.id).join(" ") + "], status: " +
		((document.getElementById("status") || {}).textContent || "")`))
	return s
}

// css selects the first element that matches a CSS selector.
func css(sel string) chromedp.CSS {
	return chromedp.CSS(sel)
}

// listen records page errors and the submission requests.
func (b *browsers) listen(ev any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch ev := ev.(type) {
	case *cdplog.EventEntryAdded:
		if ev.Entry.Level == cdplog.EntryLevelError && !expected404(ev.Entry) {
			b.problems = append(b.problems, fmt.Sprintf("%s: %s", ev.Entry.URL, ev.Entry.Text))
		}
	case *runtime.EventExceptionThrown:
		b.problems = append(b.problems, fmt.Sprintf("%s: %s", ev.ExceptionDetails.URL, ev.ExceptionDetails.Text))
	case *runtime.EventConsoleAPICalled:
		if ev.Type == runtime.ConsoleAPICalledTypeError {
			b.problems = append(b.problems, "console.error on a page")
		}
	case *network.EventRequestWillBeSent:
		if strings.Contains(ev.Request.URL, "/api/submit/") {
			b.submits[ev.RequestID] = true
		}
	case *network.EventRequestWillBeSentExtraInfo:
		b.sent[ev.RequestID] = ev.Headers
	}
}

// expected404 reports whether Chromium logged one of the only errors a page may
// cause, all of them a 404: its own guess at an icon, which no page declares,
// the open round while there is none, and the key of somebody not enrolled.
func expected404(e *cdplog.Entry) bool {
	return strings.Contains(e.Text, "status of 404") &&
		(strings.HasSuffix(e.URL, "/favicon.ico") || e.URL == participantSite+openPath || e.URL == participantSite+keyPath)
}

// check fails the test if a page logged an error, or if the submissions
// were not exactly n requests sent without Authorization and Cookie.
func (b *browsers) check(t *testing.T, n int) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.problems {
		t.Errorf("a page logged: %s", p)
	}
	if len(b.submits) != n {
		t.Errorf("%d submission requests, want %d", len(b.submits), n)
	}
	for id := range b.submits {
		headers, ok := b.sent[id]
		if !ok {
			t.Errorf("no record of the headers a submission sent")
			continue
		}
		for name := range headers {
			if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Cookie") {
				t.Errorf("a submission was sent with %s (SR1)", name)
			}
		}
	}
}

// leafKeyHashes returns, for each site, the base64 SHA-256 of the public key
// of the certificate Caddy serves now, after checking it against Caddy's root.
func leafKeyHashes(t *testing.T) []string {
	t.Helper()
	var hashes []string
	for _, site := range sites {
		dialer := &tls.Dialer{Config: &tls.Config{RootCAs: stack.Roots, ServerName: strings.TrimPrefix(site, "https://")}}
		conn, err := dialer.DialContext(t.Context(), "tcp", "127.0.0.1:443")
		if err != nil {
			t.Fatal(err)
		}
		leaf := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
		_ = conn.Close()
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		hashes = append(hashes, base64.StdEncoding.EncodeToString(sum[:]))
	}
	return hashes
}

// waitKeyFile waits for the browser to finish saving the key file in dir and
// returns its path.
func waitKeyFile(t *testing.T, dir string) string {
	t.Helper()
	var path string
	eventually(t, "the key file download", func() error {
		files, err := filepath.Glob(filepath.Join(dir, "*.key"))
		if err != nil {
			return err
		}
		if len(files) != 1 {
			return fmt.Errorf("key files: %v", files)
		}
		info, err := os.Stat(files[0])
		if err != nil || info.Size() != 64 {
			return fmt.Errorf("the key file is not 64 bytes yet")
		}
		path = files[0]
		return nil
	})
	return path
}

// waitState waits until the round is in state, as the database shows it.
func waitState(t *testing.T, rid, state string) {
	t.Helper()
	eventually(t, "the round becomes "+state, func() error {
		got, err := psql("SELECT state FROM rounds.rounds WHERE rid = :'rid'", "rid="+rid)
		if err != nil {
			return err
		}
		if got != state {
			return fmt.Errorf("the round is %q", got)
		}
		return nil
	})
}
