//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/radix54/anon-fb/integration/accounts"
)

// sites are the names Caddy serves.
var sites = []string{participantSite, evaluatorSite, viewerSite, authSite}

// TestTransport checks SR8 on every site: TLS 1.3 with the hybrid
// X25519MLKEM768 key exchange is used, and a client that offers only TLS 1.2
// or only a classical group gets no connection. No site offers HTTP/3, whose
// 0-RTT data can be replayed.
func TestTransport(t *testing.T) {
	refused := map[string]*tls.Config{
		"TLS 1.2":     {MaxVersion: tls.VersionTLS12},
		"X25519 only": {CurvePreferences: []tls.CurveID{tls.X25519}},
		"P-256 only":  {CurvePreferences: []tls.CurveID{tls.CurveP256}},
	}
	for _, site := range sites {
		resp := send(t, stack.client, http.MethodGet, site+"/", "", nil)
		readBody(t, resp)
		if resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: %s with %s, want TLS 1.3 with X25519MLKEM768", site,
				tls.VersionName(resp.TLS.Version), resp.TLS.CurveID)
		}
		if h3 := resp.Header.Get("Alt-Svc"); h3 != "" {
			t.Errorf("%s offers %s", site, h3)
		}
		for name, conf := range refused {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, site+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := newClient(conf).Do(req); err == nil {
				_ = resp.Body.Close()
				t.Errorf("%s accepted a client with %s", site, name)
			}
		}
	}
}

// TestTokens checks SR6 against the live services: tokens are EdDSA, carry
// the API audience and the realm role, and any token that is not a valid
// Keycloak access token for the right role is refused.
func TestTokens(t *testing.T) {
	part := login(t, accounts.ParticipantApp, participantName(1))
	eve := login(t, accounts.EvaluatorApp, evaluatorName)
	for name, tok := range map[string]string{"participant": part.Access, "evaluator": eve.Access} {
		header, claims := decodeJWT(t, tok)
		if header["alg"] != "EdDSA" {
			t.Errorf("the %s token is signed %v, want EdDSA", name, header["alg"])
		}
		if !hasAudience(claims["aud"], "apocm-api") {
			t.Errorf("the %s token has audience %v, want apocm-api", name, claims["aud"])
		}
		access, _ := claims["realm_access"].(map[string]any)
		roles, _ := access["roles"].([]any)
		if !slices.Contains(roles, any(name)) {
			t.Errorf("the %s token has roles %v", name, roles)
		}
	}

	// enrollment's key route takes any Participant: only the token decides.
	keyURL := participantSite + keyPath
	if status, raw := call(t, http.MethodGet, keyURL, part.Access, nil, nil); status != http.StatusOK && status != http.StatusNotFound {
		t.Fatalf("a valid token was refused: %d %s", status, raw)
	}
	refused := map[string]string{
		"no token":      "",
		"the ID token":  part.ID, // signed by Keycloak, but for the client, not the API
		"a flipped bit": flipBit(t, part.Access),
		"alg none":      algNone(t, part.Access),
		"a foreign key": resign(t, part.Access),
		"not a JWT":     "not-a-token",
	}
	for name, tok := range refused {
		if status, _ := call(t, http.MethodGet, keyURL, tok, nil, nil); status != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, status)
		}
	}

	// The role decides the rest (SR6, SR7).
	if status, _ := call(t, http.MethodGet, keyURL, eve.Access, nil, nil); status != http.StatusForbidden {
		t.Errorf("an Evaluator read a Participant key: %d, want 403", status)
	}
	if status, _ := call(t, http.MethodGet, evaluatorSite+roundsPath, part.Access, nil, nil); status != http.StatusForbidden {
		t.Errorf("a Participant listed rounds: %d, want 403", status)
	}
}

// TestPages fetches each site's page and files through Caddy, checks their
// types, and checks the security headers there and on the API routes. The
// clients' API wants a token; the viewer's takes none, and only GET.
func TestPages(t *testing.T) {
	client := map[string]string{
		"/":             "text/html",
		"/app.js":       "text/javascript",
		"/oidc.js":      "text/javascript",
		"/wasm_exec.js": "text/javascript",
		"/style.css":    "text/css",
		"/app.wasm":     "application/wasm",
	}
	viewer := map[string]string{
		"/":          "text/html",
		"/app.js":    "text/javascript",
		"/style.css": "text/css",
		"/db.crt":    "application/x-pem-file",
		viewerPath:   "application/json",
	}
	for site, files := range map[string]map[string]string{participantSite: client, evaluatorSite: client, viewerSite: viewer} {
		for path, want := range files {
			resp := send(t, stack.client, http.MethodGet, site+path, "", nil)
			raw := readBody(t, resp)
			if resp.StatusCode != http.StatusOK || len(raw) == 0 || !strings.HasPrefix(resp.Header.Get("Content-Type"), want) {
				t.Errorf("%s%s: %d, %q, %d bytes", site, path, resp.StatusCode, resp.Header.Get("Content-Type"), len(raw))
			}
			checkHeaders(t, site+path, resp.Header)
		}
		if site == viewerSite {
			resp := send(t, stack.client, http.MethodPost, site+viewerPath, "", strings.NewReader("{}"))
			readBody(t, resp)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("POST %s%s: %d, want 405", site, viewerPath, resp.StatusCode)
			}
			continue
		}
		// An API answer comes from a service, and carries the same headers.
		resp := send(t, stack.client, http.MethodGet, site+roundsPath, "", nil)
		readBody(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s%s without a token: %d, want 401", site, roundsPath, resp.StatusCode)
		}
		checkHeaders(t, site+roundsPath, resp.Header)
	}
}

// checkHeaders checks the headers Caddy adds to every site but Keycloak's.
func checkHeaders(t *testing.T, where string, h http.Header) {
	t.Helper()
	want := map[string]string{
		"Strict-Transport-Security":    "max-age=31536000; includeSubDomains",
		"Content-Security-Policy":      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https://auth.localhost; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://auth.localhost",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Embedder-Policy": "require-corp",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Referrer-Policy":              "no-referrer",
		"X-Content-Type-Options":       "nosniff",
	}
	for name, value := range want {
		if got := h.Get(name); got != value {
			t.Errorf("%s: %s is %q", where, name, got)
		}
	}
	if h.Get("Server") != "" {
		t.Errorf("%s: names its server %q", where, h.Get("Server"))
	}
}

// decodeJWT returns a token's header and claims, unverified.
func decodeJWT(t *testing.T, tok string) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatal("a token is not a JWS")
	}
	for i, out := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
	}
	return header, claims
}

// hasAudience reports whether aud, a string or a list, names want.
func hasAudience(aud any, want string) bool {
	if s, ok := aud.(string); ok {
		return s == want
	}
	list, _ := aud.([]any)
	return slices.Contains(list, any(want))
}

// flipBit flips the first bit of a token's signature. It decodes the
// signature first: flipping a base64 character could change only padding
// bits, which a lenient decoder ignores.
func flipBit(t *testing.T, tok string) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 1
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// algNone keeps a token's claims under the header {"alg":"none"} and no
// signature.
func algNone(t *testing.T, tok string) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
}

// resign signs a token's header and claims again with a fresh Ed25519 key,
// as someone who copied the header but not Keycloak's key would.
func resign(t *testing.T, tok string) string {
	t.Helper()
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	signed := parts[0] + "." + parts[1]
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(sk, []byte(signed)))
}
