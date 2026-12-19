package sci

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testScopes = "openid profile email groups offline_access"

// fakeIssuer serves the two endpoints the login flows hit, with canned
// behavior programmable per test.
type fakeIssuer struct {
	server *httptest.Server
	// tokenHandler answers POSTs to the token endpoint.
	tokenHandler func(http.ResponseWriter, *http.Request)
	// deviceHandler answers POSTs to the device authorization endpoint
	// (nil = no device endpoint advertised).
	deviceHandler func(http.ResponseWriter, *http.Request)
	// calls records token endpoint hits for assertions.
	tokenCalls atomic.Int32
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		doc := map[string]any{
			"issuer":                 f.server.URL,
			"authorization_endpoint": f.server.URL + "/auth",
			"token_endpoint":         f.server.URL + "/token",
		}
		if f.deviceHandler != nil {
			doc["device_authorization_endpoint"] = f.server.URL + "/device"
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		if f.deviceHandler != nil {
			f.deviceHandler(w, r)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.tokenCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.tokenHandler(w, r)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func successTokenResponse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id_token":      "id-token-123",
		"access_token":  "access-token-123",
		"refresh_token": "refresh-token-123",
		"expires_in":    3600,
		"token_type":    "Bearer",
	})
}

// fakeSCI stubs the SCI API's session-registration and read endpoints.
type fakeSCI struct {
	server         *httptest.Server
	registered     atomic.Int32
	inventoryHits  atomic.Int32
	findingsHits   atomic.Int32
	profileHits    atomic.Int32
	inventoryBody  string
	findingsBody   string
	profileBody    string
	logoutHits     atomic.Int32
	rejectFirstGet bool // answer 401 on the first bearer-authorized request
	getCalls       atomic.Int32
}

func newFakeSCI(t *testing.T) *fakeSCI {
	t.Helper()
	s := &fakeSCI{
		inventoryBody: `{"items":[{"id":"11111111-1111-1111-1111-111111111111","repo_url":"https://github.com/acme/widgets","source":"collector-github","status":"active","last_seen_at":"2026-12-01T00:00:00Z"}],"total":1}`,
		findingsBody:  `{"findings":[{"id":"R-1","title":"SQL injection","severity":"low","effective_severity":"critical","cvss_severity":{"basis":"authority","score":"9.8","source":"nist"},"disposition":{"validity":"valid","resolution":"confirmed"}}],"total":1,"onboarded":true}`,
		profileBody:   `{"authenticated":true,"user":{"sub":"alice","email":"alice@example.com","name":"Alice"}}`,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/session", func(w http.ResponseWriter, r *http.Request) {
		s.registered.Add(1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["id_token"] == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v1/inventory", func(w http.ResponseWriter, r *http.Request) {
		s.inventoryHits.Add(1)
		s.getCalls.Add(1)
		if s.rejectFirstGet && s.getCalls.Load() == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"session revoked or expired"}`))
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.inventoryBody))
	})
	mux.HandleFunc("/api/v1/inventory/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/findings"):
			s.findingsHits.Add(1)
		case strings.Count(r.URL.Path, "/") >= 3:
			// single item get
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.findingsBody))
	})
	mux.HandleFunc("/api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		s.profileHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.profileBody))
	})
	mux.HandleFunc("/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		s.logoutHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"logged_out"}`))
	})
	s.server = httptest.NewServer(mux)
	t.Cleanup(s.server.Close)
	return s
}

func TestPKCELoginEndToEnd(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		if got := r.Form.Get("grant_type"); got != "authorization_code" {
			t.Errorf("grant_type = %q, want authorization_code", got)
		}
		if r.Form.Get("code_verifier") == "" || r.Form.Get("code") != "auth-code" {
			t.Errorf("missing verifier or code in exchange: %v", r.Form)
		}
		if got := r.Form.Get("client_id"); got != "sci-cli" {
			t.Errorf("client_id = %q", got)
		}
		successTokenResponse(w)
	}
	sciStub := newFakeSCI(t)

	var authorizedURL string
	var out bytes.Buffer
	creds, err := Login(context.Background(), LoginOptions{
		SCIURL:     sciStub.server.URL,
		Issuer:     issuer.server.URL,
		ClientID:   "sci-cli",
		Flow:       FlowPKCE,
		ListenAddr: "127.0.0.1:0",
		OpenBrowser: func(u string) error {
			authorizedURL = u
			// The browser would hit redirect_uri; the loopback server is
			// already listening. Fire the callback asynchronously.
			go func() {
				parsed, err := url.Parse(u)
				if err != nil {
					return
				}
				q := parsed.Query()
				cb := q.Get("redirect_uri") + "?code=auth-code&state=" + q.Get("state")
				_, _ = http.Get(cb)
			}()
			return nil
		},
		Out: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if creds.AccessToken != "id-token-123" {
		t.Fatalf("access token = %q, want the id_token", creds.AccessToken)
	}
	if creds.RefreshToken != "refresh-token-123" {
		t.Fatalf("refresh token = %q", creds.RefreshToken)
	}
	if creds.Expiry.Before(time.Now()) {
		t.Fatal("expiry in the past")
	}
	if creds.Issuer != issuer.server.URL || creds.ClientID != "sci-cli" || creds.SCIURL != sciStub.server.URL {
		t.Fatalf("credentials metadata wrong: %+v", creds)
	}
	if sciStub.registered.Load() != 1 {
		t.Fatalf("session registered %d times, want 1", sciStub.registered.Load())
	}
	if authorizedURL == "" || !strings.Contains(authorizedURL, "code_challenge_method=S256") {
		t.Fatalf("authorization URL missing PKCE challenge: %q", authorizedURL)
	}
	if !strings.Contains(out.String(), "browser") {
		t.Fatalf("expected a browser prompt, got %q", out.String())
	}
}

func TestDeviceCodeLoginEndToEnd(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.deviceHandler = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if got := r.Form.Get("client_id"); got != "sci-cli" {
			t.Errorf("device client_id = %q", got)
		}
		if got := r.Form.Get("scope"); got != testScopes {
			t.Errorf("device scope = %q, want %q", got, testScopes)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":      "device-code-abc",
			"user_code":        "WDJB-MJHT",
			"verification_uri": "https://idp.example/device",
			"expires_in":       600,
			"interval":         1,
		})
	}
	var polls atomic.Int32
	issuer.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		if got := r.Form.Get("grant_type"); got != "urn:ietf:params:oauth:grant-type:device_code" {
			t.Errorf("grant_type = %q", got)
		}
		if polls.Add(1) < 2 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
			return
		}
		successTokenResponse(w)
	}
	sciStub := newFakeSCI(t)

	var out bytes.Buffer
	creds, err := Login(context.Background(), LoginOptions{
		SCIURL:       sciStub.server.URL,
		Issuer:       issuer.server.URL,
		ClientID:     "sci-cli",
		Flow:         FlowDevice,
		PollInterval: 5 * time.Millisecond,
		Out:          &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if creds.AccessToken != "id-token-123" {
		t.Fatalf("access token = %q", creds.AccessToken)
	}
	if !strings.Contains(out.String(), "WDJB-MJHT") || !strings.Contains(out.String(), "https://idp.example/device") {
		t.Fatalf("device prompt missing code/URL: %q", out.String())
	}
	if sciStub.registered.Load() != 1 {
		t.Fatalf("session registered %d times, want 1", sciStub.registered.Load())
	}
}

func TestAutoFlowPrefersDeviceWhenAdvertised(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.deviceHandler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code": "dc", "user_code": "CODE-1",
			"verification_uri": "https://idp.example/device",
			"expires_in":       600, "interval": 1,
		})
	}
	deviceUsed := false
	issuer.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		if r.Form.Get("grant_type") == "urn:ietf:params:oauth:grant-type:device_code" {
			deviceUsed = true
		}
		successTokenResponse(w)
	}
	sciStub := newFakeSCI(t)

	if _, err := Login(context.Background(), LoginOptions{
		SCIURL: sciStub.server.URL, Issuer: issuer.server.URL, ClientID: "sci-cli",
		Flow: FlowAuto, PollInterval: time.Millisecond, Out: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	if !deviceUsed {
		t.Fatal("auto flow did not select the device grant despite device_authorization_endpoint")
	}
}

func TestDiscoveryFailure(t *testing.T) {
	issue := newFakeIssuer(t)
	issue.tokenHandler = func(w http.ResponseWriter, r *http.Request) { successTokenResponse(w) }
	// Point at a path that 404s the discovery document.
	_, err := Login(context.Background(), LoginOptions{
		SCIURL: "http://127.0.0.1:1", Issuer: issue.server.URL + "/nonexistent-prefix",
		ClientID: "sci-cli", Flow: FlowPKCE, Out: io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "discovery") {
		t.Fatalf("err = %v, want a discovery failure", err)
	}
}

func TestRefreshKeepsStoredRefreshTokenWhenOmitted(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		if got := r.Form.Get("grant_type"); got != "refresh_token" {
			t.Errorf("grant_type = %q", got)
		}
		if got := r.Form.Get("refresh_token"); got != "refresh-old" {
			t.Errorf("refresh_token = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token": "id-token-new", "expires_in": 3600,
			// no refresh_token in the response: the stored one must be kept
		})
	}
	creds := &Credentials{
		SCIURL: "http://sci", Issuer: issuer.server.URL, ClientID: "sci-cli",
		AccessToken: "id-token-old", RefreshToken: "refresh-old", Expiry: time.Now().Add(-time.Hour),
	}
	fresh, err := Refresh(context.Background(), nil, creds)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.AccessToken != "id-token-new" {
		t.Fatalf("access token = %q", fresh.AccessToken)
	}
	if fresh.RefreshToken != "refresh-old" {
		t.Fatalf("refresh token = %q, want the stored one kept", fresh.RefreshToken)
	}
}

func TestFileStoreRoundTripAndPerms(t *testing.T) {
	workspace := t.TempDir()
	store := OpenFileStore(workspace)
	if _, err := store.Load(); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("empty load err = %v, want ErrNotLoggedIn", err)
	}
	creds := &Credentials{
		SCIURL: "https://sci", Issuer: "https://issuer", ClientID: "sci-cli",
		AccessToken: "tok", RefreshToken: "refresh", Expiry: time.Now().Add(time.Hour),
	}
	if err := store.Save(creds); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(workspace, "cli", "sci-credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode = %o, want 600", info.Mode().Perm())
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AccessToken != "tok" || loaded.RefreshToken != "refresh" || loaded.Issuer != "https://issuer" {
		t.Fatalf("round trip mismatch: %+v", loaded)
	}
	// World-readable files are refused.
	if err := os.Chmod(store.Path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("world-readable credential: err = %v", err)
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("post-delete load err = %v, want ErrNotLoggedIn", err)
	}
}

func TestClientListsAndRefreshesOn401(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.tokenHandler = func(w http.ResponseWriter, r *http.Request) {
		successTokenResponse(w)
	}
	sciStub := newFakeSCI(t)
	sciStub.rejectFirstGet = true

	workspace := t.TempDir()
	store := OpenFileStore(workspace)
	expired := &Credentials{
		SCIURL: sciStub.server.URL, Issuer: issuer.server.URL, ClientID: "sci-cli",
		AccessToken: "id-token-123", RefreshToken: "refresh-token-123",
		Expiry: time.Now().Add(-time.Hour), // already expired: force refresh
	}
	if err := store.Save(expired); err != nil {
		t.Fatal(err)
	}
	client := &Client{Store: store, Creds: expired}
	list, err := client.ListInventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || list.Items[0].RepoURL != "https://github.com/acme/widgets" {
		t.Fatalf("inventory = %+v", list)
	}
	// The first (forced) refresh happened; the retry succeeded.
	if sciStub.registered.Load() < 2 {
		t.Fatalf("session registered %d times, want at least 2 (initial load + retry)", sciStub.registered.Load())
	}
}

func TestClientListsFindings(t *testing.T) {
	sciStub := newFakeSCI(t)
	creds := &Credentials{
		SCIURL: sciStub.server.URL, Issuer: "https://issuer", ClientID: "sci-cli",
		AccessToken: "id-token-123", Expiry: time.Now().Add(time.Hour),
	}
	client := &Client{Store: OpenFileStore(t.TempDir()), Creds: creds}
	findings, err := client.ListFindings(context.Background(), "item-1")
	if err != nil {
		t.Fatal(err)
	}
	if findings.Total != 1 || findings.Findings[0].EffectiveSeverity == nil || *findings.Findings[0].EffectiveSeverity != "critical" {
		t.Fatalf("findings = %+v", findings)
	}
	if cvss := findings.Findings[0].CvssSeverity; cvss == nil || cvss.Basis != "authority" || cvss.Score == nil || *cvss.Score != "9.8" {
		t.Fatalf("cvss_severity = %+v", findings.Findings[0].CvssSeverity)
	}
	if findings.Findings[0].Disposition == nil || findings.Findings[0].Disposition.Validity != "valid" {
		t.Fatalf("disposition = %+v", findings.Findings[0].Disposition)
	}
}

func TestClientSurfacesForbidden(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"access denied"}`))
	}))
	defer server.Close()
	creds := &Credentials{
		SCIURL: server.URL, Issuer: "https://issuer", ClientID: "sci-cli",
		AccessToken: "id-token-123", Expiry: time.Now().Add(time.Hour),
	}
	client := &Client{Store: OpenFileStore(t.TempDir()), Creds: creds}
	_, err := client.ListInventory(context.Background())
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("err = %v, want access denied", err)
	}
}

func TestRegisterSessionRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid token"}`))
	}))
	defer server.Close()
	err := RegisterSession(context.Background(), nil, server.URL, "bad-token")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v, want a 401 registration failure", err)
	}
}
