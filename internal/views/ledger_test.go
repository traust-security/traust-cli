package views

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeLedger serves the read-only ledger endpoints the views call, with the
// response shapes of the pinned traust-sdk ledger client.
func fakeLedger(t *testing.T, refused *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good" {
			refused.Add(1)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"title":"Unauthorized","status":401}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/ledger/whoami":
			_, _ = w.Write([]byte(`{"kind":"human","display_name":"Example Person","identity_verified":true}`))
		case "/v1/ledger/findings":
			if r.URL.Query().Get("limit") != "100" {
				t.Errorf("findings limit = %q, want 100", r.URL.Query().Get("limit"))
			}
			_, _ = w.Write([]byte(`{"layers":[{"layer_id":"layer-a","findings":[
				{"finding_ref":"b-ref","disposition":{"events":[],"last_updated":"2026-11-30T00:00:00Z","resolution":"open","validity":"confirmed"},"event_count":2},
				{"finding_ref":"a-ref","disposition":{"events":[],"last_updated":"2026-11-30T00:00:00Z","resolution":"fixed","validity":"confirmed"},"event_count":1}
			],"summary":{"by_validity":{},"by_resolution":{}},"ledger_only":false}],"total_findings":2,"has_more":true}`))
		case "/v1/ledger/layers":
			_, _ = w.Write([]byte(`{"layers":[{"layer_id":"layer-a"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLedgerViewsRenderTheSuccessPath(t *testing.T) {
	var refused atomic.Int32
	srv := fakeLedger(t, &refused)
	v := NewLedgerViews(srv.URL, "good")
	ctx := context.Background()

	who, err := v.Whoami(ctx)
	if err != nil {
		t.Fatalf("Whoami: %v", err)
	}
	for _, want := range []string{"actor kind:  human", "name:        Example Person", "verified:    true"} {
		if !strings.Contains(who, want) {
			t.Errorf("Whoami output missing %q:\n%s", want, who)
		}
	}

	findings, err := v.Findings(ctx, "", 0)
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	if !strings.HasPrefix(findings, "2 findings across 1 layers (more available)\n") {
		t.Errorf("Findings header:\n%s", findings)
	}
	if a, b := strings.Index(findings, "a-ref"), strings.Index(findings, "b-ref"); a < 0 || b < 0 || a > b {
		t.Errorf("Findings not sorted by ref:\n%s", findings)
	}
	if !strings.Contains(findings, "resolution=fixed") || !strings.Contains(findings, "events=2") {
		t.Errorf("Findings missing disposition fields:\n%s", findings)
	}

	layers, err := v.Layers(ctx)
	if err != nil {
		t.Fatalf("Layers: %v", err)
	}
	if layers != "1 layers\n  layer-a" {
		t.Errorf("Layers = %q", layers)
	}
	if n := refused.Load(); n != 0 {
		t.Errorf("good token refused %d times", n)
	}
}

func TestLedgerViewsFailClosedOnARefusedToken(t *testing.T) {
	var refused atomic.Int32
	srv := fakeLedger(t, &refused)
	v := NewLedgerViews(srv.URL, "bad")
	out, err := v.Whoami(context.Background())
	if err == nil {
		t.Fatalf("Whoami with a refused token returned %q, want an error", out)
	}
	// The failure must be the server's refusal, not a connection or decode error.
	if n := refused.Load(); n != 1 {
		t.Fatalf("server refused %d requests, want exactly 1", n)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("error %q does not carry the 401 status", err)
	}
	if out != "" {
		t.Errorf("refused Whoami rendered output %q", out)
	}
}
