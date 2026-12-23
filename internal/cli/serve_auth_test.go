package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServeAuthAndHealthz(t *testing.T) {
	t.Setenv("RECONX_API_TOKEN", "test-secret-token-0123456789")
	srv := newWebServer()
	h := srv.routes()

	// /healthz stays unauthenticated for container probes.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz got %d, want 200", rec.Code)
	}

	// Protected API endpoints reject missing or wrong tokens.
	for _, tc := range []struct {
		name   string
		header string
		value  string
	}{
		{"missing", "", ""},
		{"wrong x-reconx-token", "X-ReconX-Token", "wrong"},
		{"wrong bearer", "Authorization", "Bearer wrong"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/config", nil)
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}
			r := httptest.NewRecorder()
			h.ServeHTTP(r, req)
			if r.Code != http.StatusUnauthorized {
				t.Fatalf("GET /api/config (%s) got %d, want 401", tc.name, r.Code)
			}
		})
	}

	// Valid X-ReconX-Token succeeds and /api/config never discloses the token.
	for _, tc := range []struct {
		header string
		value  string
	}{
		{"X-ReconX-Token", "test-secret-token-0123456789"},
		{"Authorization", "Bearer test-secret-token-0123456789"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/config", nil)
		req.Header.Set(tc.header, tc.value)
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("GET /api/config with %s got %d, want 200", tc.header, r.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil {
			t.Fatalf("bad JSON: %v", err)
		}
		if _, leaked := body["token"]; leaked || strings.Contains(r.Body.String(), "test-secret-token") {
			t.Fatalf("/api/config leaked token: %s", r.Body.String())
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1", "localhost", "LOCALHOST"} {
		if !isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"0.0.0.0", "", "192.168.1.10", "reconx"} {
		if isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = true, want false", host)
		}
	}
}
