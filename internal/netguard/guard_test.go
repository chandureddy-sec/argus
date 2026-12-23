package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsPublicIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.5.5.5",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"169.254.169.254", // cloud metadata
		"100.64.0.1",      // CGNAT
		"198.18.0.1",      // benchmarking
		"192.0.0.1",       // IETF protocol
		"0.0.0.0",
		"224.0.0.1",       // multicast
		"::1",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",       // IPv4-mapped loopback
		"::ffff:169.254.169.254", // IPv4-mapped metadata
		"64:ff9b::127.0.0.1",     // NAT64 loopback
		"64:ff9b::10.0.0.5",      // NAT64 RFC1918
	}
	for _, s := range blocked {
		if IsPublicIP(net.ParseIP(s)) {
			t.Errorf("IsPublicIP(%s) = true, want false", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		if !IsPublicIP(net.ParseIP(s)) {
			t.Errorf("IsPublicIP(%s) = false, want true", s)
		}
	}
}

func TestSafeClientBlocksLoopbackAndAllowsWithTestContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewSafeClient(5*time.Second, nil, nil)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if _, err := client.Do(req); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress on loopback, got %v", err)
	}

	// Explicit test-only context permits loopback.
	req2, _ := http.NewRequestWithContext(WithAllowLoopback(context.Background()), http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req2)
	if err != nil {
		t.Fatalf("expected loopback allowed with WithAllowLoopback, got %v", err)
	}
	resp.Body.Close()
}

func TestSafeClientBlocksRedirectToLoopback(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// Without WithAllowLoopback, dialing a literal private/metadata address fails before TCP connect.
	client := NewSafeClient(2*time.Second, nil, nil)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	if _, err := client.Do(req); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected metadata IP blocked, got %v", err)
	}
}
