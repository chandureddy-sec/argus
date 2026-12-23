// Package netguard provides connect-time SSRF protection for Go outbound clients,
// mirroring ThreatLens's Python net/guard.py.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// ErrBlockedAddress is returned when a connection resolves to a non-public IP.
var ErrBlockedAddress = errors.New("outbound connection blocked: non-public IP address")

var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use prefix
}

var nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")

type allowLoopbackKey struct{}

// WithAllowLoopback returns a context permitting loopback addresses (127.0.0.0/8, ::1).
// Intended strictly for unit tests using httptest.NewServer — never set from external input.
func WithAllowLoopback(ctx context.Context) context.Context {
	return context.WithValue(ctx, allowLoopbackKey{}, true)
}

func loopbackAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(allowLoopbackKey{}).(bool)
	return v
}

// IsPublicIP reports whether ip is a globally routable unicast address.
// IPv4-mapped IPv6 addresses and NAT64 well-known embedded IPv4 addresses are unwrapped.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return isPublicAddr(addr)
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.Is6() && nat64WellKnown.Contains(addr) {
		b := addr.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return isPublicAddr(v4)
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// SafeDialContext resolves host at connect time, validates every returned IP,
// and dials the validated IP literal directly (defending against DNS rebinding).
func SafeDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		allowLoop := loopbackAllowed(ctx)

		var candidates []netip.Addr
		if parsed, err := netip.ParseAddr(host); err == nil {
			candidates = []netip.Addr{parsed.Unmap()}
		} else {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				candidates = append(candidates, ip.Unmap())
			}
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("%w: no addresses for %s", ErrBlockedAddress, host)
		}
		for _, ip := range candidates {
			if allowLoop && ip.IsLoopback() {
				continue
			}
			if !isPublicAddr(ip) {
				return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
			}
		}
		var lastErr error
		for _, ip := range candidates {
			conn, err := base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// SafeTransport returns an *http.Transport wired with SafeDialContext.
func SafeTransport(tlsCfg *tls.Config) *http.Transport {
	return &http.Transport{
		Proxy:               nil, // never bypass IP validation via ambient HTTP_PROXY
		DialContext:         SafeDialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}),
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     tlsCfg,
	}
}

// NewSafeClient builds an *http.Client using SafeTransport.
func NewSafeClient(timeout time.Duration, tlsCfg *tls.Config, checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     SafeTransport(tlsCfg),
		CheckRedirect: checkRedirect,
	}
}
