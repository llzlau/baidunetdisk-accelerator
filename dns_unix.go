//go:build darwin || linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	panDNSTTL        = 5 * time.Minute
	perIPDialTimeout = 3 * time.Second
	dnsQueryTimeout  = 5 * time.Second
)

var fallbackDNSServers = []string{"223.5.5.5", "8.8.8.8", "1.1.1.1"}

// panResolver resolves and caches upstream IPs for pan.baidu.com with a bounded
// TTL and automatic refresh on dial failures.
type panResolver struct {
	host      string
	mu        sync.RWMutex
	refreshMu sync.Mutex
	ips       []string
	expiresAt time.Time
}

func newPanResolver(host string) *panResolver {
	if host == "" {
		host = clientHost
	}
	return &panResolver{host: host}
}

// Resolve returns cached upstream IPs if still valid, otherwise refreshes DNS.
func (r *panResolver) Resolve() ([]string, error) {
	r.mu.RLock()
	if len(r.ips) > 0 && time.Now().Before(r.expiresAt) {
		out := append([]string(nil), r.ips...)
		r.mu.RUnlock()
		return out, nil
	}
	r.mu.RUnlock()
	return r.ForceRefresh()
}

// CachedIPs returns a snapshot of the currently cached IPs without triggering I/O.
func (r *panResolver) CachedIPs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.ips...)
}

// ForceRefresh bypasses the TTL cache and re-resolves upstream IPs.
func (r *panResolver) ForceRefresh() ([]string, error) {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	ips, err := resolveHostIPs(r.host)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.ips = ips
	r.expiresAt = time.Now().Add(panDNSTTL)
	r.mu.Unlock()
	return append([]string(nil), ips...), nil
}

// dialUpstream dials the upstream host using cached IPs with a per-IP timeout
// and performs a one-shot DNS refresh if all cached IPs fail.
func (r *panResolver) dialUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !strings.EqualFold(host, r.host) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	}

	ips, err := r.Resolve()
	if err != nil {
		return nil, err
	}
	conn, lastErr := dialIPList(ctx, network, port, ips)
	if conn != nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// All cached IPs failed; perform a one-shot DNS refresh and retry.
	freshIPs, refreshErr := r.ForceRefresh()
	if refreshErr == nil && len(freshIPs) > 0 {
		if conn, err := dialIPList(ctx, network, port, freshIPs); conn != nil {
			return conn, nil
		} else if err != nil {
			lastErr = err
		}
	}

	if lastErr == nil {
		lastErr = errors.New("没有可用的上游 IP")
	}
	return nil, lastErr
}

func dialIPList(ctx context.Context, network, port string, ips []string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: perIPDialTimeout}
	var lastErr error
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func resolveHostIPs(host string) ([]string, error) {
	if ips, err := net.LookupHost(host); err == nil {
		if filtered := filterAndSortIPs(ips); len(filtered) > 0 {
			return filtered, nil
		}
	}
	for _, server := range fallbackDNSServers {
		if filtered := filterAndSortIPs(queryDNS(server, host)); len(filtered) > 0 {
			return filtered, nil
		}
	}
	return nil, errors.New("无法解析 pan.baidu.com（DNS 只返回了回环/本地地址或查询失败）")
}

func randomDNSID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func queryDNS(server, host string) []string {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(server, "53"), dnsQueryTimeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	qname, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil
	}

	var out []string
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		reqID, err := randomDNSID()
		if err != nil {
			continue
		}
		var msg dnsmessage.Message
		msg.Header.ID = reqID
		msg.Header.RecursionDesired = true
		msg.Questions = []dnsmessage.Question{{
			Name:  qname,
			Type:  qt,
			Class: dnsmessage.ClassINET,
		}}
		buf, err := msg.Pack()
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(dnsQueryTimeout))
		if _, err := conn.Write(buf); err != nil {
			continue
		}
		rbuf := make([]byte, 1500)
		n, err := conn.Read(rbuf)
		if err != nil {
			continue
		}
		var resp dnsmessage.Message
		if err := resp.Unpack(rbuf[:n]); err != nil {
			continue
		}
		if !resp.Header.Response || resp.Header.ID != reqID {
			continue
		}
		for _, ans := range resp.Answers {
			switch body := ans.Body.(type) {
			case *dnsmessage.AResource:
				out = append(out, net.IP(body.A[:]).String())
			case *dnsmessage.AAAAResource:
				out = append(out, net.IP(body.AAAA[:]).String())
			}
		}
	}
	return out
}

// filterAndSortIPs removes invalid, loopback, unspecified, link-local, and
// multicast addresses, deduplicates, and places IPv4 addresses before IPv6.
func filterAndSortIPs(ips []string) []string {
	seen := make(map[string]struct{}, len(ips))
	var v4, v6 []string
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		canon := ip.String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		if ip.To4() != nil {
			v4 = append(v4, canon)
		} else {
			v6 = append(v6, canon)
		}
	}
	return append(v4, v6...)
}
