package dns

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"time"

	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/socks5"
)

// ForwardOverSOCKS5TCP sends a wire-format DNS query as DNS-over-TCP (RFC 1035) through proxy to the first succeeding upstream.
// Using TCP over SOCKS5 guarantees DNS resolution works even when the user's proxy node does not support UDP.
func ForwardOverSOCKS5TCP(
	ctx context.Context,
	proxy config.ProxyEndpoint,
	upstreams []string,
	query []byte,
	cache *ReverseCache,
	maxTTL time.Duration,
) ([]byte, error) {
	if len(query) < 12 || len(query) > 65535 {
		return nil, fmt.Errorf("invalid dns query size: %d", len(query))
	}
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}

	var lastErr error
	for _, up := range upstreams {
		ap, err := netip.ParseAddrPort(up)
		if err != nil {
			lastErr = fmt.Errorf("parse dns upstream %q: %w", up, err)
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		resp, err := exchangeOneTCP(attemptCtx, proxy, ap, query)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if cache != nil {
			qname, ips, ttl := ExtractAnswerIPs(resp, maxTTL)
			if qname != "" && len(ips) > 0 {
				cache.Record(qname, ips, ttl)
			}
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no valid dns upstreams")
	}
	return nil, lastErr
}

func exchangeOneTCP(ctx context.Context, proxy config.ProxyEndpoint, upstream netip.AddrPort, query []byte) ([]byte, error) {
	conn, err := socks5.DialTCP(ctx, proxy, upstream.Addr(), upstream.Port(), "")
	if err != nil {
		return nil, fmt.Errorf("dial dns upstream %s via %s: %w", upstream, proxy.Address, err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	// RFC 1035 TCP framing: 2-byte big-endian length prefix + DNS message.
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := conn.Write(framed); err != nil {
		return nil, fmt.Errorf("write tcp dns query: %w", err)
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read tcp dns length: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, fmt.Errorf("invalid tcp dns response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("read tcp dns body: %w", err)
	}
	return resp, nil
}
