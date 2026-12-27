package socks5

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"sparklepro/app-proxy/internal/config"
)

const (
	Version5       = 0x05
	AuthNone       = 0x00
	AuthUserPass   = 0x02
	AuthNoAccepted = 0xFF

	CmdConnect      = 0x01
	CmdUDPAssociate = 0x03

	AtypIPv4   = 0x01
	AtypDomain = 0x03
	AtypIPv6   = 0x04
)

// DialTCP opens a TCP connection to dstIP:dstPort (or domain:dstPort when domain != "") via SOCKS5 CONNECT.
func DialTCP(ctx context.Context, proxy config.ProxyEndpoint, dstIP netip.Addr, dstPort uint16, domain string) (net.Conn, error) {
	conn, _, err := DialTCPWithHook(ctx, proxy, dstIP, dstPort, domain, nil)
	return conn, err
}

// DialTCPWithHook opens a TCP connection via SOCKS5 CONNECT and invokes onDial right after the local
// loopback socket connects (before SOCKS5 CONNECT is sent to Mihomo) so flow ownership is visible with zero race.
func DialTCPWithHook(
	ctx context.Context,
	proxy config.ProxyEndpoint,
	dstIP netip.Addr,
	dstPort uint16,
	domain string,
	onDial func(localPort uint16) func(),
) (net.Conn, func(), error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxy.Address)
	if err != nil {
		return nil, nil, fmt.Errorf("dial socks5 %s: %w", proxy.Address, err)
	}
	var release func()
	if onDial != nil {
		if la, ok := conn.LocalAddr().(*net.TCPAddr); ok && la.Port > 0 {
			release = onDial(uint16(la.Port))
		}
	}
	cleanupOnErr := func() {
		_ = conn.Close()
		if release != nil {
			release()
		}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	if err := handshake(conn, proxy); err != nil {
		cleanupOnErr()
		return nil, nil, err
	}
	if err := sendRequest(conn, CmdConnect, dstIP, dstPort, domain); err != nil {
		cleanupOnErr()
		return nil, nil, err
	}
	if _, _, err := readReply(conn); err != nil {
		cleanupOnErr()
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, release, nil
}

// UDPAssociation holds an active SOCKS5 UDP ASSOCIATE TCP control channel and relay UDP address.
type UDPAssociation struct {
	ControlConn net.Conn
	RelayAddr   *net.UDPAddr
}

// Close closes the underlying SOCKS5 TCP control connection.
func (u *UDPAssociation) Close() error {
	if u == nil || u.ControlConn == nil {
		return nil
	}
	return u.ControlConn.Close()
}

// DialUDPAssociate establishes a SOCKS5 UDP ASSOCIATE session and returns the control connection and UDP relay addr.
func DialUDPAssociate(ctx context.Context, proxy config.ProxyEndpoint) (*UDPAssociation, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxy.Address)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 udp-associate %s: %w", proxy.Address, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	if err := handshake(conn, proxy); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Request UDP ASSOCIATE with 0.0.0.0:0 so server accepts from any client local port.
	if err := sendRequest(conn, CmdUDPAssociate, netip.IPv4Unspecified(), 0, ""); err != nil {
		_ = conn.Close()
		return nil, err
	}
	bindIP, bindPort, err := readReply(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	// If server returns unspecified bind IP (0.0.0.0 / ::), use the proxy's own host IP.
	if !bindIP.IsValid() || bindIP.IsUnspecified() {
		ap, parseErr := netip.ParseAddrPort(proxy.Address)
		if parseErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("parse proxy address %s: %w", proxy.Address, parseErr)
		}
		bindIP = ap.Addr()
	}
	relayAddr := &net.UDPAddr{
		IP:   bindIP.AsSlice(),
		Port: int(bindPort),
	}
	return &UDPAssociation{
		ControlConn: conn,
		RelayAddr:   relayAddr,
	}, nil
}

// EncodeUDPPacket wraps payload with an RFC 1928 SOCKS5 UDP header (RSV=0, FRAG=0).
func EncodeUDPPacket(dstIP netip.Addr, dstPort uint16, domain string, payload []byte) ([]byte, error) {
	addrBytes, err := encodeAddress(dstIP, dstPort, domain)
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, 3+len(addrBytes)+len(payload))
	// pkt[0..2] = 0x00, 0x00, 0x00 (RSV, RSV, FRAG=0)
	copy(pkt[3:], addrBytes)
	copy(pkt[3+len(addrBytes):], payload)
	return pkt, nil
}

// DecodeUDPPacket parses an RFC 1928 SOCKS5 UDP packet and returns source IP, port, domain (if any), and payload.
func DecodeUDPPacket(pkt []byte) (srcIP netip.Addr, srcPort uint16, domain string, payload []byte, err error) {
	if len(pkt) < 7 {
		return netip.Addr{}, 0, "", nil, fmt.Errorf("socks5 udp packet too short: %d", len(pkt))
	}
	if pkt[2] != 0 {
		return netip.Addr{}, 0, "", nil, fmt.Errorf("fragmented socks5 udp packet unsupported (frag=%d)", pkt[2])
	}
	atyp := pkt[3]
	off := 4
	switch atyp {
	case AtypIPv4:
		if len(pkt) < off+6 {
			return netip.Addr{}, 0, "", nil, fmt.Errorf("truncated socks5 ipv4 udp header")
		}
		srcIP = netip.AddrFrom4([4]byte(pkt[off : off+4]))
		off += 4
	case AtypIPv6:
		if len(pkt) < off+18 {
			return netip.Addr{}, 0, "", nil, fmt.Errorf("truncated socks5 ipv6 udp header")
		}
		srcIP = netip.AddrFrom16([16]byte(pkt[off : off+16]))
		off += 16
	case AtypDomain:
		if len(pkt) < off+1 {
			return netip.Addr{}, 0, "", nil, fmt.Errorf("truncated socks5 domain len")
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return netip.Addr{}, 0, "", nil, fmt.Errorf("truncated socks5 domain udp header")
		}
		domain = string(pkt[off : off+dlen])
		off += dlen
	default:
		return netip.Addr{}, 0, "", nil, fmt.Errorf("unsupported socks5 atyp %d", atyp)
	}
	srcPort = binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return srcIP, srcPort, domain, pkt[off:], nil
}

func handshake(conn net.Conn, proxy config.ProxyEndpoint) error {
	hasAuth := proxy.Username != "" || proxy.Password != ""
	var greeting []byte
	if hasAuth {
		greeting = []byte{Version5, 2, AuthNone, AuthUserPass}
	} else {
		greeting = []byte{Version5, 1, AuthNone}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if resp[0] != Version5 {
		return fmt.Errorf("invalid socks5 version %d", resp[0])
	}
	switch resp[1] {
	case AuthNone:
		return nil
	case AuthUserPass:
		if !hasAuth {
			return fmt.Errorf("socks5 proxy requires authentication")
		}
		return authenticateUserPass(conn, proxy.Username, proxy.Password)
	default:
		return fmt.Errorf("socks5 no acceptable auth method (server=%d)", resp[1])
	}
}

func authenticateUserPass(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("socks5 credentials exceed 255 bytes")
	}
	buf := make([]byte, 3+len(user)+len(pass))
	buf[0] = 0x01
	buf[1] = byte(len(user))
	copy(buf[2:], user)
	buf[2+len(user)] = byte(len(pass))
	copy(buf[3+len(user):], pass)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("socks5 auth write: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 auth read: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5 authentication failed (status=%d)", resp[1])
	}
	return nil
}

func sendRequest(conn net.Conn, cmd byte, dstIP netip.Addr, dstPort uint16, domain string) error {
	addrBytes, err := encodeAddress(dstIP, dstPort, domain)
	if err != nil {
		return err
	}
	req := make([]byte, 3+len(addrBytes))
	req[0] = Version5
	req[1] = cmd
	req[2] = 0x00
	copy(req[3:], addrBytes)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 request write: %w", err)
	}
	return nil
}

func encodeAddress(dstIP netip.Addr, dstPort uint16, domain string) ([]byte, error) {
	if domain != "" && len(domain) <= 255 {
		out := make([]byte, 1+1+len(domain)+2)
		out[0] = AtypDomain
		out[1] = byte(len(domain))
		copy(out[2:], domain)
		binary.BigEndian.PutUint16(out[2+len(domain):], dstPort)
		return out, nil
	}
	dstIP = dstIP.Unmap()
	if !dstIP.IsValid() {
		return nil, fmt.Errorf("invalid destination IP")
	}
	if dstIP.Is4() {
		out := make([]byte, 1+4+2)
		out[0] = AtypIPv4
		b4 := dstIP.As4()
		copy(out[1:5], b4[:])
		binary.BigEndian.PutUint16(out[5:7], dstPort)
		return out, nil
	}
	out := make([]byte, 1+16+2)
	out[0] = AtypIPv6
	b16 := dstIP.As16()
	copy(out[1:17], b16[:])
	binary.BigEndian.PutUint16(out[17:19], dstPort)
	return out, nil
}

func readReply(conn net.Conn) (netip.Addr, uint16, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return netip.Addr{}, 0, fmt.Errorf("socks5 reply header read: %w", err)
	}
	if hdr[0] != Version5 {
		return netip.Addr{}, 0, fmt.Errorf("invalid socks5 reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return netip.Addr{}, 0, fmt.Errorf("socks5 reply error code 0x%02x", hdr[1])
	}
	var bindIP netip.Addr
	switch hdr[3] {
	case AtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		bindIP = netip.AddrFrom4(b)
	case AtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		bindIP = netip.AddrFrom16(b)
	case AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return netip.Addr{}, 0, err
		}
	default:
		return netip.Addr{}, 0, fmt.Errorf("unsupported socks5 reply atyp %d", hdr[3])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return netip.Addr{}, 0, err
	}
	return bindIP, binary.BigEndian.Uint16(portBuf[:]), nil
}
