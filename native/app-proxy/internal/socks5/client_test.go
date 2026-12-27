package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"sparklepro/app-proxy/internal/config"
)

func TestDialTCPWithAuthAndDomain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotDomainCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(conn, methods)
		_, _ = conn.Write([]byte{Version5, AuthUserPass})

		// Read RFC 1929 user/pass
		var verUlen [2]byte
		_, _ = io.ReadFull(conn, verUlen[:])
		user := make([]byte, verUlen[1])
		_, _ = io.ReadFull(conn, user)
		var plen [1]byte
		_, _ = io.ReadFull(conn, plen[:])
		pass := make([]byte, plen[0])
		_, _ = io.ReadFull(conn, pass)
		if string(user) != "alice" || string(pass) != "secret" {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x00})

		// Read CONNECT request
		var req [4]byte
		_, _ = io.ReadFull(conn, req[:])
		if req[1] != CmdConnect || req[3] != AtypDomain {
			return
		}
		var dlen [1]byte
		_, _ = io.ReadFull(conn, dlen[:])
		dom := make([]byte, dlen[0])
		_, _ = io.ReadFull(conn, dom)
		var port [2]byte
		_, _ = io.ReadFull(conn, port[:])
		gotDomainCh <- string(dom)

		// Reply success
		_, _ = conn.Write([]byte{Version5, 0x00, 0x00, AtypIPv4, 127, 0, 0, 1, 0, 0})
		_, _ = conn.Write([]byte("OK-TCP"))
	}()

	proxy := config.ProxyEndpoint{Address: ln.Addr().String(), Username: "alice", Password: "secret"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialTCP(ctx, proxy, netip.MustParseAddr("104.18.32.47"), 443, "api.openai.com")
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 6)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "OK-TCP" {
		t.Fatalf("read = (%q,%v), want OK-TCP", string(buf), err)
	}
	if dom := <-gotDomainCh; dom != "api.openai.com" {
		t.Fatalf("domain = %q, want api.openai.com", dom)
	}
}

func TestUDPAssociateAndPacketCodec(t *testing.T) {
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()
	udpPort := uint16(udpLn.LocalAddr().(*net.UDPAddr).Port)

	go func() {
		buf := make([]byte, 2048)
		n, raddr, err := udpLn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _, _, payload, err := DecodeUDPPacket(buf[:n])
		if err != nil {
			return
		}
		reply, _ := EncodeUDPPacket(netip.MustParseAddr("8.8.8.8"), 53, "", append([]byte("ECHO:"), payload...))
		_, _ = udpLn.WriteToUDP(reply, raddr)
	}()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	go func() {
		conn, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var hdr [2]byte
		_, _ = io.ReadFull(conn, hdr[:])
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(conn, methods)
		_, _ = conn.Write([]byte{Version5, AuthNone})

		var req [10]byte
		_, _ = io.ReadFull(conn, req[:])
		resp := []byte{Version5, 0x00, 0x00, AtypIPv4, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(resp[8:10], udpPort)
		_, _ = conn.Write(resp)
		_, _ = io.Copy(io.Discard, conn)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	assoc, err := DialUDPAssociate(ctx, config.ProxyEndpoint{Address: tcpLn.Addr().String()})
	if err != nil {
		t.Fatalf("DialUDPAssociate: %v", err)
	}
	defer assoc.Close()

	cli, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	enc, err := EncodeUDPPacket(netip.MustParseAddr("8.8.8.8"), 53, "", []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.WriteToUDP(enc, assoc.RelayAddr); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	rbuf := make([]byte, 1024)
	n, _, err := cli.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	ip, port, _, payload, err := DecodeUDPPacket(rbuf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if ip != netip.MustParseAddr("8.8.8.8") || port != 53 || string(payload) != "ECHO:ping" {
		t.Fatalf("unexpected decoded reply: ip=%s port=%d payload=%q", ip, port, string(payload))
	}
}

func TestDialTCPWithHookRegistersBeforeConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	hookPortCh := make(chan uint16, 1)
	released := false
	serverSawHookBeforeConnect := make(chan bool, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(conn, methods)
		_, _ = conn.Write([]byte{Version5, AuthNone})

		var req [10]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil {
			return
		}
		// By the time CONNECT arrives, onDial must already have fired with our peer's TCP port.
		remotePort := uint16(conn.RemoteAddr().(*net.TCPAddr).Port)
		select {
		case p := <-hookPortCh:
			serverSawHookBeforeConnect <- (p == remotePort)
		default:
			serverSawHookBeforeConnect <- false
		}
		_, _ = conn.Write([]byte{Version5, 0x00, 0x00, AtypIPv4, 127, 0, 0, 1, 0, 0})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, release, err := DialTCPWithHook(
		ctx,
		config.ProxyEndpoint{Address: ln.Addr().String()},
		netip.MustParseAddr("149.154.167.92"),
		443,
		"",
		func(localPort uint16) func() {
			hookPortCh <- localPort
			return func() { released = true }
		},
	)
	if err != nil {
		t.Fatalf("DialTCPWithHook: %v", err)
	}
	if ok := <-serverSawHookBeforeConnect; !ok {
		t.Fatalf("expected onDial hook to fire with matching client port before SOCKS5 CONNECT")
	}
	_ = conn.Close()
	if release == nil {
		t.Fatalf("expected non-nil release func")
	}
	release()
	if !released {
		t.Fatalf("expected release func to run")
	}
}
