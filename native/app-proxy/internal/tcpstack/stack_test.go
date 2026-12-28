package tcpstack

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/dns"
	"sparklepro/app-proxy/internal/socks5"
	"sparklepro/app-proxy/internal/windivert"
)

func buildRawTCPPacket(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, seq, ack uint32, flags uint8) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8] = 64
	pkt[9] = windivert.ProtoTCP
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	// IP header checksum
	var ipSum uint32
	for i := 0; i < 20; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for ipSum > 0xFFFF {
		ipSum = (ipSum & 0xFFFF) + (ipSum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(ipSum))

	// TCP header
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], ack)
	pkt[32] = 0x50 // data offset = 5 (20 bytes)
	pkt[33] = flags
	binary.BigEndian.PutUint16(pkt[34:36], 65535)

	// TCP checksum with IPv4 pseudo-header
	var tcpSum uint32
	tcpSum += uint32(binary.BigEndian.Uint16(s4[0:2]))
	tcpSum += uint32(binary.BigEndian.Uint16(s4[2:4]))
	tcpSum += uint32(binary.BigEndian.Uint16(d4[0:2]))
	tcpSum += uint32(binary.BigEndian.Uint16(d4[2:4]))
	tcpSum += uint32(windivert.ProtoTCP)
	tcpSum += 20
	for i := 20; i < 40; i += 2 {
		tcpSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for tcpSum > 0xFFFF {
		tcpSum = (tcpSum & 0xFFFF) + (tcpSum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[36:38], ^uint16(tcpSum))
	return pkt
}

func buildRawTCPSYN(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, seq uint32) []byte {
	return buildRawTCPPacket(srcIP, srcPort, dstIP, dstPort, seq, 0, windivert.TCPFlagSYN)
}

func TestStackSYNAndDomainRestoration(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	domainSeen := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var hdr [2]byte
		_, _ = io.ReadFull(conn, hdr[:])
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(conn, methods)
		_, _ = conn.Write([]byte{socks5.Version5, socks5.AuthNone})
		var req [4]byte
		_, _ = io.ReadFull(conn, req[:])
		if req[3] == socks5.AtypDomain {
			var dl [1]byte
			_, _ = io.ReadFull(conn, dl[:])
			d := make([]byte, dl[0])
			_, _ = io.ReadFull(conn, d)
			var p [2]byte
			_, _ = io.ReadFull(conn, p[:])
			domainSeen <- string(d)
		}
		_, _ = conn.Write([]byte{socks5.Version5, 0x00, 0x00, socks5.AtypIPv4, 127, 0, 0, 1, 0, 0})
		time.Sleep(100 * time.Millisecond)
	}()

	cache := dns.NewReverseCache(32)
	cache.Record("api.openai.com", []netip.Addr{netip.MustParseAddr("104.18.32.47")}, time.Minute)

	replyCh := make(chan windivert.PacketMeta, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ts, err := New(
		ctx,
		func(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) (FlowTarget, bool) {
			return FlowTarget{
				Proxy:  config.ProxyEndpoint{Address: ln.Addr().String()},
				IfIdx:  7,
				SubIfIdx: 0,
			}, true
		},
		func(pkt []byte, isIPv6 bool, ifIdx, subIfIdx uint32) {
			if meta, ok := windivert.ParsePacket(pkt); ok {
				replyCh <- meta
			}
		},
		nil,
		cache,
	)
	if err != nil {
		t.Fatalf("tcpstack.New: %v", err)
	}
	defer ts.Close()

	syn := buildRawTCPSYN(netip.MustParseAddr("192.168.1.20"), 55555, netip.MustParseAddr("104.18.32.47"), 443, 1000)
	ts.InjectOutbound(syn, false)

	select {
	case dom := <-domainSeen:
		if dom != "api.openai.com" {
			t.Fatalf("SOCKS5 saw domain %q, want api.openai.com", dom)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SOCKS5 CONNECT with restored domain")
	}

	select {
	case meta := <-replyCh:
		wantFlags := windivert.TCPFlagSYN | windivert.TCPFlagACK
		if meta.TCPFlags&wantFlags != wantFlags || meta.SrcPort != 443 || meta.DstPort != 55555 {
			t.Fatalf("unexpected gVisor reply meta: %+v", meta)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for gVisor SYN-ACK reply")
	}
}

func TestStackAbortActiveConnectionsEmitsRST(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	doneSrv := make(chan struct{})
	go func() {
		defer close(doneSrv)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var hdr [2]byte
		_, _ = io.ReadFull(conn, hdr[:])
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(conn, methods)
		_, _ = conn.Write([]byte{socks5.Version5, socks5.AuthNone})
		var req [4]byte
		_, _ = io.ReadFull(conn, req[:])
		if req[3] == socks5.AtypDomain {
			var dl [1]byte
			_, _ = io.ReadFull(conn, dl[:])
			d := make([]byte, dl[0])
			_, _ = io.ReadFull(conn, d)
			var p [2]byte
			_, _ = io.ReadFull(conn, p[:])
		} else {
			var tail [6]byte
			_, _ = io.ReadFull(conn, tail[:])
		}
		_, _ = conn.Write([]byte{socks5.Version5, 0x00, 0x00, socks5.AtypIPv4, 127, 0, 0, 1, 0, 0})
		// Keep upstream connection open until client aborts.
		var buf [16]byte
		_, _ = conn.Read(buf[:])
	}()

	cache := dns.NewReverseCache(16)
	cache.Record("example.org", []netip.Addr{netip.MustParseAddr("93.184.216.34")}, time.Minute)

	replyCh := make(chan windivert.PacketMeta, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ts, err := New(
		ctx,
		func(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) (FlowTarget, bool) {
			return FlowTarget{
				Proxy: config.ProxyEndpoint{Address: ln.Addr().String()},
				IfIdx: 9,
			}, true
		},
		func(pkt []byte, isIPv6 bool, ifIdx, subIfIdx uint32) {
			if meta, ok := windivert.ParsePacket(pkt); ok {
				replyCh <- meta
			}
		},
		nil,
		cache,
	)
	if err != nil {
		t.Fatalf("tcpstack.New: %v", err)
	}
	defer ts.Close()

	srcIP := netip.MustParseAddr("192.168.1.30")
	dstIP := netip.MustParseAddr("93.184.216.34")
	const srcPort uint16 = 56789
	const dstPort uint16 = 443
	const clientISN uint32 = 1000

	ts.InjectOutbound(buildRawTCPSYN(srcIP, srcPort, dstIP, dstPort, clientISN), false)

	var synAck windivert.PacketMeta
	select {
	case synAck = <-replyCh:
		if synAck.TCPFlags&(windivert.TCPFlagSYN|windivert.TCPFlagACK) != (windivert.TCPFlagSYN | windivert.TCPFlagACK) {
			t.Fatalf("expected SYN-ACK, got flags=0x%x", synAck.TCPFlags)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SYN-ACK")
	}

	// Complete 3-way handshake so endpoint enters ESTABLISHED.
	ack := buildRawTCPPacket(srcIP, srcPort, dstIP, dstPort, clientISN+1, synAck.TCPSeq+1, windivert.TCPFlagACK)
	ts.InjectOutbound(ack, false)

	// Wait briefly for gVisor endpoint to be tracked as active.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		active, _, _ := ts.Stats()
		if active >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	aborted := ts.AbortActiveConnections()
	if aborted == 0 {
		t.Fatalf("AbortActiveConnections() = 0, want >= 1")
	}

	timeout := time.After(2 * time.Second)
	for {
		select {
		case meta := <-replyCh:
			if (meta.TCPFlags & windivert.TCPFlagRST) != 0 {
				return
			}
		case <-timeout:
			t.Fatal("timed out waiting for TCP RST packet after AbortActiveConnections")
		}
	}
}
