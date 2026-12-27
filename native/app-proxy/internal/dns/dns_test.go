package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/socks5"
)

func buildTestQuery(t *testing.T, name string) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name + "."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	b, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPolicyExclusionsAndDomestic(t *testing.T) {
	p := NewPolicy([]string{"*.corp.example", "%ComputerName%"}, []string{"mycn.org"})

	for _, d := range []string{"localhost", "printer.local", "router.lan", "intranet", "git.corp.example", "1.1.168.192.in-addr.arpa"} {
		if !p.IsLocalExcluded(d) {
			t.Errorf("expected %q to be local excluded", d)
		}
	}
	if p.IsLocalExcluded("api.openai.com") {
		t.Errorf("api.openai.com should NOT be local excluded")
	}

	for _, d := range []string{"weixin.qq.com", "www.baidu.com", "sub.example.cn", "api.mycn.org"} {
		if !p.IsDomestic(d) {
			t.Errorf("expected %q to be domestic", d)
		}
	}
	for _, d := range []string{"api.openai.com", "telegram.org", "github.com", "google.com"} {
		if p.IsDomestic(d) {
			t.Errorf("expected %q NOT to be domestic", d)
		}
	}
}

func TestForwardOverSOCKS5TCPAndReverseCache(t *testing.T) {
	// Mock SOCKS5 server that speaks RFC 1035 TCP DNS directly after CONNECT.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// SOCKS5 no-auth handshake
		var hdr [2]byte
		_, _ = io.ReadFull(conn, hdr[:])
		methods := make([]byte, hdr[1])
		_, _ = io.ReadFull(conn, methods)
		_, _ = conn.Write([]byte{socks5.Version5, socks5.AuthNone})
		var req [10]byte
		_, _ = io.ReadFull(conn, req[:])
		_, _ = conn.Write([]byte{socks5.Version5, 0x00, 0x00, socks5.AtypIPv4, 127, 0, 0, 1, 0, 0})

		// Read TCP DNS frame
		var lbuf [2]byte
		_, _ = io.ReadFull(conn, lbuf[:])
		q := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
		_, _ = io.ReadFull(conn, q)

		var qmsg dnsmessage.Message
		_ = qmsg.Unpack(q)
		respMsg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: qmsg.ID, Response: true, RecursionAvailable: true},
			Questions: qmsg.Questions,
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name:  qmsg.Questions[0].Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   120,
				},
				Body: &dnsmessage.AResource{A: [4]byte{104, 18, 32, 47}},
			}},
		}
		packed, _ := respMsg.Pack()
		frame := make([]byte, 2+len(packed))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(packed)))
		copy(frame[2:], packed)
		_, _ = conn.Write(frame)
	}()

	cache := NewReverseCache(64)
	q := buildTestQuery(t, "api.openai.com")
	if qi, err := ParseQuery(q); err != nil || qi.QName != "api.openai.com" {
		t.Fatalf("ParseQuery = (%+v,%v)", qi, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := ForwardOverSOCKS5TCP(ctx, config.ProxyEndpoint{Address: ln.Addr().String()}, []string{"1.1.1.1:53"}, q, cache, 5*time.Minute)
	if err != nil {
		t.Fatalf("ForwardOverSOCKS5TCP: %v", err)
	}
	if len(resp) < 12 {
		t.Fatalf("unexpected short dns response")
	}
	if dom, ok := cache.Lookup(netip.MustParseAddr("104.18.32.47")); !ok || dom != "api.openai.com" {
		t.Fatalf("ReverseCache.Lookup = (%q,%v), want (api.openai.com,true)", dom, ok)
	}
}
