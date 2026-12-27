package tcpstack

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestSniffTLSClientHelloSNI(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tlsConn := tls.Client(c1, &tls.Config{
			ServerName:         "daily-cloudcode-pa.googleapis.com",
			InsecureSkipVerify: true,
		})
		_ = tlsConn.Handshake()
		_ = tlsConn.Close()
	}()

	domain, peeked := sniffClientDomain(c2)
	if domain != "daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("sniffClientDomain(TLS) = %q (peeked=%d bytes), want daily-cloudcode-pa.googleapis.com", domain, len(peeked))
	}
	if len(peeked) < 50 {
		t.Fatalf("expected full ClientHello bytes, got %d", len(peeked))
	}
}

func TestSniffHTTPHost(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	req := "HEAD /generate_204 HTTP/1.1\r\nHost: www.google.com:80\r\nUser-Agent: curl\r\n\r\n"
	go func() {
		_, _ = c1.Write([]byte(req))
	}()

	domain, peeked := sniffClientDomain(c2)
	if domain != "www.google.com" {
		t.Fatalf("sniffClientDomain(HTTP) = %q, want www.google.com", domain)
	}
	if string(peeked) != req {
		t.Fatalf("peeked bytes mismatch: got %q, want %q", string(peeked), req)
	}
}

func TestSniffIgnoresLiteralIPHost(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	req := "GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n"
	go func() {
		_, _ = c1.Write([]byte(req))
	}()

	domain, _ := sniffClientDomain(c2)
	if domain != "" {
		t.Fatalf("expected empty domain for IP literal Host, got %q", domain)
	}
}
