package tcpstack

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	maxSniffBytes   = 8192
	sniffReadWindow = 250 * time.Millisecond
)

// shouldSniffPort returns true for common client-speaks-first HTTP/TLS ports where peeking the first
// flight to extract TLS SNI or HTTP Host is safe and immune to server-speaks-first stalls (like SSH/SMTP).
func shouldSniffPort(port uint16) bool {
	switch port {
	case 80, 443, 8080, 8443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880:
		return true
	default:
		return false
	}
}

// sniffClientDomain reads the initial client flight (including multi-segment post-quantum TLS 1.3 ClientHello)
// and extracts a valid domain from TLS SNI or HTTP Host header. All consumed bytes are returned so the caller
// can replay them verbatim to the upstream SOCKS5 connection.
func sniffClientDomain(conn net.Conn) (domain string, peeked []byte) {
	_ = conn.SetReadDeadline(time.Now().Add(sniffReadWindow))
	defer conn.SetReadDeadline(time.Time{})

	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)
	for len(buf) < maxSniffBytes {
		n, err := conn.Read(tmp)
		if n > 0 {
			remain := maxSniffBytes - len(buf)
			if n > remain {
				n = remain
			}
			buf = append(buf, tmp[:n]...)

			if d, complete := extractDomain(buf); d != "" || complete {
				return d, buf
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			// Timeout or transient read error: stop sniffing and forward whatever bytes we got.
			break
		}
	}
	d, _ := extractDomain(buf)
	return d, buf
}

// extractDomain attempts TLS SNI first, then HTTP Host. complete=true means no further reads are needed.
func extractDomain(data []byte) (domain string, complete bool) {
	if len(data) == 0 {
		return "", false
	}
	// TLS Handshake record: 0x16, version 0x03 0x00..0x04
	if data[0] == 0x16 {
		if len(data) < 5 {
			return "", false
		}
		if data[1] != 0x03 || data[2] > 0x04 {
			return "", true
		}
		recLen := int(binary.BigEndian.Uint16(data[3:5]))
		need := 5 + recLen
		if need > maxSniffBytes {
			need = maxSniffBytes
		}
		// Try parsing even on partial buffer in case SNI appears before a large PQ key_share extension.
		if sni := parseTLSClientHelloSNI(data); sni != "" {
			return sni, true
		}
		if len(data) >= need {
			return "", true
		}
		return "", false
	}

	// Plaintext HTTP request
	if looksLikeHTTP(data) {
		if host := parseHTTPHost(data); host != "" {
			return host, true
		}
		if bytes.Contains(data, []byte("\r\n\r\n")) || bytes.Contains(data, []byte("\n\n")) {
			return "", true
		}
		return "", false
	}

	// Unknown binary protocol: stop sniffing immediately on first flight.
	return "", true
}

func parseTLSClientHelloSNI(data []byte) string {
	// Minimum: 5 (record hdr) + 4 (handshake hdr) + 2 (version) + 32 (random) + 1 (sid len) = 44
	if len(data) < 44 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	end := 5 + recLen
	if end > len(data) {
		end = len(data)
	}
	p := 5 + 4 + 2 + 32 // skip record hdr, handshake hdr, client_version, random
	if p >= end {
		return ""
	}
	// Session ID
	sidLen := int(data[p])
	p += 1 + sidLen
	if p+2 > end {
		return ""
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(data[p : p+2]))
	p += 2 + csLen
	if p+1 > end {
		return ""
	}
	// Compression Methods
	cmLen := int(data[p])
	p += 1 + cmLen
	if p+2 > end {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(data[p : p+2]))
	p += 2
	extEnd := p + extTotal
	if extEnd > end {
		extEnd = end
	}
	for p+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[p : p+2])
		extLen := int(binary.BigEndian.Uint16(data[p+2 : p+4]))
		p += 4
		if p+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 { // server_name extension
			sniEnd := p + extLen
			if p+2 > sniEnd {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(data[p : p+2]))
			sp := p + 2
			listEnd := sp + listLen
			if listEnd > sniEnd {
				listEnd = sniEnd
			}
			for sp+3 <= listEnd {
				nameType := data[sp]
				nameLen := int(binary.BigEndian.Uint16(data[sp+1 : sp+3]))
				sp += 3
				if sp+nameLen > listEnd {
					return ""
				}
				if nameType == 0x00 { // host_name
					return sanitizeSniffedHost(string(data[sp : sp+nameLen]))
				}
				sp += nameLen
			}
			return ""
		}
		p += extLen
	}
	return ""
}

func looksLikeHTTP(data []byte) bool {
	prefixes := []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "}
	for _, pref := range prefixes {
		if len(data) < len(pref) {
			if strings.HasPrefix(pref, string(data)) {
				return true
			}
			continue
		}
		if string(data[:len(pref)]) == pref {
			return true
		}
	}
	return false
}

func parseHTTPHost(data []byte) string {
	lines := strings.Split(string(data), "\n")
	// Skip request line (index 0)
	for i := 1; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:colon]), "Host") {
			val := strings.TrimSpace(line[colon+1:])
			if val == "" {
				return ""
			}
			// Strip optional port (skip bracketed IPv6 literals)
			if strings.HasPrefix(val, "[") {
				return ""
			}
			if h, _, err := net.SplitHostPort(val); err == nil {
				val = h
			}
			return sanitizeSniffedHost(val)
		}
	}
	return ""
}

func sanitizeSniffedHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || len(host) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		// Literal IP, not a domain name.
		return ""
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
		if !valid {
			return ""
		}
	}
	return host
}
