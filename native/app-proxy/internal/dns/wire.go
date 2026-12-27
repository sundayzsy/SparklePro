package dns

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// QueryInfo summarizes a parsed DNS question.
type QueryInfo struct {
	ID    uint16
	QName string // Normalized lowercase domain without trailing dot
	QType dnsmessage.Type
}

// ParseQuery parses the first DNS question from a wire-format DNS query packet.
func ParseQuery(raw []byte) (QueryInfo, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return QueryInfo{}, fmt.Errorf("dns start: %w", err)
	}
	if hdr.Response {
		return QueryInfo{}, fmt.Errorf("dns packet is a response, not query")
	}
	q, err := p.Question()
	if err != nil {
		return QueryInfo{}, fmt.Errorf("dns question: %w", err)
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	return QueryInfo{
		ID:    hdr.ID,
		QName: name,
		QType: q.Type,
	}, nil
}

// ExtractAnswerIPs parses a wire-format DNS response and returns the question name, all A/AAAA IPs, and clamped min TTL.
func ExtractAnswerIPs(raw []byte, maxTTL time.Duration) (string, []netip.Addr, time.Duration) {
	var p dnsmessage.Parser
	if _, err := p.Start(raw); err != nil {
		return "", nil, 0
	}
	q, err := p.Question()
	if err != nil {
		return "", nil, 0
	}
	qname := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	if err := p.SkipAllQuestions(); err != nil {
		return qname, nil, 0
	}

	var ips []netip.Addr
	var minTTL uint32
	for {
		ah, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			break
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err == nil {
				ips = append(ips, netip.AddrFrom4(r.A))
				if minTTL == 0 || ah.TTL < minTTL {
					minTTL = ah.TTL
				}
			}
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err == nil {
				ips = append(ips, netip.AddrFrom16(r.AAAA))
				if minTTL == 0 || ah.TTL < minTTL {
					minTTL = ah.TTL
				}
			}
		default:
			_ = p.SkipAnswer()
		}
	}

	ttl := time.Duration(minTTL) * time.Second
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}
	return qname, ips, ttl
}

// BuildServFail constructs a minimal SERVFAIL DNS response matching the original query.
func BuildServFail(query []byte) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return nil, err
	}
	msg.Response = true
	msg.RecursionAvailable = true
	msg.RCode = dnsmessage.RCodeServerFailure
	msg.Answers = nil
	msg.Authorities = nil
	msg.Additionals = nil
	return msg.Pack()
}
