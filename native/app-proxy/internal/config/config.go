package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// DNSMode controls how DNS (port 53) queries are handled.
type DNSMode string

const (
	DNSModeOff    DNSMode = "off"
	DNSModeSmart  DNSMode = "smart"
	DNSModeStrict DNSMode = "strict"
)

// RuleAction defines what happens when a rule matches.
type RuleAction string

const (
	ActionProxy  RuleAction = "proxy"
	ActionDirect RuleAction = "direct"
)

// RuleProtocol constrains which transport protocols a rule matches.
type RuleProtocol string

const (
	ProtoBoth RuleProtocol = "both"
	ProtoTCP  RuleProtocol = "tcp"
	ProtoUDP  RuleProtocol = "udp"
)

// MatchKind defines how an application target pattern is interpreted.
type MatchKind string

const (
	MatchAuto  MatchKind = "auto"
	MatchExact MatchKind = "exact"
	MatchDir   MatchKind = "dir"
	MatchGlob  MatchKind = "glob"
	MatchName  MatchKind = "name"
)

// ProxyEndpoint describes a local Mihomo SOCKS5 inbound target.
type ProxyEndpoint struct {
	Address               string `json:"address"`
	Username              string `json:"username,omitempty"`
	Password              string `json:"password,omitempty"`
	SplitUDPByDestination bool   `json:"splitUdpByDestination,omitempty"`
}

// AppTarget is a single executable or directory matcher inside a rule group.
type AppTarget struct {
	Kind  MatchKind `json:"kind,omitempty"`
	Value string    `json:"value"`
}

// Rule is a scenario-grouped application proxy rule.
type Rule struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Enabled         bool           `json:"enabled"`
	Action          RuleAction     `json:"action"`
	Protocol        RuleProtocol   `json:"protocol,omitempty"`
	Targets         []AppTarget    `json:"targets"`
	Ports           string         `json:"ports,omitempty"`
	IncludeChildren bool           `json:"includeChildren,omitempty"`
	ChildExclusions []string       `json:"childExclusions,omitempty"`
	Proxy           *ProxyEndpoint `json:"proxy,omitempty"`
}

// DNSConfig configures port-53 anti-leak DNS handling.
type DNSConfig struct {
	Mode               DNSMode        `json:"mode"`
	InterceptDnscache  *bool          `json:"interceptDnscache,omitempty"`
	Upstreams          []string       `json:"upstreams,omitempty"`
	Exclusions         []string       `json:"exclusions,omitempty"`
	DomesticSuffixes   []string       `json:"domesticSuffixes,omitempty"`
	Proxy              *ProxyEndpoint `json:"proxy,omitempty"`
	CacheTTLMaxSeconds int            `json:"cacheTtlMaxSeconds,omitempty"`
}

// EngineConfig is the atomic runtime configuration snapshot pushed over IPC or CLI.
type EngineConfig struct {
	Enabled              bool          `json:"enabled"`
	DefaultProxy         ProxyEndpoint `json:"defaultProxy"`
	BypassPrivateNetwork bool          `json:"bypassPrivateNetwork"`
	ExcludedPids         []uint32      `json:"excludedPids,omitempty"`
	HoldTimeoutMs        int           `json:"holdTimeoutMs,omitempty"`
	MaxHoldPackets       int           `json:"maxHoldPackets,omitempty"`
	MaxHoldBytes         int           `json:"maxHoldBytes,omitempty"`
	DNS                  DNSConfig     `json:"dns"`
	Rules                []Rule        `json:"rules"`
}

// PortRange represents an inclusive [Start, End] destination port range.
type PortRange struct {
	Start uint16
	End   uint16
}

// Normalize fills defaults and validates the config snapshot.
func (c *EngineConfig) Normalize() error {
	if c.DefaultProxy.Address == "" {
		return fmt.Errorf("defaultProxy.address is required")
	}
	if _, err := netip.ParseAddrPort(c.DefaultProxy.Address); err != nil {
		return fmt.Errorf("invalid defaultProxy.address %q: %w", c.DefaultProxy.Address, err)
	}
	if c.HoldTimeoutMs <= 0 {
		c.HoldTimeoutMs = 25
	}
	if c.MaxHoldPackets <= 0 {
		c.MaxHoldPackets = 256
	}
	if c.MaxHoldBytes <= 0 {
		c.MaxHoldBytes = 512 * 1024
	}
	if c.DNS.Mode == "" {
		c.DNS.Mode = DNSModeSmart
	}
	switch c.DNS.Mode {
	case DNSModeOff, DNSModeSmart, DNSModeStrict:
	default:
		return fmt.Errorf("invalid dns.mode %q", c.DNS.Mode)
	}
	if len(c.DNS.Upstreams) == 0 {
		c.DNS.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if c.DNS.CacheTTLMaxSeconds <= 0 {
		c.DNS.CacheTTLMaxSeconds = 600
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.Action == "" {
			r.Action = ActionProxy
		}
		if r.Protocol == "" {
			r.Protocol = ProtoBoth
		}
		if r.Proxy != nil && r.Proxy.Address != "" {
			if _, err := netip.ParseAddrPort(r.Proxy.Address); err != nil {
				return fmt.Errorf("rule %q invalid proxy.address %q: %w", r.Name, r.Proxy.Address, err)
			}
		}
		if _, err := ParsePortRanges(r.Ports); err != nil {
			return fmt.Errorf("rule %q invalid ports %q: %w", r.Name, r.Ports, err)
		}
	}
	return nil
}

// EffectiveDNSProxy returns the SOCKS5 endpoint used for Dnscache proxied DNS.
func (c *EngineConfig) EffectiveDNSProxy() ProxyEndpoint {
	if c.DNS.Proxy != nil && c.DNS.Proxy.Address != "" {
		return *c.DNS.Proxy
	}
	return c.DefaultProxy
}

// ShouldInterceptDnscache reports whether Windows Dnscache (svchost) port 53 should be intercepted.
func (c *EngineConfig) ShouldInterceptDnscache() bool {
	if c.DNS.Mode == DNSModeOff {
		return false
	}
	if c.DNS.InterceptDnscache != nil {
		return *c.DNS.InterceptDnscache
	}
	return true
}

// ParsePortRanges parses comma/semicolon-separated port numbers and ranges like "80; 443, 8000-8080".
func ParsePortRanges(spec string) ([]PortRange, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	ranges := make([]PortRange, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if idx := strings.IndexByte(p, '-'); idx >= 0 {
			lo, err := strconv.ParseUint(strings.TrimSpace(p[:idx]), 10, 16)
			if err != nil || lo == 0 {
				return nil, fmt.Errorf("invalid port range start %q", p)
			}
			hi, err := strconv.ParseUint(strings.TrimSpace(p[idx+1:]), 10, 16)
			if err != nil || hi == 0 || hi < lo {
				return nil, fmt.Errorf("invalid port range end %q", p)
			}
			ranges = append(ranges, PortRange{Start: uint16(lo), End: uint16(hi)})
		} else {
			v, err := strconv.ParseUint(p, 10, 16)
			if err != nil || v == 0 {
				return nil, fmt.Errorf("invalid port %q", p)
			}
			ranges = append(ranges, PortRange{Start: uint16(v), End: uint16(v)})
		}
	}
	return ranges, nil
}
