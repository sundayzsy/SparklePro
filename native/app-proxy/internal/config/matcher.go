package config

import (
	"path/filepath"
	"strings"
)

// ProcessNode represents a process in an ancestor chain (self -> parent -> grandparent ...).
type ProcessNode struct {
	PID         uint32
	ParentPID   uint32
	ExePath     string // Normalized lowercase full path if known
	BaseName    string // Lowercase filename (e.g. "codex.exe")
	RawPath     string // Original-case full Windows path (for UI icon & display name)
	RawBaseName string // Original-case filename (e.g. "Telegram.exe")
	CreateTime  int64  // Windows FILETIME (100ns ticks), 0 if unknown
}

// MatchResult is the outcome of evaluating a flow against compiled rules.
type MatchResult struct {
	Matched         bool
	RuleID          string
	RuleName        string
	Action          RuleAction
	Proxy           ProxyEndpoint
	MatchedByParent bool
}

type compiledTarget struct {
	kind  MatchKind
	value string // normalized lowercase with backslashes
}

type compiledRule struct {
	rule            Rule
	targets         []compiledTarget
	ports           []PortRange
	childExclusions map[string]struct{}
	proxy           ProxyEndpoint
}

// Matcher evaluates flows against an immutable compiled rule snapshot.
type Matcher struct {
	cfg          EngineConfig
	excludedPids map[uint32]struct{}
	rules        []compiledRule
}

// DefaultChildExclusions prevents terminal host wrappers from polluting child matching by default.
var DefaultChildExclusions = []string{
	"conhost.exe",
	"openconsole.exe",
}

// NewMatcher compiles an EngineConfig into a read-only, thread-safe Matcher.
func NewMatcher(cfg EngineConfig) (*Matcher, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	excl := make(map[uint32]struct{}, len(cfg.ExcludedPids))
	for _, pid := range cfg.ExcludedPids {
		if pid != 0 {
			excl[pid] = struct{}{}
		}
	}
	compiled := make([]compiledRule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if !r.Enabled {
			continue
		}
		ports, err := ParsePortRanges(r.Ports)
		if err != nil {
			return nil, err
		}
		targets := make([]compiledTarget, 0, len(r.Targets))
		for _, t := range r.Targets {
			ct, ok := compileTarget(t)
			if ok {
				targets = append(targets, ct)
			}
		}
		if len(targets) == 0 {
			continue
		}
		childExcl := make(map[string]struct{}, len(DefaultChildExclusions)+len(r.ChildExclusions))
		for _, name := range DefaultChildExclusions {
			childExcl[strings.ToLower(strings.TrimSpace(name))] = struct{}{}
		}
		for _, name := range r.ChildExclusions {
			n := strings.ToLower(strings.TrimSpace(name))
			if n != "" {
				childExcl[n] = struct{}{}
			}
		}
		proxy := cfg.DefaultProxy
		if r.Proxy != nil && r.Proxy.Address != "" {
			proxy = *r.Proxy
		}
		compiled = append(compiled, compiledRule{
			rule:            r,
			targets:         targets,
			ports:           ports,
			childExclusions: childExcl,
			proxy:           proxy,
		})
	}
	return &Matcher{
		cfg:          cfg,
		excludedPids: excl,
		rules:        compiled,
	}, nil
}

// Config returns a copy of the normalized EngineConfig.
func (m *Matcher) Config() EngineConfig {
	return m.cfg
}

// IsExcludedPID reports whether pid belongs to Sparkle/Mihomo/helper itself.
func (m *Matcher) IsExcludedPID(pid uint32) bool {
	_, ok := m.excludedPids[pid]
	return ok
}

// Match evaluates a process chain (chain[0] is the originating process, chain[1:] are verified ancestors).
func (m *Matcher) Match(chain []ProcessNode, proto RuleProtocol, dstPort uint16) MatchResult {
	if len(chain) == 0 {
		return MatchResult{}
	}
	self := chain[0]
	if m.IsExcludedPID(self.PID) {
		return MatchResult{}
	}
	selfPath := NormalizeWindowsPath(self.ExePath)
	selfBase := strings.ToLower(strings.TrimSpace(self.BaseName))
	if selfBase == "" && selfPath != "" {
		selfBase = baseNameWindows(selfPath)
	}

	for i := range m.rules {
		cr := &m.rules[i]
		if !protocolMatches(cr.rule.Protocol, proto) {
			continue
		}
		if !portMatches(cr.ports, dstPort) {
			continue
		}
		// 1. Direct match on originating process.
		if targetsMatch(cr.targets, selfPath, selfBase) {
			return MatchResult{
				Matched:  true,
				RuleID:   cr.rule.ID,
				RuleName: cr.rule.Name,
				Action:   cr.rule.Action,
				Proxy:    cr.proxy,
			}
		}
		// 2. Process-tree ancestor match (when enabled and child is not excluded).
		if cr.rule.IncludeChildren && len(chain) > 1 {
			if _, excluded := cr.childExclusions[selfBase]; excluded {
				continue
			}
			for _, anc := range chain[1:] {
				if m.IsExcludedPID(anc.PID) {
					break
				}
				ancPath := NormalizeWindowsPath(anc.ExePath)
				ancBase := strings.ToLower(strings.TrimSpace(anc.BaseName))
				if ancBase == "" && ancPath != "" {
					ancBase = baseNameWindows(ancPath)
				}
				if targetsMatch(cr.targets, ancPath, ancBase) {
					return MatchResult{
						Matched:         true,
						RuleID:          cr.rule.ID,
						RuleName:        cr.rule.Name,
						Action:          cr.rule.Action,
						Proxy:           cr.proxy,
						MatchedByParent: true,
					}
				}
			}
		}
	}
	return MatchResult{}
}

func compileTarget(t AppTarget) (compiledTarget, bool) {
	val := strings.TrimSpace(t.Value)
	if val == "" {
		return compiledTarget{}, false
	}
	val = NormalizeWindowsPath(val)
	kind := t.Kind
	if kind == "" || kind == MatchAuto {
		switch {
		case strings.ContainsAny(val, "*?"):
			kind = MatchGlob
		case strings.HasSuffix(val, `\`):
			kind = MatchDir
		case strings.Contains(val, `\`):
			if !strings.HasSuffix(val, ".exe") && !strings.Contains(baseNameWindows(val), ".") {
				kind = MatchDir
			} else {
				kind = MatchExact
			}
		default:
			kind = MatchName
		}
	}
	if kind == MatchDir {
		val = strings.TrimRight(val, `\`) + `\`
	}
	return compiledTarget{kind: kind, value: val}, true
}

func targetsMatch(targets []compiledTarget, exePath, baseName string) bool {
	for _, ct := range targets {
		switch ct.kind {
		case MatchExact:
			if exePath != "" && exePath == ct.value {
				return true
			}
		case MatchDir:
			if exePath != "" && strings.HasPrefix(exePath, ct.value) {
				return true
			}
		case MatchName:
			if baseName != "" && baseName == ct.value {
				return true
			}
		case MatchGlob:
			if strings.Contains(ct.value, `\`) {
				if exePath != "" && wildcardMatch(ct.value, exePath) {
					return true
				}
			} else {
				if baseName != "" && wildcardMatch(ct.value, baseName) {
					return true
				}
			}
		}
	}
	return false
}

func protocolMatches(ruleProto, pktProto RuleProtocol) bool {
	if ruleProto == "" || ruleProto == ProtoBoth {
		return true
	}
	return ruleProto == pktProto
}

func portMatches(ranges []PortRange, port uint16) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		if port >= r.Start && port <= r.End {
			return true
		}
	}
	return false
}

// NormalizeWindowsPath converts slashes to backslashes and lowercases a Windows path.
func NormalizeWindowsPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "/", `\`)
	// Strip \\?\ extended-length prefix if present.
	p = strings.TrimPrefix(p, `\\?\`)
	return strings.ToLower(p)
}

func baseNameWindows(normPath string) string {
	idx := strings.LastIndexByte(normPath, '\\')
	if idx >= 0 {
		return normPath[idx+1:]
	}
	return strings.ToLower(filepath.Base(normPath))
}

// wildcardMatch supports '*' (any chars including path separators for convenience across versioned dirs) and '?'.
func wildcardMatch(pattern, text string) bool {
	p, t := 0, 0
	starIdx, matchIdx := -1, 0
	for t < len(text) {
		if p < len(pattern) && (pattern[p] == '?' || pattern[p] == text[t]) {
			p++
			t++
		} else if p < len(pattern) && pattern[p] == '*' {
			starIdx = p
			matchIdx = t
			p++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			t = matchIdx
		} else {
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
