package config

import "testing"

func TestMatcherExactDirGlobPortsAndChildren(t *testing.T) {
	cfg := EngineConfig{
		Enabled:              true,
		DefaultProxy:         ProxyEndpoint{Address: "127.0.0.1:7897", SplitUDPByDestination: true},
		BypassPrivateNetwork: true,
		ExcludedPids:         []uint32{9999},
		DNS:                  DNSConfig{Mode: DNSModeSmart},
		Rules: []Rule{
			{
				ID:      "exact-codex",
				Name:    "Codex Exact",
				Enabled: true,
				Action:  ActionProxy,
				Targets: []AppTarget{{Kind: MatchExact, Value: `C:\Apps\Codex\codex.exe`}},
			},
			{
				ID:      "glob-codex",
				Name:    "Codex Versioned",
				Enabled: true,
				Action:  ActionProxy,
				Targets: []AppTarget{{Kind: MatchGlob, Value: `C:\Users\*\openai.chatgpt-*\*\codex.exe`}},
			},
			{
				ID:              "dir-antigravity",
				Name:            "Antigravity Dir+Tree",
				Enabled:         true,
				Action:          ActionProxy,
				IncludeChildren: true,
				ChildExclusions: []string{"powershell.exe"},
				Targets:         []AppTarget{{Kind: MatchDir, Value: `D:\soft\Antigravity`}},
				Proxy:           &ProxyEndpoint{Address: "127.0.0.1:17891"},
			},
			{
				ID:       "steam-web",
				Name:     "Steam Web UI",
				Enabled:  true,
				Action:   ActionProxy,
				Protocol: ProtoTCP,
				Ports:    "80; 443",
				Targets:  []AppTarget{{Kind: MatchName, Value: "steamwebhelper.exe"}},
			},
		},
	}

	m, err := NewMatcher(cfg)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	// 1. Exact path matches, same filename in another path does NOT match.
	if res := m.Match([]ProcessNode{{PID: 10, ExePath: `c:\apps\codex\codex.exe`}}, ProtoTCP, 443); !res.Matched || res.RuleID != "exact-codex" {
		t.Fatalf("expected exact-codex match, got %+v", res)
	}
	if res := m.Match([]ProcessNode{{PID: 11, ExePath: `d:\other\codex.exe`}}, ProtoTCP, 443); res.Matched {
		t.Fatalf("expected different path codex.exe NOT to match, got %+v", res)
	}

	// 2. Excluded PID never matches.
	if res := m.Match([]ProcessNode{{PID: 9999, ExePath: `C:\Apps\Codex\codex.exe`}}, ProtoTCP, 443); res.Matched {
		t.Fatalf("expected excluded PID not to match")
	}

	// 3. Glob matches across versioned directory.
	if res := m.Match([]ProcessNode{{PID: 12, ExePath: `C:\Users\Alice\openai.chatgpt-0.5.12\bin\codex.exe`}}, ProtoTCP, 443); !res.Matched || res.RuleID != "glob-codex" {
		t.Fatalf("expected glob-codex match, got %+v", res)
	}

	// 4. Directory scope matches nested helper binary directly (even without parent chain).
	if res := m.Match([]ProcessNode{{PID: 20, ExePath: `D:\soft\Antigravity\resources\bin\language_server_windows_x64.exe`}}, ProtoUDP, 443); !res.Matched || res.RuleID != "dir-antigravity" || res.Proxy.Address != "127.0.0.1:17891" {
		t.Fatalf("expected dir-antigravity match with custom proxy, got %+v", res)
	}

	// 5. Child process outside install dir inherits rule from parent, unless excluded.
	childChain := []ProcessNode{
		{PID: 31, ParentPID: 30, ExePath: `C:\Temp\helper_worker.exe`, BaseName: "helper_worker.exe", CreateTime: 200},
		{PID: 30, ExePath: `D:\soft\Antigravity\antigravity.exe`, BaseName: "antigravity.exe", CreateTime: 100},
	}
	if res := m.Match(childChain, ProtoTCP, 443); !res.Matched || !res.MatchedByParent || res.RuleID != "dir-antigravity" {
		t.Fatalf("expected child process to inherit dir-antigravity, got %+v", res)
	}
	excludedChildChain := []ProcessNode{
		{PID: 32, ParentPID: 30, ExePath: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, BaseName: "powershell.exe", CreateTime: 200},
		{PID: 30, ExePath: `D:\soft\Antigravity\antigravity.exe`, BaseName: "antigravity.exe", CreateTime: 100},
	}
	if res := m.Match(excludedChildChain, ProtoTCP, 443); res.Matched {
		t.Fatalf("expected excluded child powershell.exe NOT to inherit rule, got %+v", res)
	}

	// 6. Port & protocol restrictions (Steam Web UI: TCP 80/443 only).
	if res := m.Match([]ProcessNode{{PID: 40, ExePath: `D:\Steam\bin\cef\steamwebhelper.exe`}}, ProtoTCP, 443); !res.Matched || res.RuleID != "steam-web" {
		t.Fatalf("expected steam-web TCP 443 match, got %+v", res)
	}
	if res := m.Match([]ProcessNode{{PID: 40, ExePath: `D:\Steam\bin\cef\steamwebhelper.exe`}}, ProtoTCP, 27015); res.Matched {
		t.Fatalf("expected steam-web TCP 27015 NOT to match")
	}
	if res := m.Match([]ProcessNode{{PID: 40, ExePath: `D:\Steam\bin\cef\steamwebhelper.exe`}}, ProtoUDP, 443); res.Matched {
		t.Fatalf("expected steam-web UDP 443 NOT to match (protocol=tcp)")
	}
}
