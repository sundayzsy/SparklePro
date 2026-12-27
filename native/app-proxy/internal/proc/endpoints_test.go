package proc

import (
	"net/netip"
	"testing"
	"time"
)

func TestEndpointTableExactWildcardAndGrace(t *testing.T) {
	tbl := NewEndpointTable()

	// Exact IPv4 bind.
	tbl.Upsert(6, netip.MustParseAddr("192.168.1.10"), 50001, 1001, 1)
	if pid, ok := tbl.Lookup(6, netip.MustParseAddr("192.168.1.10"), 50001); !ok || pid != 1001 {
		t.Fatalf("exact lookup = (%d,%v), want (1001,true)", pid, ok)
	}

	// Wildcard 0.0.0.0 UDP bind resolves concrete local IP.
	tbl.Upsert(17, netip.IPv4Unspecified(), 50002, 2002, 2)
	if pid, ok := tbl.Lookup(17, netip.MustParseAddr("192.168.1.10"), 50002); !ok || pid != 2002 {
		t.Fatalf("wildcard v4 lookup = (%d,%v), want (2002,true)", pid, ok)
	}

	// Dual-stack :: UDP bind resolves concrete IPv4 local IP.
	tbl.Upsert(17, netip.IPv6Unspecified(), 50003, 3003, 3)
	if pid, ok := tbl.Lookup(17, netip.MustParseAddr("10.0.0.8"), 50003); !ok || pid != 3003 {
		t.Fatalf("dual-stack :: lookup = (%d,%v), want (3003,true)", pid, ok)
	}

	// Grace period keeps closed entry temporarily, then Prune removes it.
	tbl.MarkClosed(6, netip.MustParseAddr("192.168.1.10"), 50001, 1)
	if pid, ok := tbl.Lookup(6, netip.MustParseAddr("192.168.1.10"), 50001); !ok || pid != 1001 {
		t.Fatalf("expected entry still present during grace period")
	}
	time.Sleep(15 * time.Millisecond)
	tbl.Prune(5 * time.Millisecond)
	if _, ok := tbl.Lookup(6, netip.MustParseAddr("192.168.1.10"), 50001); ok {
		t.Fatalf("expected pruned entry to be removed")
	}
}
