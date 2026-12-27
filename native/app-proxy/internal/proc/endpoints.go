package proc

import (
	"net/netip"
	"sync"
	"time"
)

// EndpointKey identifies a local socket endpoint (exact IP or unspecified wildcard IP).
type EndpointKey struct {
	Protocol  uint8
	LocalIP   netip.Addr
	LocalPort uint16
}

// FlowTuple identifies a 4-tuple connection for tracking TCP flow immutability.
type FlowTuple struct {
	SrcIP   netip.Addr
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16
}

type endpointEntry struct {
	pid        uint32
	endpointID uint64
	updatedAt  time.Time
	closedAt   time.Time
}

// EndpointTable maintains kernel-event-driven (SOCKET/FLOW) and warmed-up local socket -> PID mappings.
type EndpointTable struct {
	mu      sync.RWMutex
	entries map[EndpointKey]endpointEntry
	byID    map[uint64]EndpointKey
}

// NewEndpointTable creates an empty EndpointTable.
func NewEndpointTable() *EndpointTable {
	return &EndpointTable{
		entries: make(map[EndpointKey]endpointEntry, 1024),
		byID:    make(map[uint64]EndpointKey, 1024),
	}
}

// Upsert records or updates a socket endpoint -> PID mapping.
func (t *EndpointTable) Upsert(proto uint8, localIP netip.Addr, localPort uint16, pid uint32, endpointID uint64) {
	if pid == 0 || localPort == 0 {
		return
	}
	localIP = normalizeAddr(localIP)
	key := EndpointKey{Protocol: proto, LocalIP: localIP, LocalPort: localPort}
	now := time.Now()

	t.mu.Lock()
	t.entries[key] = endpointEntry{
		pid:        pid,
		endpointID: endpointID,
		updatedAt:  now,
	}
	if endpointID != 0 {
		t.byID[endpointID] = key
	}
	t.mu.Unlock()
}

// MarkClosed marks an endpoint closed with a brief grace window so trailing packets still resolve.
func (t *EndpointTable) MarkClosed(proto uint8, localIP netip.Addr, localPort uint16, endpointID uint64) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()

	if endpointID != 0 {
		if key, ok := t.byID[endpointID]; ok {
			if e, exists := t.entries[key]; exists && e.endpointID == endpointID {
				e.closedAt = now
				t.entries[key] = e
			}
			delete(t.byID, endpointID)
			return
		}
	}
	if localPort != 0 {
		key := EndpointKey{Protocol: proto, LocalIP: normalizeAddr(localIP), LocalPort: localPort}
		if e, exists := t.entries[key]; exists {
			e.closedAt = now
			t.entries[key] = e
		}
	}
}

// Lookup resolves a local (proto, ip, port) to its owning PID, trying exact IP first then wildcard (0.0.0.0 / ::).
func (t *EndpointTable) Lookup(proto uint8, localIP netip.Addr, localPort uint16) (uint32, bool) {
	if localPort == 0 {
		return 0, false
	}
	localIP = normalizeAddr(localIP)
	t.mu.RLock()
	defer t.mu.RUnlock()

	if e, ok := t.entries[EndpointKey{Protocol: proto, LocalIP: localIP, LocalPort: localPort}]; ok && e.pid != 0 {
		return e.pid, true
	}
	// Wildcard bind match for same IP family (very common for UDP sockets bound to 0.0.0.0 or ::).
	var wild netip.Addr
	if localIP.Is4() {
		wild = netip.IPv4Unspecified()
	} else {
		wild = netip.IPv6Unspecified()
	}
	if e, ok := t.entries[EndpointKey{Protocol: proto, LocalIP: wild, LocalPort: localPort}]; ok && e.pid != 0 {
		return e.pid, true
	}
	// Dual-stack IPv6 wildcard (::) can also carry IPv4 traffic on Windows.
	if localIP.Is4() {
		if e, ok := t.entries[EndpointKey{Protocol: proto, LocalIP: netip.IPv6Unspecified(), LocalPort: localPort}]; ok && e.pid != 0 {
			return e.pid, true
		}
	}
	return 0, false
}

// Prune removes stale closed entries past the grace period.
func (t *EndpointTable) Prune(grace time.Duration) {
	now := time.Now()
	t.mu.Lock()
	for k, e := range t.entries {
		if !e.closedAt.IsZero() && now.Sub(e.closedAt) > grace {
			delete(t.entries, k)
			if e.endpointID != 0 {
				delete(t.byID, e.endpointID)
			}
		}
	}
	t.mu.Unlock()
}

func normalizeAddr(a netip.Addr) netip.Addr {
	if !a.IsValid() {
		return netip.IPv4Unspecified()
	}
	return a.Unmap()
}
