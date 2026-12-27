package dns

import (
	"net/netip"
	"sync"
	"time"
)

type cacheEntry struct {
	domain    string
	expiresAt time.Time
}

// ReverseCache maps resolved IP addresses back to queried domain names for SOCKS5 ATYP=DOMAINNAME restoration.
type ReverseCache struct {
	mu      sync.RWMutex
	entries map[netip.Addr]cacheEntry
	maxSize int
}

// NewReverseCache creates a bounded reverse DNS cache.
func NewReverseCache(maxSize int) *ReverseCache {
	if maxSize <= 0 {
		maxSize = 8192
	}
	return &ReverseCache{
		entries: make(map[netip.Addr]cacheEntry, 512),
		maxSize: maxSize,
	}
}

// Record stores domain -> ips mappings with ttl.
func (c *ReverseCache) Record(domain string, ips []netip.Addr, ttl time.Duration) {
	if domain == "" || len(ips) == 0 {
		return
	}
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	exp := time.Now().Add(ttl)

	c.mu.Lock()
	if len(c.entries) >= c.maxSize {
		now := time.Now()
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxSize {
			// Evict roughly a quarter of entries when saturated.
			removed := 0
			target := c.maxSize / 4
			for k := range c.entries {
				delete(c.entries, k)
				removed++
				if removed >= target {
					break
				}
			}
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() {
			c.entries[ip] = cacheEntry{domain: domain, expiresAt: exp}
		}
	}
	c.mu.Unlock()
}

// Lookup returns the cached domain name for ip if still valid.
func (c *ReverseCache) Lookup(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return "", false
	}
	c.mu.RLock()
	e, ok := c.entries[ip]
	c.mu.RUnlock()
	if !ok || time.Now().After(e.expiresAt) {
		return "", false
	}
	return e.domain, true
}
