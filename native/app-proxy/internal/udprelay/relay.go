package udprelay

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/dns"
	"sparklepro/app-proxy/internal/socks5"
	"sparklepro/app-proxy/internal/windivert"
)

// InboundInjector writes a synthesized inbound IP+UDP packet back into WinDivert.
type InboundInjector func(pkt []byte, isIPv6 bool, ifIdx, subIfIdx uint32)

// FlowMeta carries originating process metadata for UI connection attribution.
type FlowMeta struct {
	ProcessName string
	ProcessPath string
	RuleName    string
}

// ProxyBindHook records the local loopback UDP port opened toward Mihomo and returns a release callback.
type ProxyBindHook func(localPort uint16, meta FlowMeta) func()

// sessionKey isolates SOCKS5 UDP associations:
// - When SplitUDPByDestination=true (Follow Rules): dstIP/dstPort are populated so multi-target sockets do not bleed routes in Mihomo.
// - When SplitUDPByDestination=false (Fixed Group/Node): dstIP/dstPort are zero so one app UDP socket keeps a stable NAT mapping for voice/P2P.
type sessionKey struct {
	srcIP     netip.Addr
	srcPort   uint16
	dstIP     netip.Addr
	dstPort   uint16
	proxyAddr string
}

type udpSession struct {
	key        sessionKey
	srcIP      netip.Addr
	srcPort    uint16
	ifIdx      uint32
	subIfIdx   uint32
	assoc      *socks5.UDPAssociation
	udpConn    *net.UDPConn
	release    func()
	lastActive atomic.Int64
	mu         sync.Mutex
	domainMap  map[string]netip.Addr // domain -> last requested IP (for restoring replies carrying ATYP=DOMAIN)
	closed     atomic.Bool
}

// Relay forwards raw intercepted UDP datagrams over SOCKS5 UDP ASSOCIATE and injects replies back via WinDivert.
type Relay struct {
	ctx         context.Context
	cancel      context.CancelFunc
	inject      InboundInjector
	onProxyBind ProxyBindHook
	dnsCache    *dns.ReverseCache
	idleTTL    time.Duration
	mu         sync.Mutex
	sessions   map[sessionKey]*udpSession
	wg         sync.WaitGroup
	totalPkts  atomic.Int64
	replyPkts  atomic.Int64
	failedSess atomic.Int64
}

// New creates a UDP relay with an idle reaper (default 6 minutes so >5min idle connections survive).
func New(parentCtx context.Context, inject InboundInjector, dnsCache *dns.ReverseCache) *Relay {
	ctx, cancel := context.WithCancel(parentCtx)
	r := &Relay{
		ctx:      ctx,
		cancel:   cancel,
		inject:   inject,
		dnsCache: dnsCache,
		idleTTL:  6 * time.Minute,
		sessions: make(map[sessionKey]*udpSession, 128),
	}
	r.wg.Add(1)
	go r.reapLoop()
	return r
}

// SetProxyBindHook registers an optional callback invoked with the local loopback UDP port opened toward Mihomo.
func (r *Relay) SetProxyBindHook(hook ProxyBindHook) {
	r.onProxyBind = hook
}

// HandlePacket forwards a captured outbound UDP payload via proxy and ensures reply packets are injected back.
func (r *Relay) HandlePacket(
	srcIP netip.Addr,
	srcPort uint16,
	dstIP netip.Addr,
	dstPort uint16,
	payload []byte,
	proxy config.ProxyEndpoint,
	ifIdx, subIfIdx uint32,
	meta FlowMeta,
) {
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	// Copy payload because caller's WinDivert packet buffer will be reused immediately.
	data := make([]byte, len(payload))
	copy(data, payload)

	key := sessionKey{
		srcIP:     srcIP,
		srcPort:   srcPort,
		proxyAddr: proxy.Address,
	}
	if proxy.SplitUDPByDestination {
		key.dstIP = dstIP
		key.dstPort = dstPort
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		sess, err := r.getOrCreateSession(key, srcIP, srcPort, proxy, ifIdx, subIfIdx, meta)
		if err != nil {
			r.failedSess.Add(1)
			return
		}

		domain := ""
		if r.dnsCache != nil {
			if d, ok := r.dnsCache.Lookup(dstIP); ok {
				domain = d
				sess.mu.Lock()
				if sess.domainMap == nil {
					sess.domainMap = make(map[string]netip.Addr, 4)
				}
				sess.domainMap[d] = dstIP
				sess.mu.Unlock()
			}
		}

		pkt, err := socks5.EncodeUDPPacket(dstIP, dstPort, domain, data)
		if err != nil {
			return
		}
		sess.lastActive.Store(time.Now().UnixNano())
		if _, err := sess.udpConn.WriteToUDP(pkt, sess.assoc.RelayAddr); err != nil {
			r.closeSession(sess)
			return
		}
		r.totalPkts.Add(1)
	}()
}

// Stats returns active session count, forwarded outbound datagrams, inbound replies, and failed sessions.
func (r *Relay) Stats() (active int, outPkts, inPkts, failed int64) {
	r.mu.Lock()
	active = len(r.sessions)
	r.mu.Unlock()
	return active, r.totalPkts.Load(), r.replyPkts.Load(), r.failedSess.Load()
}

// Close closes all active UDP associations and stops background loops.
func (r *Relay) Close() {
	r.cancel()
	r.mu.Lock()
	all := make([]*udpSession, 0, len(r.sessions))
	for _, s := range r.sessions {
		all = append(all, s)
	}
	r.sessions = make(map[sessionKey]*udpSession)
	r.mu.Unlock()
	for _, s := range all {
		s.closeNow()
	}
	r.wg.Wait()
}

func (r *Relay) getOrCreateSession(
	key sessionKey,
	srcIP netip.Addr,
	srcPort uint16,
	proxy config.ProxyEndpoint,
	ifIdx, subIfIdx uint32,
	meta FlowMeta,
) (*udpSession, error) {
	r.mu.Lock()
	if existing, ok := r.sessions[key]; ok && !existing.closed.Load() {
		existing.lastActive.Store(time.Now().UnixNano())
		r.mu.Unlock()
		return existing, nil
	}
	r.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	assoc, err := socks5.DialUDPAssociate(dialCtx, proxy)
	cancel()
	if err != nil {
		return nil, err
	}

	bindAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
	if assoc.RelayAddr != nil && assoc.RelayAddr.IP.To4() == nil {
		bindAddr = &net.UDPAddr{IP: net.IPv6loopback, Port: 0}
	}
	udpConn, err := net.ListenUDP("udp", bindAddr)
	if err != nil {
		_ = assoc.Close()
		return nil, err
	}

	var release func()
	if r.onProxyBind != nil {
		if la, ok := udpConn.LocalAddr().(*net.UDPAddr); ok && la.Port > 0 {
			release = r.onProxyBind(uint16(la.Port), meta)
		}
	}

	sess := &udpSession{
		key:      key,
		srcIP:    srcIP,
		srcPort:  srcPort,
		ifIdx:    ifIdx,
		subIfIdx: subIfIdx,
		assoc:    assoc,
		udpConn:  udpConn,
		release:  release,
	}
	sess.lastActive.Store(time.Now().UnixNano())

	r.mu.Lock()
	if existing, ok := r.sessions[key]; ok && !existing.closed.Load() {
		r.mu.Unlock()
		sess.closeNow()
		return existing, nil
	}
	r.sessions[key] = sess
	r.mu.Unlock()

	// Watch TCP control connection per RFC 1928: when control conn closes, terminate UDP session.
	r.wg.Add(2)
	go r.watchControl(sess)
	go r.readReplies(sess)
	return sess, nil
}

func (r *Relay) watchControl(sess *udpSession) {
	defer r.wg.Done()
	var buf [16]byte
	for {
		_, err := sess.assoc.ControlConn.Read(buf[:])
		if err != nil {
			if err != io.EOF {
				// Expected on local shutdown or proxy restart.
			}
			r.closeSession(sess)
			return
		}
	}
}

func (r *Relay) readReplies(sess *udpSession) {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, _, err := sess.udpConn.ReadFromUDP(buf)
		if err != nil {
			r.closeSession(sess)
			return
		}
		remoteIP, remotePort, domain, payload, err := socks5.DecodeUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		if !remoteIP.IsValid() && domain != "" {
			sess.mu.Lock()
			if mapped, ok := sess.domainMap[domain]; ok {
				remoteIP = mapped
			}
			sess.mu.Unlock()
		}
		if !remoteIP.IsValid() && sess.key.dstIP.IsValid() {
			remoteIP = sess.key.dstIP
		}
		if !remoteIP.IsValid() {
			continue
		}
		remoteIP = remoteIP.Unmap()
		if remoteIP.Is4() != sess.srcIP.Is4() {
			continue
		}

		rawPkt, err := windivert.BuildUDPPacket(remoteIP, remotePort, sess.srcIP, sess.srcPort, payload)
		if err != nil {
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		r.inject(rawPkt, sess.srcIP.Is6(), sess.ifIdx, sess.subIfIdx)
		r.replyPkts.Add(1)
	}
}

func (r *Relay) closeSession(sess *udpSession) {
	r.mu.Lock()
	if cur, ok := r.sessions[sess.key]; ok && cur == sess {
		delete(r.sessions, sess.key)
	}
	r.mu.Unlock()
	sess.closeNow()
}

func (s *udpSession) closeNow() {
	if s.closed.Swap(true) {
		return
	}
	if s.release != nil {
		s.release()
	}
	_ = s.udpConn.Close()
	_ = s.assoc.Close()
}

func (r *Relay) reapLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-r.idleTTL).UnixNano()
			r.mu.Lock()
			var stale []*udpSession
			for k, s := range r.sessions {
				if s.lastActive.Load() < cutoff {
					stale = append(stale, s)
					delete(r.sessions, k)
				}
			}
			r.mu.Unlock()
			for _, s := range stale {
				s.closeNow()
			}
		}
	}
}
