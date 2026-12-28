//go:build windows

package engine

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/dns"
	"sparklepro/app-proxy/internal/proc"
	"sparklepro/app-proxy/internal/tcpstack"
	"sparklepro/app-proxy/internal/udprelay"
	"sparklepro/app-proxy/internal/windivert"
)

type flowDecisionKind uint8

const (
	flowBypass        flowDecisionKind = 1
	flowHijack        flowDecisionKind = 2
	flowResetOnPacket flowDecisionKind = 3
)

type tcpFlowEntry struct {
	kind   flowDecisionKind
	target tcpstack.FlowTarget
	seenAt int64
}

// FlowOwner identifies the real originating application for a loopback socket dialed to Mihomo.
type FlowOwner struct {
	Process     string `json:"process"`
	ProcessPath string `json:"processPath"`
	RuleName    string `json:"ruleName,omitempty"`
}

type proxyOwnerEntry struct {
	owner    FlowOwner
	closedAt time.Time
}

type holdKey struct {
	proto   uint8
	srcIP   netip.Addr
	srcPort uint16
}

type heldPacket struct {
	pkt      []byte
	addr     windivert.Address
	meta     windivert.PacketMeta
	enqueued time.Time
}

type runtimeSnapshot struct {
	matcher   *config.Matcher
	dnsPolicy *dns.Policy
}

// Status reports live health and counters over IPC.
type Status struct {
	Running         bool   `json:"running"`
	Enabled         bool   `json:"enabled"`
	PID             uint32 `json:"pid"`
	DnscachePID     uint32 `json:"dnscachePid"`
	UptimeSeconds   int64  `json:"uptimeSeconds"`
	RuleCount       int    `json:"ruleCount"`
	DNSMode         string `json:"dnsMode"`
	ActiveTCP       int64  `json:"activeTcp"`
	TotalTCP        int64  `json:"totalTcp"`
	FailedTCP       int64  `json:"failedTcp"`
	ActiveUDP       int    `json:"activeUdp"`
	TotalUDPPkts    int64  `json:"totalUdpPackets"`
	ReplyUDPPkts    int64  `json:"replyUdpPackets"`
	DNSProxied      int64  `json:"dnsProxied"`
	DNSLocalBypass  int64  `json:"dnsLocalBypass"`
	HoldQueueHits   int64  `json:"holdQueueHits"`
	HoldTimeouts    int64  `json:"holdTimeouts"`
	PassThruPackets int64  `json:"passThruPackets"`
}

// Engine coordinates WinDivert SOCKET+NETWORK handles, process tracking, DNS anti-leak, gVisor TCP, and raw UDP relay.
type Engine struct {
	dllPath string
	dll     *windivert.DLL

	socketHandle  *windivert.Handle
	networkHandle *windivert.Handle
	sendMu        sync.Mutex

	tracker   *proc.Tracker
	endpoints *proc.EndpointTable
	dnsCache  *dns.ReverseCache
	tcpStack  *tcpstack.Stack
	udpRelay  *udprelay.Relay

	snap        atomic.Pointer[runtimeSnapshot]
	dnscachePID atomic.Uint32
	startedAt   time.Time

	tcpFlowsMu sync.RWMutex
	tcpFlows   map[proc.FlowTuple]tcpFlowEntry

	proxyOwnersMu sync.RWMutex
	proxyOwners   map[string]proxyOwnerEntry

	holdMu    sync.Mutex
	holdQueue map[holdKey][]*heldPacket
	holdPkts  int
	holdBytes int

	ctx      context.Context
	cancel   context.CancelFunc
	stopping atomic.Bool
	wg       sync.WaitGroup

	statDNSProxied     atomic.Int64
	statDNSLocalBypass atomic.Int64
	statHoldHits       atomic.Int64
	statHoldTimeouts   atomic.Int64
	statPassThru       atomic.Int64
	statSocketEvents   atomic.Int64
	statSocketErrors   atomic.Int64
	statNetworkErrors  atomic.Int64
	statSendErrors     atomic.Int64
	statMatchedFlows   atomic.Int64
}

// New constructs an Engine (does not open WinDivert driver handles until Start is called).
func New(dllPath string, initialCfg config.EngineConfig) (*Engine, error) {
	e := &Engine{
		dllPath:   dllPath,
		tracker:   proc.NewTracker(),
		endpoints: proc.NewEndpointTable(),
		dnsCache:    dns.NewReverseCache(8192),
		tcpFlows:    make(map[proc.FlowTuple]tcpFlowEntry, 1024),
		proxyOwners: make(map[string]proxyOwnerEntry, 512),
		holdQueue:   make(map[holdKey][]*heldPacket, 64),
	}
	if err := e.UpdateConfig(initialCfg); err != nil {
		return nil, err
	}
	return e, nil
}

// UpdateConfig atomically swaps rules and DNS policy without tearing down WinDivert handles or active connections.
func (e *Engine) UpdateConfig(cfg config.EngineConfig) error {
	// Always exclude our own PID to guarantee zero recursion.
	selfPID := uint32(os.Getpid())
	hasSelf := false
	for _, p := range cfg.ExcludedPids {
		if p == selfPID {
			hasSelf = true
			break
		}
	}
	if !hasSelf {
		cfg.ExcludedPids = append(cfg.ExcludedPids, selfPID)
	}
	matcher, err := config.NewMatcher(cfg)
	if err != nil {
		return err
	}
	policy := dns.NewPolicy(cfg.DNS.Exclusions, cfg.DNS.DomesticSuffixes)
	nextSnap := &runtimeSnapshot{
		matcher:   matcher,
		dnsPolicy: policy,
	}
	prev := e.snap.Swap(nextSnap)
	wasEnabled := prev != nil && prev.matcher.Config().Enabled
	if cfg.Enabled && !wasEnabled && cfg.DNS.Mode != config.DNSModeOff {
		flushed := proc.FlushWindowsDNSCache()
		log.Printf("[app-proxy] flushed Windows DNS cache on enable: ok=%v", flushed)
	}
	if cfg.Enabled && !wasEnabled && e.networkHandle != nil {
		resetV4, resetOnPkt := e.resetExistingProxyTCPConnections(nextSnap)
		if resetV4 > 0 || resetOnPkt > 0 {
			log.Printf("[app-proxy] reset stale proxy TCP sockets on enable: resetV4=%d resetOnPkt=%d", resetV4, resetOnPkt)
		}
	}
	enabledRules := 0
	for _, r := range cfg.Rules {
		if r.Enabled {
			enabledRules++
		}
	}
	log.Printf("[app-proxy] config updated: enabled=%v defaultProxy=%s dnsMode=%s interceptDnscache=%v rules=%d/%d excludedPids=%v",
		cfg.Enabled, cfg.DefaultProxy.Address, cfg.DNS.Mode, cfg.ShouldInterceptDnscache(), enabledRules, len(cfg.Rules), cfg.ExcludedPids)
	return nil
}

// Start loads WinDivert.dll, opens SOCKET + NETWORK handles, warms up existing endpoints, and starts packet loops.
func (e *Engine) Start(parentCtx context.Context) error {
	dll, err := windivert.LoadDLL(e.dllPath)
	if err != nil {
		return err
	}
	e.dll = dll
	e.ctx, e.cancel = context.WithCancel(parentCtx)
	e.startedAt = time.Now()

	// Refresh Windows Dnscache PID for port-53 anti-leak.
	if pid, err := proc.QueryDnscachePID(); err == nil {
		e.dnscachePID.Store(pid)
	} else {
		log.Printf("[app-proxy] warn: QueryDnscachePID failed: %v", err)
	}
	log.Printf("[app-proxy] starting engine: pid=%d dnscachePid=%d dll=%s", os.Getpid(), e.dnscachePID.Load(), e.dllPath)

	// Open SOCKET layer first (SNIFF | RECV_ONLY) so new socket events start recording immediately.
	// Retry briefly in case WinDivert.sys is still finishing STOP_PENDING right after an in-place app update.
	sockH, err := openWinDivertWithRetry(parentCtx, dll, "tcp or udp", windivert.LayerSocket, 1000, windivert.FlagSniff|windivert.FlagRecvOnly)
	if err != nil {
		return fmt.Errorf("open WinDivert SOCKET layer: %w", err)
	}
	_ = sockH.SetParam(windivert.ParamQueueLength, 8192)
	_ = sockH.SetParam(windivert.ParamQueueSize, 8*1024*1024)
	e.socketHandle = sockH

	// Warm up existing endpoints: preserve unmatched direct flows while resetting orphaned proxy TCP sockets.
	e.warmupEndpoints()

	// Open NETWORK layer capturing ONLY outbound non-loopback TCP/UDP (unselected inbound downloads never enter user space).
	netH, err := openWinDivertWithRetry(parentCtx, dll, "outbound and !loopback and (tcp or udp)", windivert.LayerNetwork, 0, 0)
	if err != nil {
		_ = sockH.Close()
		return fmt.Errorf("open WinDivert NETWORK layer: %w", err)
	}
	_ = netH.SetParam(windivert.ParamQueueLength, 8192)
	_ = netH.SetParam(windivert.ParamQueueSize, 16*1024*1024)
	_ = netH.SetParam(windivert.ParamQueueTime, 2000)
	e.networkHandle = netH

	ts, err := tcpstack.New(e.ctx, e.resolveTCPFlow, e.injectInbound, e.cleanupTCPFlow, e.dnsCache)
	if err != nil {
		_ = netH.Close()
		_ = sockH.Close()
		return err
	}
	ts.SetProxyBindHook(func(localPort uint16, target tcpstack.FlowTarget) func() {
		return e.registerProxyOwner("tcp", localPort, FlowOwner{
			Process:     target.ProcessName,
			ProcessPath: target.ProcessPath,
			RuleName:    target.RuleName,
		})
	})
	e.tcpStack = ts
	ur := udprelay.New(e.ctx, e.injectInbound, e.dnsCache)
	ur.SetProxyBindHook(func(localPort uint16, meta udprelay.FlowMeta) func() {
		return e.registerProxyOwner("udp", localPort, FlowOwner{
			Process:     meta.ProcessName,
			ProcessPath: meta.ProcessPath,
			RuleName:    meta.RuleName,
		})
	})
	e.udpRelay = ur

	e.wg.Add(4)
	go e.socketLoop()
	go e.networkLoop()
	go e.holdSweepLoop()
	go e.maintenanceLoop()

	return nil
}

// Stop resets active hijacked TCP sockets cleanly so apps reconnect promptly, then shuts down WinDivert, gVisor, and UDP relay.
func (e *Engine) Stop() {
	e.stopping.Store(true)

	// Stop receiving new outbound packets/events first while keeping networkHandle open for outbound->inbound RST injection.
	if e.networkHandle != nil {
		_ = e.networkHandle.Shutdown(windivert.ShutdownRecv)
	}
	if e.socketHandle != nil {
		_ = e.socketHandle.Shutdown(windivert.ShutdownRecv)
	}

	// Abort active hijacked TCP connections via both gVisor RST (IPv4+IPv6) and Windows SetTcpEntry DELETE_TCB (IPv4).
	aborted := 0
	if e.tcpStack != nil {
		aborted = e.tcpStack.AbortActiveConnections()
	}
	deletedV4 := e.deleteActiveHijackedTCPv4()
	if aborted > 0 || deletedV4 > 0 {
		log.Printf("[app-proxy] shutdown reset active hijacked TCP flows: aborted=%d deletedV4=%d", aborted, deletedV4)
		if aborted > 0 {
			// Allow gVisor egressLoop to flush synthesized TCP RST packets into WinDivert before closing the handle.
			time.Sleep(80 * time.Millisecond)
		}
	}

	if e.cancel != nil {
		e.cancel()
	}
	if e.networkHandle != nil {
		_ = e.networkHandle.Shutdown(windivert.ShutdownBoth)
	}
	if e.socketHandle != nil {
		_ = e.socketHandle.Shutdown(windivert.ShutdownBoth)
	}
	if e.tcpStack != nil {
		e.tcpStack.Close()
	}
	if e.udpRelay != nil {
		e.udpRelay.Close()
	}
	if e.networkHandle != nil {
		_ = e.networkHandle.Close()
	}
	if e.socketHandle != nil {
		_ = e.socketHandle.Close()
	}
	e.wg.Wait()
}

func openWinDivertWithRetry(
	ctx context.Context,
	dll *windivert.DLL,
	filter string,
	layer uint32,
	priority int16,
	flags uint64,
) (*windivert.Handle, error) {
	const maxAttempts = 10
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		h, err := dll.Open(filter, layer, priority, flags)
		if err == nil {
			if attempt > 1 {
				log.Printf("[app-proxy] WinDivertOpen(layer=%d) succeeded on attempt %d", layer, attempt)
			}
			return h, nil
		}
		lastErr = err
		if attempt == maxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil, lastErr
}

func (e *Engine) deleteActiveHijackedTCPv4() int {
	e.tcpFlowsMu.RLock()
	tuples := make([]proc.FlowTuple, 0, len(e.tcpFlows))
	for tuple, fe := range e.tcpFlows {
		if fe.kind == flowHijack && tuple.SrcIP.Is4() && tuple.DstIP.Is4() {
			tuples = append(tuples, tuple)
		}
	}
	e.tcpFlowsMu.RUnlock()

	deleted := 0
	for _, t := range tuples {
		if proc.DeleteTCPv4Connection(t.SrcIP, t.SrcPort, t.DstIP, t.DstPort) {
			deleted++
		}
	}
	return deleted
}

// Status returns a live engine telemetry snapshot.
func (e *Engine) Status() Status {
	s := e.snap.Load()
	var activeTCP, totalTCP, failedTCP int64
	if e.tcpStack != nil {
		activeTCP, totalTCP, failedTCP = e.tcpStack.Stats()
	}
	var activeUDP int
	var outUDP, inUDP int64
	if e.udpRelay != nil {
		activeUDP, outUDP, inUDP, _ = e.udpRelay.Stats()
	}
	var ruleCount int
	var enabled bool
	var dnsMode string
	if s != nil {
		cfg := s.matcher.Config()
		enabled = cfg.Enabled
		dnsMode = string(cfg.DNS.Mode)
		for _, r := range cfg.Rules {
			if r.Enabled {
				ruleCount++
			}
		}
	}
	var uptime int64
	if !e.startedAt.IsZero() {
		uptime = int64(time.Since(e.startedAt).Seconds())
	}
	return Status{
		Running:         e.networkHandle != nil,
		Enabled:         enabled,
		PID:             uint32(os.Getpid()),
		DnscachePID:     e.dnscachePID.Load(),
		UptimeSeconds:   uptime,
		RuleCount:       ruleCount,
		DNSMode:         dnsMode,
		ActiveTCP:       activeTCP,
		TotalTCP:        totalTCP,
		FailedTCP:       failedTCP,
		ActiveUDP:       activeUDP,
		TotalUDPPkts:    outUDP,
		ReplyUDPPkts:    inUDP,
		DNSProxied:      e.statDNSProxied.Load(),
		DNSLocalBypass:  e.statDNSLocalBypass.Load(),
		HoldQueueHits:   e.statHoldHits.Load(),
		HoldTimeouts:    e.statHoldTimeouts.Load(),
		PassThruPackets: e.statPassThru.Load(),
	}
}

func isActiveResettableTCPState(state uint32) bool {
	switch state {
	case proc.MIBTCPStateSynRcvd,
		proc.MIBTCPStateEstab,
		proc.MIBTCPStateFinWait1,
		proc.MIBTCPStateFinWait2,
		proc.MIBTCPStateCloseWait:
		return true
	default:
		return false
	}
}

func (e *Engine) endpointMatchesProxy(ep proc.ExistingEndpoint, s *runtimeSnapshot) bool {
	if s == nil || ep.PID == 0 {
		return false
	}
	cfg := s.matcher.Config()
	if !cfg.Enabled || s.matcher.IsExcludedPID(ep.PID) {
		return false
	}
	remoteIP := ep.RemoteIP.Unmap()
	if cfg.BypassPrivateNetwork && ep.RemotePort != 53 && windivert.IsPrivateOrLocalIP(remoteIP) {
		return false
	}
	chain := e.tracker.ResolveChain(ep.PID)
	if len(chain) == 0 {
		return false
	}
	res := s.matcher.Match(chain, config.ProtoTCP, ep.RemotePort)
	return res.Matched && res.Action == config.ActionProxy
}

func (e *Engine) resetExistingProxyTCPConnections(s *runtimeSnapshot) (resetV4, resetOnPkt int) {
	if s == nil || !s.matcher.Config().Enabled {
		return 0, 0
	}
	existing := proc.SnapshotExistingEndpoints()
	now := time.Now().UnixNano()
	e.tcpFlowsMu.Lock()
	defer e.tcpFlowsMu.Unlock()
	for _, ep := range existing {
		if ep.Protocol != windivert.ProtoTCP || ep.IsListen || ep.RemotePort == 0 || !ep.RemoteIP.IsValid() {
			continue
		}
		if !isActiveResettableTCPState(ep.TCPState) {
			continue
		}
		tuple := proc.FlowTuple{
			SrcIP:   ep.LocalIP.Unmap(),
			SrcPort: ep.LocalPort,
			DstIP:   ep.RemoteIP.Unmap(),
			DstPort: ep.RemotePort,
		}
		if cur, exists := e.tcpFlows[tuple]; exists && cur.kind == flowHijack {
			continue
		}
		if !e.endpointMatchesProxy(ep, s) {
			continue
		}
		if tuple.SrcIP.Is4() && tuple.DstIP.Is4() && proc.DeleteTCPv4Connection(tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort) {
			delete(e.tcpFlows, tuple)
			resetV4++
			continue
		}
		e.tcpFlows[tuple] = tcpFlowEntry{kind: flowResetOnPacket, seenAt: now}
		resetOnPkt++
	}
	return resetV4, resetOnPkt
}

func (e *Engine) warmupEndpoints() {
	existing := proc.SnapshotExistingEndpoints()
	now := time.Now().UnixNano()
	s := e.snap.Load()
	var bypassCnt, resetV4, resetOnPkt, synSkipped int
	e.tcpFlowsMu.Lock()
	for _, ep := range existing {
		e.endpoints.Upsert(ep.Protocol, ep.LocalIP, ep.LocalPort, ep.PID, 0)
		if ep.Protocol == windivert.ProtoTCP && !ep.IsListen && ep.RemotePort != 0 && ep.RemoteIP.IsValid() {
			// Never mark SYN_SENT as bypass: SYN retransmits from an update/startup blackout should be hijacked once ready.
			if ep.TCPState == proc.MIBTCPStateSynSent {
				synSkipped++
				continue
			}
			tuple := proc.FlowTuple{
				SrcIP:   ep.LocalIP.Unmap(),
				SrcPort: ep.LocalPort,
				DstIP:   ep.RemoteIP.Unmap(),
				DstPort: ep.RemotePort,
			}
			// Reset pre-existing active TCP sockets belonging to enabled proxy rules (e.g. orphaned half-open sockets
			// left behind after an update or crash) so those apps reconnect cleanly through the new proxy instead of hanging.
			if s != nil && s.matcher.Config().Enabled && isActiveResettableTCPState(ep.TCPState) && e.endpointMatchesProxy(ep, s) {
				if tuple.SrcIP.Is4() && tuple.DstIP.Is4() && proc.DeleteTCPv4Connection(tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort) {
					resetV4++
					continue
				}
				e.tcpFlows[tuple] = tcpFlowEntry{kind: flowResetOnPacket, seenAt: now}
				resetOnPkt++
				continue
			}
			e.tcpFlows[tuple] = tcpFlowEntry{kind: flowBypass, seenAt: now}
			bypassCnt++
		}
	}
	e.tcpFlowsMu.Unlock()
	if resetV4 > 0 || resetOnPkt > 0 || synSkipped > 0 {
		log.Printf("[app-proxy] warmup endpoints: bypass=%d resetV4=%d resetOnPkt=%d synSkipped=%d",
			bypassCnt, resetV4, resetOnPkt, synSkipped)
	}
}

func (e *Engine) socketLoop() {
	defer e.wg.Done()
	var addr windivert.Address
	for {
		_, err := e.socketHandle.Recv(nil, &addr)
		if err != nil {
			if e.stopping.Load() {
				return
			}
			select {
			case <-e.ctx.Done():
				return
			default:
				if n := e.statSocketErrors.Add(1); n <= 10 || n%1000 == 0 {
					log.Printf("[app-proxy] socketLoop Recv error (#%d): %v", n, err)
				}
				continue
			}
		}
		e.statSocketEvents.Add(1)
		sd := addr.SocketData()
		if sd.Protocol != windivert.ProtoTCP && sd.Protocol != windivert.ProtoUDP {
			continue
		}
		switch addr.Event() {
		case windivert.EventSocketBind, windivert.EventSocketConnect, windivert.EventSocketAccept:
			e.endpoints.Upsert(sd.Protocol, sd.LocalAddr, sd.LocalPort, sd.ProcessID, sd.EndpointID)
			e.releaseHeldForEndpoint(sd.Protocol, sd.LocalAddr, sd.LocalPort, sd.ProcessID)
		case windivert.EventSocketClose:
			e.endpoints.MarkClosed(sd.Protocol, sd.LocalAddr, sd.LocalPort, sd.EndpointID)
		}
	}
}

func (e *Engine) networkLoop() {
	defer e.wg.Done()
	buf := make([]byte, 65535)
	var addr windivert.Address
	for {
		n, err := e.networkHandle.Recv(buf, &addr)
		if err != nil {
			if e.stopping.Load() {
				return
			}
			select {
			case <-e.ctx.Done():
				return
			default:
				if cnt := e.statNetworkErrors.Add(1); cnt <= 10 || cnt%1000 == 0 {
					log.Printf("[app-proxy] networkLoop Recv error (#%d): %v", cnt, err)
				}
				continue
			}
		}
		pkt := buf[:n]
		s := e.snap.Load()
		if s == nil || !s.matcher.Config().Enabled {
			e.passThru(pkt, &addr)
			continue
		}
		meta, ok := windivert.ParsePacket(pkt)
		if !ok {
			e.passThru(pkt, &addr)
			continue
		}

		// Fast-path for established TCP flows (immutable decision per 4-tuple).
		if meta.Protocol == windivert.ProtoTCP {
			tuple := proc.FlowTuple{
				SrcIP:   meta.SrcIP,
				SrcPort: meta.SrcPort,
				DstIP:   meta.DstIP,
				DstPort: meta.DstPort,
			}
			isNewSYN := (meta.TCPFlags&windivert.TCPFlagSYN) != 0 && (meta.TCPFlags&windivert.TCPFlagACK) == 0
			e.tcpFlowsMu.RLock()
			fe, exists := e.tcpFlows[tuple]
			e.tcpFlowsMu.RUnlock()
			if exists {
				if fe.kind == flowHijack {
					e.feedTCP(pkt, &addr, meta)
					continue
				}
				if fe.kind == flowResetOnPacket && !isNewSYN {
					e.tcpFlowsMu.Lock()
					delete(e.tcpFlows, tuple)
					e.tcpFlowsMu.Unlock()
					if (meta.TCPFlags & windivert.TCPFlagRST) == 0 {
						if rst, err := windivert.BuildTCPRSTPacket(meta.DstIP, meta.DstPort, meta.SrcIP, meta.SrcPort, meta.TCPAck); err == nil {
							ifIdx, subIfIdx := addr.NetworkData()
							e.injectInbound(rst, meta.SrcIP.Is6(), ifIdx, subIfIdx)
						}
					}
					continue
				}
				// Never keep a stale flowBypass/flowResetOnPacket decision across a brand-new SYN (port reuse or SYN retransmit).
				if !isNewSYN {
					e.passThru(pkt, &addr)
					continue
				}
			}
			// Never hijack a mid-stream TCP packet (only SYN without ACK starts a new connection).
			if !isNewSYN {
				e.setTCPFlow(tuple, tcpFlowEntry{kind: flowBypass, seenAt: time.Now().UnixNano()})
				e.passThru(pkt, &addr)
				continue
			}
		}

		pid, found := e.endpoints.Lookup(meta.Protocol, meta.SrcIP, meta.SrcPort)
		if !found {
			// Hold briefly for SOCKET event arrival to prevent first-packet/short-connection/UDP race leaks.
			if e.enqueueHeld(pkt, addr, meta, s.matcher.Config()) {
				continue
			}
			// Queue saturated: immediate fallback lookup before passthrough.
			if fbPID, ok := proc.LookupEndpointTablePID(meta.Protocol, meta.SrcIP, meta.SrcPort); ok {
				e.endpoints.Upsert(meta.Protocol, meta.SrcIP, meta.SrcPort, fbPID, 0)
				pid = fbPID
				found = true
			}
		}
		if !found {
			e.passThru(pkt, &addr)
			continue
		}
		e.dispatchWithPID(pkt, &addr, meta, pid, s)
	}
}

func (e *Engine) dispatchWithPID(pkt []byte, addr *windivert.Address, meta windivert.PacketMeta, pid uint32, s *runtimeSnapshot) {
	cfg := s.matcher.Config()
	if s.matcher.IsExcludedPID(pid) {
		if meta.Protocol == windivert.ProtoTCP {
			e.setTCPFlow(flowTupleFromMeta(meta), tcpFlowEntry{kind: flowBypass, seenAt: time.Now().UnixNano()})
		}
		e.passThru(pkt, addr)
		return
	}

	// 1. Port-53 DNS anti-leak path (exempt from BypassPrivateNetwork so router DNS 192.168.x.1:53 is also covered).
	if meta.DstPort == 53 && cfg.DNS.Mode != config.DNSModeOff {
		handled := e.tryHandleDNS(pkt, addr, meta, pid, s)
		if handled {
			return
		}
	}

	// 2. Skip private/local destinations for non-DNS traffic when configured.
	if cfg.BypassPrivateNetwork && windivert.IsPrivateOrLocalIP(meta.DstIP) {
		if meta.Protocol == windivert.ProtoTCP {
			e.setTCPFlow(flowTupleFromMeta(meta), tcpFlowEntry{kind: flowBypass, seenAt: time.Now().UnixNano()})
		}
		e.passThru(pkt, addr)
		return
	}

	// 3. Match application rules (including directory scope, glob, and creation-time-verified process tree).
	proto := config.ProtoTCP
	if meta.Protocol == windivert.ProtoUDP {
		proto = config.ProtoUDP
	}
	chain := e.tracker.ResolveChain(pid)
	res := s.matcher.Match(chain, proto, meta.DstPort)
	if !res.Matched || res.Action == config.ActionDirect {
		if meta.Protocol == windivert.ProtoTCP {
			e.setTCPFlow(flowTupleFromMeta(meta), tcpFlowEntry{kind: flowBypass, seenAt: time.Now().UnixNano()})
		}
		e.passThru(pkt, addr)
		return
	}

	procName, procPath := resolveDisplayProcess(chain)
	ifIdx, subIfIdx := addr.NetworkData()
	if cnt := e.statMatchedFlows.Add(1); cnt <= 30 || cnt%200 == 0 {
		log.Printf("[app-proxy] match #%d proto=%s pid=%d(%s) rule=%q %s:%d -> %s:%d via=%s ifIdx=%d",
			cnt, proto, pid, procName, res.RuleName, meta.SrcIP, meta.SrcPort, meta.DstIP, meta.DstPort, res.Proxy.Address, ifIdx)
	}
	if meta.Protocol == windivert.ProtoTCP {
		e.setTCPFlow(flowTupleFromMeta(meta), tcpFlowEntry{
			kind: flowHijack,
			target: tcpstack.FlowTarget{
				Proxy:       res.Proxy,
				IfIdx:       ifIdx,
				SubIfIdx:    subIfIdx,
				ProcessName: procName,
				ProcessPath: procPath,
				RuleName:    res.RuleName,
			},
			seenAt: time.Now().UnixNano(),
		})
		e.feedTCP(pkt, addr, meta)
		return
	}

	// UDP raw datagram relay.
	payload := pkt[meta.PayloadOff : meta.PayloadOff+meta.PayloadLen]
	e.udpRelay.HandlePacket(meta.SrcIP, meta.SrcPort, meta.DstIP, meta.DstPort, payload, res.Proxy, ifIdx, subIfIdx, udprelay.FlowMeta{
		ProcessName: procName,
		ProcessPath: procPath,
		RuleName:    res.RuleName,
	})
}

func (e *Engine) tryHandleDNS(pkt []byte, addr *windivert.Address, meta windivert.PacketMeta, pid uint32, s *runtimeSnapshot) bool {
	cfg := s.matcher.Config()
	isDnscache := cfg.ShouldInterceptDnscache() && pid == e.dnscachePID.Load() && pid != 0

	var dnsProxy config.ProxyEndpoint
	if isDnscache {
		dnsProxy = cfg.EffectiveDNSProxy()
	} else {
		// Check if the originating app directly matches an enabled proxy rule.
		proto := config.ProtoUDP
		if meta.Protocol == windivert.ProtoTCP {
			proto = config.ProtoTCP
		}
		chain := e.tracker.ResolveChain(pid)
		res := s.matcher.Match(chain, proto, 53)
		if !res.Matched || res.Action != config.ActionProxy {
			return false
		}
		dnsProxy = res.Proxy
	}

	// Handle UDP 53 immediately by inspecting QNAME.
	if meta.Protocol == windivert.ProtoUDP {
		payload := pkt[meta.PayloadOff : meta.PayloadOff+meta.PayloadLen]
		qinfo, err := dns.ParseQuery(payload)
		if err != nil {
			return false
		}
		if s.dnsPolicy.IsLocalExcluded(qinfo.QName) {
			e.statDNSLocalBypass.Add(1)
			e.passThru(pkt, addr)
			return true
		}
		// In smart mode, Dnscache queries for domestic domains stay local to preserve unselected apps' domestic CDNs.
		if isDnscache && cfg.DNS.Mode == config.DNSModeSmart && s.dnsPolicy.IsDomestic(qinfo.QName) {
			e.statDNSLocalBypass.Add(1)
			e.passThru(pkt, addr)
			return true
		}

		queryCopy := make([]byte, len(payload))
		copy(queryCopy, payload)
		ifIdx, subIfIdx := addr.NetworkData()
		upstreams := append([]string(nil), cfg.DNS.Upstreams...)
		maxTTL := time.Duration(cfg.DNS.CacheTTLMaxSeconds) * time.Second

		e.statDNSProxied.Add(1)
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			resp, err := dns.ForwardOverSOCKS5TCP(e.ctx, dnsProxy, upstreams, queryCopy, e.dnsCache, maxTTL)
			if err != nil {
				log.Printf("[app-proxy] dns forward failed qname=%s via=%s: %v", qinfo.QName, dnsProxy.Address, err)
				resp, err = dns.BuildServFail(queryCopy)
				if err != nil {
					return
				}
			}
			rawReply, err := windivert.BuildUDPPacket(meta.DstIP, 53, meta.SrcIP, meta.SrcPort, resp)
			if err != nil {
				return
			}
			e.injectInbound(rawReply, meta.SrcIP.Is6(), ifIdx, subIfIdx)
		}()
		return true
	}

	// TCP 53 fallback: hand into gVisor with IsDNS=true so TCP DNS also routes over SOCKS5 without leaking.
	ifIdx, subIfIdx := addr.NetworkData()
	e.setTCPFlow(flowTupleFromMeta(meta), tcpFlowEntry{
		kind: flowHijack,
		target: tcpstack.FlowTarget{
			Proxy:        dnsProxy,
			IfIdx:        ifIdx,
			SubIfIdx:     subIfIdx,
			IsDNS:        true,
			DNSUpstreams: append([]string(nil), cfg.DNS.Upstreams...),
			DNSMaxTTL:    time.Duration(cfg.DNS.CacheTTLMaxSeconds) * time.Second,
		},
		seenAt: time.Now().UnixNano(),
	})
	e.statDNSProxied.Add(1)
	e.feedTCP(pkt, addr, meta)
	return true
}

func (e *Engine) feedTCP(pkt []byte, addr *windivert.Address, meta windivert.PacketMeta) {
	// Always recalculate IP/TCP checksums before feeding gVisor to guard against Windows NIC TX checksum offloading.
	e.dll.CalcChecksums(pkt, addr, 0)
	e.tcpStack.InjectOutbound(pkt, meta.Version == 6)
}

func (e *Engine) passThru(pkt []byte, addr *windivert.Address) {
	e.sendMu.Lock()
	_, err := e.networkHandle.Send(pkt, addr)
	e.sendMu.Unlock()
	if err != nil && !e.stopping.Load() {
		if cnt := e.statSendErrors.Add(1); cnt <= 10 || cnt%500 == 0 {
			log.Printf("[app-proxy] passThru Send error (#%d): %v", cnt, err)
		}
	}
	e.statPassThru.Add(1)
}

func (e *Engine) injectInbound(pkt []byte, isIPv6 bool, ifIdx, subIfIdx uint32) {
	var addr windivert.Address
	addr.SetOutbound(false)
	addr.SetIPv6(isIPv6)
	addr.SetNetworkData(ifIdx, subIfIdx)
	e.dll.CalcChecksums(pkt, &addr, 0)
	e.sendMu.Lock()
	_, err := e.networkHandle.Send(pkt, &addr)
	e.sendMu.Unlock()
	if err != nil && !e.stopping.Load() {
		if cnt := e.statSendErrors.Add(1); cnt <= 10 || cnt%500 == 0 {
			log.Printf("[app-proxy] injectInbound Send error (#%d, ifIdx=%d, subIfIdx=%d, ipv6=%v): %v", cnt, ifIdx, subIfIdx, isIPv6, err)
		}
	}
}

func (e *Engine) enqueueHeld(pkt []byte, addr windivert.Address, meta windivert.PacketMeta, cfg config.EngineConfig) bool {
	e.holdMu.Lock()
	defer e.holdMu.Unlock()

	if e.holdPkts >= cfg.MaxHoldPackets || e.holdBytes+len(pkt) > cfg.MaxHoldBytes {
		return false
	}
	key := holdKey{proto: meta.Protocol, srcIP: meta.SrcIP, srcPort: meta.SrcPort}
	if len(e.holdQueue[key]) >= 8 {
		return false
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	e.holdQueue[key] = append(e.holdQueue[key], &heldPacket{
		pkt:      cp,
		addr:     addr,
		meta:     meta,
		enqueued: time.Now(),
	})
	e.holdPkts++
	e.holdBytes += len(cp)
	return true
}

func (e *Engine) releaseHeldForEndpoint(proto uint8, localIP netip.Addr, localPort uint16, pid uint32) {
	if pid == 0 || localPort == 0 {
		return
	}
	localIP = localIP.Unmap()
	var matched []*heldPacket

	e.holdMu.Lock()
	if len(e.holdQueue) > 0 {
		if localIP.IsUnspecified() {
			for k, list := range e.holdQueue {
				if k.proto == proto && k.srcPort == localPort {
					matched = append(matched, list...)
					for _, hp := range list {
						e.holdPkts--
						e.holdBytes -= len(hp.pkt)
					}
					delete(e.holdQueue, k)
				}
			}
		} else {
			key := holdKey{proto: proto, srcIP: localIP, srcPort: localPort}
			if list, ok := e.holdQueue[key]; ok {
				matched = list
				for _, hp := range list {
					e.holdPkts--
					e.holdBytes -= len(hp.pkt)
				}
				delete(e.holdQueue, key)
			}
		}
	}
	e.holdMu.Unlock()

	if len(matched) == 0 {
		return
	}
	s := e.snap.Load()
	for _, hp := range matched {
		e.statHoldHits.Add(1)
		if s == nil || !s.matcher.Config().Enabled {
			e.passThru(hp.pkt, &hp.addr)
			continue
		}
		e.dispatchWithPID(hp.pkt, &hp.addr, hp.meta, pid, s)
	}
}

func (e *Engine) holdSweepLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			s := e.snap.Load()
			timeout := 25 * time.Millisecond
			if s != nil {
				timeout = time.Duration(s.matcher.Config().HoldTimeoutMs) * time.Millisecond
			}
			now := time.Now()
			var expired []*heldPacket

			e.holdMu.Lock()
			for k, list := range e.holdQueue {
				if len(list) == 0 {
					delete(e.holdQueue, k)
					continue
				}
				if now.Sub(list[0].enqueued) >= timeout {
					expired = append(expired, list...)
					for _, hp := range list {
						e.holdPkts--
						e.holdBytes -= len(hp.pkt)
					}
					delete(e.holdQueue, k)
				}
			}
			e.holdMu.Unlock()

			for _, hp := range expired {
				pid, ok := e.endpoints.Lookup(hp.meta.Protocol, hp.meta.SrcIP, hp.meta.SrcPort)
				if !ok {
					pid, ok = proc.LookupEndpointTablePID(hp.meta.Protocol, hp.meta.SrcIP, hp.meta.SrcPort)
					if ok {
						e.endpoints.Upsert(hp.meta.Protocol, hp.meta.SrcIP, hp.meta.SrcPort, pid, 0)
					}
				}
				if ok && s != nil && s.matcher.Config().Enabled {
					e.statHoldHits.Add(1)
					e.dispatchWithPID(hp.pkt, &hp.addr, hp.meta, pid, s)
				} else {
					e.statHoldTimeouts.Add(1)
					e.passThru(hp.pkt, &hp.addr)
				}
			}
		}
	}
}

func (e *Engine) maintenanceLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			e.endpoints.Prune(3 * time.Second)
			if pid, err := proc.QueryDnscachePID(); err == nil && pid != 0 {
				e.dnscachePID.Store(pid)
			}
			// Prune old bypass/pending-reset TCP entries (> 10 minutes idle).
			cutoff := time.Now().Add(-10 * time.Minute).UnixNano()
			e.tcpFlowsMu.Lock()
			for k, v := range e.tcpFlows {
				if (v.kind == flowBypass || v.kind == flowResetOnPacket) && v.seenAt < cutoff {
					delete(e.tcpFlows, k)
				}
			}
			e.tcpFlowsMu.Unlock()

			// Prune closed loopback proxy owner entries past a 90s grace window (keeps recently-closed UI items attributed).
			ownerCutoff := time.Now().Add(-90 * time.Second)
			e.proxyOwnersMu.Lock()
			for k, v := range e.proxyOwners {
				if !v.closedAt.IsZero() && v.closedAt.Before(ownerCutoff) {
					delete(e.proxyOwners, k)
				}
			}
			e.proxyOwnersMu.Unlock()
		}
	}
}

func (e *Engine) resolveTCPFlow(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) (tcpstack.FlowTarget, bool) {
	tuple := proc.FlowTuple{
		SrcIP:   srcIP.Unmap(),
		SrcPort: srcPort,
		DstIP:   dstIP.Unmap(),
		DstPort: dstPort,
	}
	e.tcpFlowsMu.RLock()
	fe, ok := e.tcpFlows[tuple]
	e.tcpFlowsMu.RUnlock()
	if !ok || fe.kind != flowHijack {
		return tcpstack.FlowTarget{}, false
	}
	return fe.target, true
}

func (e *Engine) cleanupTCPFlow(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) {
	tuple := proc.FlowTuple{
		SrcIP:   srcIP.Unmap(),
		SrcPort: srcPort,
		DstIP:   dstIP.Unmap(),
		DstPort: dstPort,
	}
	// Brief grace delay so trailing FIN-ACK / RST packets still resolve IfIdx.
	time.AfterFunc(2*time.Second, func() {
		e.tcpFlowsMu.Lock()
		delete(e.tcpFlows, tuple)
		e.tcpFlowsMu.Unlock()
	})
}

func (e *Engine) setTCPFlow(tuple proc.FlowTuple, entry tcpFlowEntry) {
	e.tcpFlowsMu.Lock()
	e.tcpFlows[tuple] = entry
	e.tcpFlowsMu.Unlock()
}

func flowTupleFromMeta(meta windivert.PacketMeta) proc.FlowTuple {
	return proc.FlowTuple{
		SrcIP:   meta.SrcIP,
		SrcPort: meta.SrcPort,
		DstIP:   meta.DstIP,
		DstPort: meta.DstPort,
	}
}

// FlowOwners returns active and recently-closed loopback proxy port -> originating application mappings.
func (e *Engine) FlowOwners() map[string]FlowOwner {
	e.proxyOwnersMu.RLock()
	out := make(map[string]FlowOwner, len(e.proxyOwners))
	for k, v := range e.proxyOwners {
		out[k] = v.owner
	}
	e.proxyOwnersMu.RUnlock()
	return out
}

func (e *Engine) registerProxyOwner(proto string, localPort uint16, owner FlowOwner) func() {
	if localPort == 0 || (owner.Process == "" && owner.ProcessPath == "") {
		return nil
	}
	key := fmt.Sprintf("%s:%d", proto, localPort)
	e.proxyOwnersMu.Lock()
	e.proxyOwners[key] = proxyOwnerEntry{owner: owner}
	e.proxyOwnersMu.Unlock()
	return func() {
		now := time.Now()
		e.proxyOwnersMu.Lock()
		if cur, ok := e.proxyOwners[key]; ok && cur.owner == owner && cur.closedAt.IsZero() {
			cur.closedAt = now
			e.proxyOwners[key] = cur
		}
		e.proxyOwnersMu.Unlock()
	}
}

func resolveDisplayProcess(chain []config.ProcessNode) (name, path string) {
	if len(chain) == 0 {
		return "", ""
	}
	n := chain[0]
	name = n.RawBaseName
	if name == "" {
		name = n.BaseName
	}
	path = n.RawPath
	if path == "" {
		path = n.ExePath
	}
	return name, path
}

// LogSummary logs current stats (useful in standalone prototype mode and live diagnostics).
func (e *Engine) LogSummary() {
	st := e.Status()
	log.Printf("[app-proxy] stats enabled=%v rules=%d dns=%s sockEv=%d sockErr=%d netErr=%d sendErr=%d matched=%d activeTCP=%d totalTCP=%d failedTCP=%d activeUDP=%d udpOut=%d udpIn=%d dnsProxied=%d dnsLocal=%d holdHits=%d holdTimeouts=%d passthru=%d",
		st.Enabled, st.RuleCount, st.DNSMode, e.statSocketEvents.Load(), e.statSocketErrors.Load(), e.statNetworkErrors.Load(), e.statSendErrors.Load(), e.statMatchedFlows.Load(),
		st.ActiveTCP, st.TotalTCP, st.FailedTCP, st.ActiveUDP, st.TotalUDPPkts, st.ReplyUDPPkts, st.DNSProxied, st.DNSLocalBypass, st.HoldQueueHits, st.HoldTimeouts, st.PassThruPackets)
}
