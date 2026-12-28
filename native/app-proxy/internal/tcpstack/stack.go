package tcpstack

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"sparklepro/app-proxy/internal/config"
	"sparklepro/app-proxy/internal/dns"
	"sparklepro/app-proxy/internal/socks5"
	"sparklepro/app-proxy/internal/windivert"
)

const nicID tcpip.NICID = 1

// FlowTarget describes how an accepted gVisor TCP flow should be proxied.
type FlowTarget struct {
	Proxy        config.ProxyEndpoint
	IfIdx        uint32
	SubIfIdx     uint32
	ProcessName  string
	ProcessPath  string
	RuleName     string
	IsDNS        bool
	DNSUpstreams []string
	DNSMaxTTL    time.Duration
}

// ProxyBindHook records the local loopback port dialed to Mihomo for a proxied flow and returns a release callback.
type ProxyBindHook func(localPort uint16, target FlowTarget) func()

// FlowResolver looks up the target proxy and interface index for a TCP 4-tuple.
type FlowResolver func(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) (FlowTarget, bool)

// InboundInjector writes a synthesized inbound IP packet back into WinDivert.
type InboundInjector func(pkt []byte, isIPv6 bool, ifIdx, subIfIdx uint32)

// FlowCleanup notifies the engine when a hijacked TCP 4-tuple finishes.
type FlowCleanup func(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16)

// Stack wraps gVisor netstack for transparent TCP stream reconstruction and SOCKS5 forwarding.
type Stack struct {
	s           *stack.Stack
	ep          *channel.Endpoint
	resolver    FlowResolver
	inject      InboundInjector
	cleanup     FlowCleanup
	onProxyBind ProxyBindHook
	dnsCache    *dns.ReverseCache
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	activeEPsMu  sync.Mutex
	activeEPs    map[tcpip.Endpoint]struct{}
	activeConn   atomic.Int64
	totalConn    atomic.Int64
	failedConn   atomic.Int64
}

// SetProxyBindHook registers an optional callback invoked with the local loopback port dialed to Mihomo.
func (ts *Stack) SetProxyBindHook(hook ProxyBindHook) {
	ts.onProxyBind = hook
}

// New creates and starts a gVisor netstack instance configured for promiscuous/spoofing TCP forwarding.
func New(
	parentCtx context.Context,
	resolver FlowResolver,
	inject InboundInjector,
	cleanup FlowCleanup,
	dnsCache *dns.ReverseCache,
) (*Stack, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})

	// Standard 1500 MTU ensures generated inbound replies fit every physical NIC without fragmentation.
	ep := channel.New(2048, 1500, "")
	if tcpipErr := s.CreateNIC(nicID, ep); tcpipErr != nil {
		cancel()
		return nil, fmt.Errorf("gvisor CreateNIC: %s", tcpipErr)
	}
	if tcpipErr := s.SetPromiscuousMode(nicID, true); tcpipErr != nil {
		cancel()
		return nil, fmt.Errorf("gvisor SetPromiscuousMode: %s", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(nicID, true); tcpipErr != nil {
		cancel()
		return nil, fmt.Errorf("gvisor SetSpoofing: %s", tcpipErr)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	// Tune TCP stack for high desktop throughput and low latency.
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	modRecv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRecv)
	recvRange := tcpip.TCPReceiveBufferSizeRangeOption{Min: 64 * 1024, Default: 512 * 1024, Max: 4 * 1024 * 1024}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &recvRange)
	sendRange := tcpip.TCPSendBufferSizeRangeOption{Min: 64 * 1024, Default: 512 * 1024, Max: 4 * 1024 * 1024}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sendRange)

	ts := &Stack{
		s:         s,
		ep:        ep,
		resolver:  resolver,
		inject:    inject,
		cleanup:   cleanup,
		dnsCache:  dnsCache,
		ctx:       ctx,
		cancel:    cancel,
		activeEPs: make(map[tcpip.Endpoint]struct{}, 64),
	}

	fwd := tcp.NewForwarder(s, 0, 4096, ts.handleForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	ts.wg.Add(1)
	go ts.egressLoop()

	return ts, nil
}

// InjectOutbound feeds a captured outbound IPv4/IPv6 TCP packet from WinDivert into gVisor.
func (ts *Stack) InjectOutbound(pkt []byte, isIPv6 bool) {
	if len(pkt) == 0 {
		return
	}
	// Copy packet into a gVisor buffer so caller's receive buffer can be reused immediately.
	buf := buffer.MakeWithData(pkt)
	pktBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf})
	var netProto tcpip.NetworkProtocolNumber = ipv4.ProtocolNumber
	if isIPv6 {
		netProto = ipv6.ProtocolNumber
	}
	ts.ep.InjectInbound(netProto, pktBuf)
	pktBuf.DecRef()
}

// Stats returns active, total, and failed TCP connection counters.
func (ts *Stack) Stats() (active, total, failed int64) {
	return ts.activeConn.Load(), ts.totalConn.Load(), ts.failedConn.Load()
}

func (ts *Stack) trackEndpoint(ep tcpip.Endpoint) func() {
	ts.activeEPsMu.Lock()
	ts.activeEPs[ep] = struct{}{}
	ts.activeEPsMu.Unlock()
	return func() {
		ts.activeEPsMu.Lock()
		delete(ts.activeEPs, ep)
		ts.activeEPsMu.Unlock()
	}
}

// AbortActiveConnections sends immediate TCP RSTs for all live gVisor endpoints while egressLoop is still running,
// preventing local Windows apps from staying stuck on half-open ESTABLISHED sockets across restarts/updates.
func (ts *Stack) AbortActiveConnections() int {
	ts.activeEPsMu.Lock()
	eps := make([]tcpip.Endpoint, 0, len(ts.activeEPs))
	for ep := range ts.activeEPs {
		eps = append(eps, ep)
	}
	ts.activeEPsMu.Unlock()

	lingerZero := tcpip.LingerOption{Enabled: true, Timeout: 0}
	for _, ep := range eps {
		ep.SocketOptions().SetLinger(lingerZero)
		ep.Abort()
	}
	return len(eps)
}

// Close shuts down gVisor and waits for the egress loop to exit.
func (ts *Stack) Close() {
	ts.cancel()
	ts.ep.Close()
	ts.s.Close()
	ts.wg.Wait()
}

func (ts *Stack) egressLoop() {
	defer ts.wg.Done()
	for {
		pkt := ts.ep.ReadContext(ts.ctx)
		if pkt == nil {
			return
		}
		raw := pkt.ToView().AsSlice()
		isIPv6 := pkt.NetworkProtocolNumber == ipv6.ProtocolNumber
		pkt.DecRef()

		meta, ok := windivert.ParsePacket(raw)
		if !ok {
			continue
		}
		// Reply packet has remote server as Src and local Windows app as Dst; reverse for FlowResolver lookup.
		target, found := ts.resolver(meta.DstIP, meta.DstPort, meta.SrcIP, meta.SrcPort)
		if !found {
			// Inject with default interface 0 if flow metadata already cleared (e.g. final RST/FIN-ACK).
			ts.inject(raw, isIPv6, 0, 0)
			continue
		}
		ts.inject(raw, isIPv6, target.IfIdx, target.SubIfIdx)
	}
}

func (ts *Stack) handleForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	// From gVisor's server perspective: Remote is local Windows app, Local is original remote destination.
	if !id.Remote.IsValid() || !id.Local.IsValid() {
		r.Complete(true)
		return
	}
	srcIP := id.Remote.Addr().Unmap()
	dstIP := id.Local.Addr().Unmap()
	srcPort := id.Remote.Port()
	dstPort := id.Local.Port()

	target, found := ts.resolver(srcIP, srcPort, dstIP, dstPort)
	if !found {
		r.Complete(true)
		return
	}

	ts.wg.Add(1)
	go func() {
		defer ts.wg.Done()
		defer func() {
			if ts.cleanup != nil {
				ts.cleanup(srcIP, srcPort, dstIP, dstPort)
			}
		}()

		if target.IsDNS {
			ts.handleTCPDNS(r, target)
			return
		}

		domain := ""
		if ts.dnsCache != nil {
			if d, ok := ts.dnsCache.Lookup(dstIP); ok {
				domain = d
			}
		}

		// When ReverseCache missed (e.g. Windows 11 system DoH or stale OS DNS cache before enable),
		// accept the local TCP handshake first on client-speaks-first HTTP/TLS ports, peek TLS SNI / HTTP Host,
		// and send ATYP=DOMAINNAME to Mihomo so poisoned local DNS IPs never break HTTPS/HTTP apps.
		if domain == "" && shouldSniffPort(dstPort) {
			var wq waiter.Queue
			ep, tcpipErr := r.CreateEndpoint(&wq)
			if tcpipErr != nil {
				ts.failedConn.Add(1)
				r.Complete(true)
				return
			}
			r.Complete(false)

			ep.SocketOptions().SetKeepAlive(true)
			untrack := ts.trackEndpoint(ep)
			defer untrack()
			localConn := gonet.NewTCPConn(&wq, ep)

			sniffed, peeked := sniffClientDomain(localConn)
			if sniffed != "" {
				domain = sniffed
			}

			dialHook := func(localPort uint16) func() {
				if ts.onProxyBind != nil {
					return ts.onProxyBind(localPort, target)
				}
				return nil
			}
			dialCtx, cancel := context.WithTimeout(ts.ctx, 15*time.Second)
			upstream, releaseOwner, err := socks5.DialTCPWithHook(dialCtx, target.Proxy, dstIP, dstPort, domain, dialHook)
			cancel()
			if err != nil {
				n := ts.failedConn.Add(1)
				if n <= 20 || n%100 == 0 {
					log.Printf("[app-proxy] tcp socks5 dial failed (#%d) %s:%d (domain=%q) via %s: %v",
						n, dstIP, dstPort, domain, target.Proxy.Address, err)
				}
				_ = localConn.Close()
				return
			}
			if releaseOwner != nil {
				defer releaseOwner()
			}

			if len(peeked) > 0 {
				if _, err := upstream.Write(peeked); err != nil {
					ts.failedConn.Add(1)
					_ = upstream.Close()
					_ = localConn.Close()
					return
				}
			}

			ts.totalConn.Add(1)
			ts.activeConn.Add(1)
			defer ts.activeConn.Add(-1)

			relayBidirectional(ts.ctx, localConn, upstream)
			return
		}

		dialHook := func(localPort uint16) func() {
			if ts.onProxyBind != nil {
				return ts.onProxyBind(localPort, target)
			}
			return nil
		}
		dialCtx, cancel := context.WithTimeout(ts.ctx, 15*time.Second)
		upstream, releaseOwner, err := socks5.DialTCPWithHook(dialCtx, target.Proxy, dstIP, dstPort, domain, dialHook)
		cancel()
		if err != nil {
			n := ts.failedConn.Add(1)
			if n <= 20 || n%100 == 0 {
				log.Printf("[app-proxy] tcp socks5 dial failed (#%d) %s:%d (domain=%q) via %s: %v",
					n, dstIP, dstPort, domain, target.Proxy.Address, err)
			}
			r.Complete(true)
			return
		}
		if releaseOwner != nil {
			defer releaseOwner()
		}

		var wq waiter.Queue
		ep, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			_ = upstream.Close()
			ts.failedConn.Add(1)
			r.Complete(true)
			return
		}
		r.Complete(false)

		ep.SocketOptions().SetKeepAlive(true)
		untrack := ts.trackEndpoint(ep)
		defer untrack()
		localConn := gonet.NewTCPConn(&wq, ep)

		ts.totalConn.Add(1)
		ts.activeConn.Add(1)
		defer ts.activeConn.Add(-1)

		relayBidirectional(ts.ctx, localConn, upstream)
	}()
}

// handleTCPDNS proxies DNS-over-TCP (port 53) queries via SOCKS5 to configured clean DNS upstreams and populates ReverseCache.
func (ts *Stack) handleTCPDNS(r *tcp.ForwarderRequest, target FlowTarget) {
	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	untrack := ts.trackEndpoint(ep)
	defer untrack()
	localConn := gonet.NewTCPConn(&wq, ep)
	defer localConn.Close()
	_ = localConn.SetDeadline(time.Now().Add(10 * time.Second))

	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(localConn, lenBuf[:]); err != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if qLen < 12 || qLen > 65535 {
			return
		}
		query := make([]byte, qLen)
		if _, err := io.ReadFull(localConn, query); err != nil {
			return
		}
		resp, err := dns.ForwardOverSOCKS5TCP(ts.ctx, target.Proxy, target.DNSUpstreams, query, ts.dnsCache, target.DNSMaxTTL)
		if err != nil {
			resp, err = dns.BuildServFail(query)
			if err != nil {
				return
			}
		}
		framed := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(framed[0:2], uint16(len(resp)))
		copy(framed[2:], resp)
		if _, err := localConn.Write(framed); err != nil {
			return
		}
	}
}

func relayBidirectional(ctx context.Context, a, b net.Conn) {
	defer a.Close()
	defer b.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		// Give peer brief grace for half-close drain before forcing read deadline.
		_ = dst.SetReadDeadline(time.Now().Add(15 * time.Second))
	}

	go copyDir(b, a)
	go copyDir(a, b)
	wg.Wait()
}
