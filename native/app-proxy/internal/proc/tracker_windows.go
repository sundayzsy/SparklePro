//go:build windows

package proc

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"sparklepro/app-proxy/internal/config"
)

var (
	modIPHlpAPI            = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTbl  = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTbl  = modIPHlpAPI.NewProc("GetExtendedUdpTable")
	procSetTcpEntry        = modIPHlpAPI.NewProc("SetTcpEntry")
	modDNSAPI              = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushCache      = modDNSAPI.NewProc("DnsFlushResolverCache")
)

// FlushWindowsDNSCache purges stale (possibly poisoned) entries from Windows Dnscache.
func FlushWindowsDNSCache() bool {
	r1, _, _ := procDnsFlushCache.Call()
	return r1 != 0
}

// DeleteTCPv4Connection asks Windows TCP/IP (iphlpapi SetTcpEntry) to immediately abort a local IPv4 TCP TCB.
// Requires Administrator privileges; returns true when Windows accepted the DELETE_TCB request.
func DeleteTCPv4Connection(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16) bool {
	localIP = localIP.Unmap()
	remoteIP = remoteIP.Unmap()
	if !localIP.Is4() || !remoteIP.Is4() || localPort == 0 || remotePort == 0 {
		return false
	}
	// MIB_TCPROW (20 bytes): dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort
	var row [20]byte
	binary.LittleEndian.PutUint32(row[0:4], MIBTCPStateDeleteTCB)
	l4 := localIP.As4()
	r4 := remoteIP.As4()
	copy(row[4:8], l4[:])
	row[8] = byte(localPort >> 8)
	row[9] = byte(localPort)
	copy(row[12:16], r4[:])
	row[16] = byte(remotePort >> 8)
	row[17] = byte(remotePort)
	r1, _, _ := procSetTcpEntry.Call(uintptr(unsafe.Pointer(&row[0])))
	return r1 == 0
}

// Windows MIB_TCP_STATE constants from tcpmib.h.
const (
	MIBTCPStateListen    uint32 = 2
	MIBTCPStateSynSent   uint32 = 3
	MIBTCPStateSynRcvd   uint32 = 4
	MIBTCPStateEstab     uint32 = 5
	MIBTCPStateFinWait1  uint32 = 6
	MIBTCPStateFinWait2  uint32 = 7
	MIBTCPStateCloseWait uint32 = 8
	MIBTCPStateDeleteTCB uint32 = 12
)

const (
	afINET              = 2
	afINET6             = 23
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
)

// RunningProcessInfo is returned over IPC to help the UI pick EXEs and inspect process trees.
type RunningProcessInfo struct {
	PID       uint32 `json:"pid"`
	ParentPID uint32 `json:"parentPid"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Dir       string `json:"dir"`
}

// ExistingEndpoint describes a pre-existing TCP/UDP socket from Windows endpoint tables.
type ExistingEndpoint struct {
	Protocol   uint8 // 6=TCP, 17=UDP
	LocalIP    netip.Addr
	LocalPort  uint16
	RemoteIP   netip.Addr
	RemotePort uint16
	PID        uint32
	TCPState   uint32
	IsListen   bool
}

type cachedProc struct {
	node      config.ProcessNode
	fetchedAt time.Time
}

// Tracker resolves PID -> executable path, creation time, and verified ancestor chains.
type Tracker struct {
	mu           sync.RWMutex
	cache        map[uint32]cachedProc
	parentMap    map[uint32]uint32
	parentSyncAt time.Time
}

// NewTracker constructs a process metadata tracker.
func NewTracker() *Tracker {
	t := &Tracker{
		cache:     make(map[uint32]cachedProc, 256),
		parentMap: make(map[uint32]uint32, 256),
	}
	t.refreshParentSnapshot()
	return t
}

// LookupProcess returns cached or freshly queried process metadata for pid.
func (t *Tracker) LookupProcess(pid uint32) (config.ProcessNode, bool) {
	if pid == 0 {
		return config.ProcessNode{}, false
	}
	now := time.Now()
	t.mu.RLock()
	cp, ok := t.cache[pid]
	t.mu.RUnlock()
	if ok && now.Sub(cp.fetchedAt) < 4*time.Second {
		return cp.node, true
	}

	node, ok := queryProcessInfo(pid)
	if !ok {
		// Fall back to snapshot parent map for short-lived/protected processes.
		t.mu.RLock()
		if old, had := t.cache[pid]; had && now.Sub(old.fetchedAt) < 15*time.Second {
			t.mu.RUnlock()
			return old.node, true
		}
		t.mu.RUnlock()
		return config.ProcessNode{}, false
	}

	node.ParentPID = t.getParentPID(pid)
	t.mu.Lock()
	if len(t.cache) > 4096 {
		for k, v := range t.cache {
			if now.Sub(v.fetchedAt) > 30*time.Second {
				delete(t.cache, k)
			}
		}
	}
	t.cache[pid] = cachedProc{node: node, fetchedAt: now}
	t.mu.Unlock()
	return node, true
}

// ResolveChain returns [self, parent, grandparent, ...] up to maxDepth, validating CreateTime to prevent PID reuse spoofing.
func (t *Tracker) ResolveChain(pid uint32) []config.ProcessNode {
	self, ok := t.LookupProcess(pid)
	if !ok {
		return nil
	}
	chain := make([]config.ProcessNode, 0, 6)
	chain = append(chain, self)
	seen := map[uint32]struct{}{pid: {}}

	cur := self
	for depth := 0; depth < 7 && cur.ParentPID > 4; depth++ {
		if _, dup := seen[cur.ParentPID]; dup {
			break
		}
		seen[cur.ParentPID] = struct{}{}
		parent, ok := t.LookupProcess(cur.ParentPID)
		if !ok {
			break
		}
		// PID-reuse guard: a real parent must have been created at or before its child.
		if cur.CreateTime > 0 && parent.CreateTime > 0 && parent.CreateTime > cur.CreateTime {
			break
		}
		chain = append(chain, parent)
		cur = parent
	}
	return chain
}

func (t *Tracker) getParentPID(pid uint32) uint32 {
	t.mu.RLock()
	ppid, ok := t.parentMap[pid]
	stale := time.Since(t.parentSyncAt) > 1500*time.Millisecond
	t.mu.RUnlock()
	if ok && !stale {
		return ppid
	}
	t.refreshParentSnapshot()
	t.mu.RLock()
	ppid = t.parentMap[pid]
	t.mu.RUnlock()
	return ppid
}

func (t *Tracker) refreshParentSnapshot() {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return
	}

	next := make(map[uint32]uint32, 256)
	for {
		next[entry.ProcessID] = entry.ParentProcessID
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	t.mu.Lock()
	t.parentMap = next
	t.parentSyncAt = time.Now()
	t.mu.Unlock()
}

func queryProcessInfo(pid uint32) (config.ProcessNode, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return config.ProcessNode{}, false
	}
	defer windows.CloseHandle(h)

	var buf [1024]uint16
	size := uint32(len(buf))
	var exePath string
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil && size > 0 {
		exePath = windows.UTF16ToString(buf[:size])
	}

	var ct, et, kt, ut windows.Filetime
	var createTime int64
	if err := windows.GetProcessTimes(h, &ct, &et, &kt, &ut); err == nil {
		createTime = ct.Nanoseconds()
	}

	rawPath := strings.TrimPrefix(strings.TrimSpace(exePath), `\\?\`)
	rawBase := ""
	if rawPath != "" {
		rawBase = filepath.Base(rawPath)
	}
	norm := config.NormalizeWindowsPath(rawPath)
	base := ""
	if norm != "" {
		base = strings.ToLower(filepath.Base(norm))
	}
	return config.ProcessNode{
		PID:         pid,
		ExePath:     norm,
		BaseName:    base,
		RawPath:     rawPath,
		RawBaseName: rawBase,
		CreateTime:  createTime,
	}, rawPath != ""
}

// QueryDnscachePID returns the exact PID of the Windows DNS Client (Dnscache) service via SCM.
func QueryDnscachePID() (uint32, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(scm)

	svcName, err := windows.UTF16PtrFromString("Dnscache")
	if err != nil {
		return 0, err
	}
	svc, err := windows.OpenService(scm, svcName, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(svc)

	var ssp windows.SERVICE_STATUS_PROCESS
	var bytesNeeded uint32
	err = windows.QueryServiceStatusEx(
		svc,
		windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&ssp)),
		uint32(unsafe.Sizeof(ssp)),
		&bytesNeeded,
	)
	if err != nil {
		return 0, err
	}
	return ssp.ProcessId, nil
}

// ListRunningProcesses enumerates active user-accessible processes for UI selection.
func ListRunningProcesses() []RunningProcessInfo {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}

	out := make([]RunningProcessInfo, 0, 128)
	for {
		pid := entry.ProcessID
		if pid > 4 {
			name := windows.UTF16ToString(entry.ExeFile[:])
			node, ok := queryProcessInfo(pid)
			if ok && node.ExePath != "" {
				displayPath := node.RawPath
				if displayPath == "" {
					displayPath = node.ExePath
				}
				out = append(out, RunningProcessInfo{
					PID:       pid,
					ParentPID: entry.ParentProcessID,
					Name:      name,
					Path:      displayPath,
					Dir:       filepath.Dir(displayPath),
				})
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ni := strings.ToLower(out[i].Name)
		nj := strings.ToLower(out[j].Name)
		if ni != nj {
			return ni < nj
		}
		return out[i].PID < out[j].PID
	})
	return out
}

// SnapshotExistingEndpoints reads current IPv4/IPv6 TCP and UDP tables from iphlpapi.dll.
func SnapshotExistingEndpoints() []ExistingEndpoint {
	var res []ExistingEndpoint
	res = append(res, snapshotTCPv4()...)
	res = append(res, snapshotTCPv6()...)
	res = append(res, snapshotUDPv4()...)
	res = append(res, snapshotUDPv6()...)
	return res
}

// LookupEndpointTablePID performs a single fallback lookup against iphlpapi tables (used during hold-queue fallback).
func LookupEndpointTablePID(proto uint8, localIP netip.Addr, localPort uint16) (uint32, bool) {
	localIP = localIP.Unmap()
	var list []ExistingEndpoint
	switch {
	case proto == 6 && localIP.Is4():
		list = snapshotTCPv4()
	case proto == 6 && localIP.Is6():
		list = snapshotTCPv6()
	case proto == 17 && localIP.Is4():
		list = snapshotUDPv4()
	case proto == 17 && localIP.Is6():
		list = snapshotUDPv6()
	default:
		return 0, false
	}

	var wildcardPID uint32
	for _, ep := range list {
		if ep.LocalPort != localPort || ep.PID == 0 {
			continue
		}
		if ep.LocalIP == localIP {
			return ep.PID, true
		}
		if ep.LocalIP.IsUnspecified() && wildcardPID == 0 {
			wildcardPID = ep.PID
		}
	}
	if wildcardPID != 0 {
		return wildcardPID, true
	}
	return 0, false
}

func ntohs(v uint32) uint16 {
	return binary.BigEndian.Uint16([]byte{byte(v), byte(v >> 8)})
}

func snapshotTCPv4() []ExistingEndpoint {
	var size uint32
	procGetExtendedTcpTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0, afINET, tcpTableOwnerPIDAll, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size+4096)
	size = uint32(len(buf))
	r1, _, _ := procGetExtendedTcpTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afINET, tcpTableOwnerPIDAll, 0)
	if r1 != 0 || size < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 24 // MIB_TCPROW_OWNER_PID: 6 x uint32
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	out := make([]ExistingEndpoint, 0, count)
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize
		state := binary.LittleEndian.Uint32(buf[off : off+4])
		localIP := netip.AddrFrom4([4]byte{buf[off+4], buf[off+5], buf[off+6], buf[off+7]})
		localPort := ntohs(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
		remoteIP := netip.AddrFrom4([4]byte{buf[off+12], buf[off+13], buf[off+14], buf[off+15]})
		remotePort := ntohs(binary.LittleEndian.Uint32(buf[off+16 : off+20]))
		pid := binary.LittleEndian.Uint32(buf[off+20 : off+24])
		out = append(out, ExistingEndpoint{
			Protocol:   6,
			LocalIP:    localIP,
			LocalPort:  localPort,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			PID:        pid,
			TCPState:   state,
			IsListen:   state == MIBTCPStateListen,
		})
	}
	return out
}

func snapshotTCPv6() []ExistingEndpoint {
	var size uint32
	procGetExtendedTcpTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0, afINET6, tcpTableOwnerPIDAll, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size+4096)
	size = uint32(len(buf))
	r1, _, _ := procGetExtendedTcpTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afINET6, tcpTableOwnerPIDAll, 0)
	if r1 != 0 || size < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 56 // MIB_TCP6ROW_OWNER_PID: localAddr(16)+scope(4)+port(4)+remoteAddr(16)+scope(4)+port(4)+state(4)+pid(4)
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	out := make([]ExistingEndpoint, 0, count)
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize
		localIP := netip.AddrFrom16([16]byte(buf[off : off+16])).Unmap()
		localPort := ntohs(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		remoteIP := netip.AddrFrom16([16]byte(buf[off+24 : off+40])).Unmap()
		remotePort := ntohs(binary.LittleEndian.Uint32(buf[off+44 : off+48]))
		state := binary.LittleEndian.Uint32(buf[off+48 : off+52])
		pid := binary.LittleEndian.Uint32(buf[off+52 : off+56])
		out = append(out, ExistingEndpoint{
			Protocol:   6,
			LocalIP:    localIP,
			LocalPort:  localPort,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			PID:        pid,
			TCPState:   state,
			IsListen:   state == MIBTCPStateListen,
		})
	}
	return out
}

func snapshotUDPv4() []ExistingEndpoint {
	var size uint32
	procGetExtendedUdpTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0, afINET, udpTableOwnerPID, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size+4096)
	size = uint32(len(buf))
	r1, _, _ := procGetExtendedUdpTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afINET, udpTableOwnerPID, 0)
	if r1 != 0 || size < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 12 // MIB_UDPROW_OWNER_PID: localAddr(4)+localPort(4)+pid(4)
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	out := make([]ExistingEndpoint, 0, count)
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize
		localIP := netip.AddrFrom4([4]byte{buf[off], buf[off+1], buf[off+2], buf[off+3]})
		localPort := ntohs(binary.LittleEndian.Uint32(buf[off+4 : off+8]))
		pid := binary.LittleEndian.Uint32(buf[off+8 : off+12])
		out = append(out, ExistingEndpoint{
			Protocol:  17,
			LocalIP:   localIP,
			LocalPort: localPort,
			PID:       pid,
		})
	}
	return out
}

func snapshotUDPv6() []ExistingEndpoint {
	var size uint32
	procGetExtendedUdpTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0, afINET6, udpTableOwnerPID, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size+4096)
	size = uint32(len(buf))
	r1, _, _ := procGetExtendedUdpTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afINET6, udpTableOwnerPID, 0)
	if r1 != 0 || size < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 28 // MIB_UDP6ROW_OWNER_PID: localAddr(16)+scope(4)+localPort(4)+pid(4)
	if 4+count*rowSize > len(buf) {
		count = (len(buf) - 4) / rowSize
	}
	out := make([]ExistingEndpoint, 0, count)
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize
		localIP := netip.AddrFrom16([16]byte(buf[off : off+16])).Unmap()
		localPort := ntohs(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		pid := binary.LittleEndian.Uint32(buf[off+24 : off+28])
		out = append(out, ExistingEndpoint{
			Protocol:  17,
			LocalIP:   localIP,
			LocalPort: localPort,
			PID:       pid,
		})
	}
	return out
}
