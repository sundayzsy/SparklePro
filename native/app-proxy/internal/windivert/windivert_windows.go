//go:build windows

package windivert

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinDivert layer constants (from windivert.h 2.2.2).
const (
	LayerNetwork        uint32 = 0
	LayerNetworkForward uint32 = 1
	LayerFlow           uint32 = 2
	LayerSocket         uint32 = 3
	LayerReflect        uint32 = 4
)

// WinDivert event constants.
const (
	EventNetworkPacket   uint8 = 0
	EventFlowEstablished uint8 = 1
	EventFlowDeleted     uint8 = 2
	EventSocketBind      uint8 = 3
	EventSocketConnect   uint8 = 4
	EventSocketListen    uint8 = 5
	EventSocketAccept    uint8 = 6
	EventSocketClose     uint8 = 7
)

// WinDivert open flags.
const (
	FlagSniff     uint64 = 0x0001
	FlagDrop      uint64 = 0x0002
	FlagRecvOnly  uint64 = 0x0004
	FlagSendOnly  uint64 = 0x0008
	FlagNoInstall uint64 = 0x0010
	FlagFragments uint64 = 0x0020
)

// WinDivert queue parameters.
const (
	ParamQueueLength uint32 = 0
	ParamQueueTime   uint32 = 1
	ParamQueueSize   uint32 = 2
)

// WinDivert shutdown modes.
const (
	ShutdownRecv uint32 = 1
	ShutdownSend uint32 = 2
	ShutdownBoth uint32 = 3
)

// Address matches WINDIVERT_ADDRESS (exact 80-byte ABI in WinDivert 2.2.2).
type Address struct {
	Timestamp int64
	Flags     uint32 // Layer:8, Event:8, Sniffed:1, Outbound:1, Loopback:1, Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1, UDPChecksum:1, Reserved1:8
	Reserved2 uint32
	Data      [64]byte
}

func (a *Address) Layer() uint8      { return uint8(a.Flags & 0xFF) }
func (a *Address) Event() uint8      { return uint8((a.Flags >> 8) & 0xFF) }
func (a *Address) Sniffed() bool     { return (a.Flags & (1 << 16)) != 0 }
func (a *Address) Outbound() bool    { return (a.Flags & (1 << 17)) != 0 }
func (a *Address) Loopback() bool    { return (a.Flags & (1 << 18)) != 0 }
func (a *Address) Impostor() bool    { return (a.Flags & (1 << 19)) != 0 }
func (a *Address) IPv6() bool        { return (a.Flags & (1 << 20)) != 0 }
func (a *Address) IPChecksum() bool  { return (a.Flags & (1 << 21)) != 0 }
func (a *Address) TCPChecksum() bool { return (a.Flags & (1 << 22)) != 0 }
func (a *Address) UDPChecksum() bool { return (a.Flags & (1 << 23)) != 0 }

func (a *Address) SetOutbound(v bool) { a.setFlag(17, v) }
func (a *Address) SetLoopback(v bool) { a.setFlag(18, v) }
func (a *Address) SetImpostor(v bool) { a.setFlag(19, v) }
func (a *Address) SetIPv6(v bool)     { a.setFlag(20, v) }

func (a *Address) setFlag(bit uint, v bool) {
	if v {
		a.Flags |= 1 << bit
	} else {
		a.Flags &^= 1 << bit
	}
}

// NetworkData returns (IfIdx, SubIfIdx) from the Data union.
func (a *Address) NetworkData() (ifIdx, subIfIdx uint32) {
	ifIdx = binary.LittleEndian.Uint32(a.Data[0:4])
	subIfIdx = binary.LittleEndian.Uint32(a.Data[4:8])
	return
}

// SetNetworkData writes (IfIdx, SubIfIdx) into the Data union.
func (a *Address) SetNetworkData(ifIdx, subIfIdx uint32) {
	binary.LittleEndian.PutUint32(a.Data[0:4], ifIdx)
	binary.LittleEndian.PutUint32(a.Data[4:8], subIfIdx)
}

// SocketData holds parsed WINDIVERT_DATA_SOCKET / WINDIVERT_DATA_FLOW fields.
type SocketData struct {
	EndpointID       uint64
	ParentEndpointID uint64
	ProcessID        uint32
	LocalAddr        netip.Addr
	RemoteAddr       netip.Addr
	LocalPort        uint16
	RemotePort       uint16
	Protocol         uint8
}

// SocketData decodes WINDIVERT_DATA_SOCKET / WINDIVERT_DATA_FLOW from Address.Data.
func (a *Address) SocketData() SocketData {
	d := a.Data[:]
	sd := SocketData{
		EndpointID:       binary.LittleEndian.Uint64(d[0:8]),
		ParentEndpointID: binary.LittleEndian.Uint64(d[8:16]),
		ProcessID:        binary.LittleEndian.Uint32(d[16:20]),
		LocalAddr:        decodeWinDivertAddr(d[20:36], a.IPv6()),
		RemoteAddr:       decodeWinDivertAddr(d[36:52], a.IPv6()),
		LocalPort:        binary.LittleEndian.Uint16(d[52:54]),
		RemotePort:       binary.LittleEndian.Uint16(d[54:56]),
		Protocol:         d[56],
	}
	return sd
}

// decodeWinDivertAddr converts WinDivert host-order uint32[4] IPv6/IPv4-mapped address to netip.Addr.
// In WinDivert 2.2 (little-endian x64): word[0] is lowest 32 bits, word[3] is highest 32 bits.
// For IPv4-mapped ::ffff:A.B.C.D, word[0]=0xAABBCCDD, word[1]=0x0000FFFF, word[2]=0, word[3]=0.
func decodeWinDivertAddr(raw []byte, isIPv6 bool) netip.Addr {
	w0 := binary.LittleEndian.Uint32(raw[0:4])
	w1 := binary.LittleEndian.Uint32(raw[4:8])
	w2 := binary.LittleEndian.Uint32(raw[8:12])
	w3 := binary.LittleEndian.Uint32(raw[12:16])

	var b16 [16]byte
	binary.BigEndian.PutUint32(b16[0:4], w3)
	binary.BigEndian.PutUint32(b16[4:8], w2)
	binary.BigEndian.PutUint32(b16[8:12], w1)
	binary.BigEndian.PutUint32(b16[12:16], w0)

	addr := netip.AddrFrom16(b16)
	if !isIPv6 {
		// Unmap ::ffff:a.b.c.d or all-zero unspecified :: -> 0.0.0.0
		if addr.Is4In6() {
			return addr.Unmap()
		}
		if addr.IsUnspecified() {
			return netip.IPv4Unspecified()
		}
		// Fallback: w0 directly as IPv4
		return netip.AddrFrom4([4]byte{byte(w0 >> 24), byte(w0 >> 16), byte(w0 >> 8), byte(w0)})
	}
	if addr.Is4In6() {
		return addr.Unmap()
	}
	return addr
}

// DLL wraps dynamically loaded WinDivert.dll functions (zero CGO).
type DLL struct {
	dll           *windows.LazyDLL
	open          *windows.LazyProc
	recv          *windows.LazyProc
	send          *windows.LazyProc
	shutdown      *windows.LazyProc
	close         *windows.LazyProc
	setParam      *windows.LazyProc
	calcChecksums *windows.LazyProc
}

// Handle represents an open WinDivert driver handle.
type Handle struct {
	dll    *DLL
	raw    windows.Handle
	mu     sync.Mutex
	closed bool
}

// LoadDLL loads WinDivert.dll from dllPath (or next to executable if empty).
func LoadDLL(dllPath string) (*DLL, error) {
	if dllPath == "" {
		dllPath = "WinDivert.dll"
	} else {
		abs, err := filepath.Abs(dllPath)
		if err == nil {
			dllPath = abs
		}
	}
	d := windows.NewLazyDLL(dllPath)
	if err := d.Load(); err != nil {
		return nil, fmt.Errorf("load WinDivert.dll (%s): %w", dllPath, err)
	}
	w := &DLL{
		dll:           d,
		open:          d.NewProc("WinDivertOpen"),
		recv:          d.NewProc("WinDivertRecv"),
		send:          d.NewProc("WinDivertSend"),
		shutdown:      d.NewProc("WinDivertShutdown"),
		close:         d.NewProc("WinDivertClose"),
		setParam:      d.NewProc("WinDivertSetParam"),
		calcChecksums: d.NewProc("WinDivertHelperCalcChecksums"),
	}
	return w, nil
}

// Open opens a WinDivert handle for the given filter, layer, priority, and flags.
func (d *DLL) Open(filter string, layer uint32, priority int16, flags uint64) (*Handle, error) {
	filterPtr, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, fmt.Errorf("invalid filter string: %w", err)
	}
	r1, _, lastErr := d.open.Call(
		uintptr(unsafe.Pointer(filterPtr)),
		uintptr(layer),
		uintptr(int64(priority)),
		uintptr(flags),
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle || h == 0 {
		return nil, fmt.Errorf("WinDivertOpen(layer=%d, filter=%q) failed: %w", layer, filter, lastErr)
	}
	return &Handle{dll: d, raw: h}, nil
}

// SetParam configures WinDivert kernel queue parameters.
func (h *Handle) SetParam(param uint32, value uint64) error {
	r1, _, lastErr := h.dll.setParam.Call(uintptr(h.raw), uintptr(param), uintptr(value))
	if r1 == 0 {
		return fmt.Errorf("WinDivertSetParam(%d, %d) failed: %w", param, value, lastErr)
	}
	return nil
}

// Recv receives a packet/event. For SOCKET/FLOW layers, buf may be nil (pRecvLen must also be NULL when buf is nil).
func (h *Handle) Recv(buf []byte, addr *Address) (int, error) {
	var bufPtr uintptr
	var bufLen uintptr
	var recvLen uint32
	var recvLenPtr uintptr
	if len(buf) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&buf[0]))
		bufLen = uintptr(len(buf))
		recvLenPtr = uintptr(unsafe.Pointer(&recvLen))
	}
	r1, _, lastErr := h.dll.recv.Call(
		uintptr(h.raw),
		bufPtr,
		bufLen,
		recvLenPtr,
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, lastErr
	}
	return int(recvLen), nil
}

// Send injects a packet using the handle.
func (h *Handle) Send(pkt []byte, addr *Address) (int, error) {
	if len(pkt) == 0 {
		return 0, nil
	}
	var sendLen uint32
	r1, _, lastErr := h.dll.send.Call(
		uintptr(h.raw),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, lastErr
	}
	return int(sendLen), nil
}

// CalcChecksums recalculates IP/TCP/UDP/ICMP checksums via WinDivertHelperCalcChecksums.
func (d *DLL) CalcChecksums(pkt []byte, addr *Address, flags uint64) bool {
	if len(pkt) == 0 {
		return false
	}
	r1, _, _ := d.calcChecksums.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(addr)),
		uintptr(flags),
	)
	return r1 != 0
}

// Shutdown stops receiving/sending so blocked Recv calls unblock cleanly.
func (h *Handle) Shutdown(how uint32) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	r1, _, lastErr := h.dll.shutdown.Call(uintptr(h.raw), uintptr(how))
	if r1 == 0 {
		return lastErr
	}
	return nil
}

// Close shuts down and closes the WinDivert handle.
func (h *Handle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	_, _, _ = h.dll.shutdown.Call(uintptr(h.raw), uintptr(ShutdownBoth))
	r1, _, lastErr := h.dll.close.Call(uintptr(h.raw))
	if r1 == 0 {
		return lastErr
	}
	return nil
}
