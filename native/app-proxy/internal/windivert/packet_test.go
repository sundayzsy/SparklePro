//go:build windows

package windivert

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"
)

func TestAddressABISizeAndSocketDecode(t *testing.T) {
	if got := unsafe.Sizeof(Address{}); got != 80 {
		t.Fatalf("Address size = %d, want exact 80 bytes for WinDivert 2.2.2 ABI", got)
	}

	var addr Address
	addr.Flags = uint32(LayerSocket) | (uint32(EventSocketConnect) << 8)
	binary.LittleEndian.PutUint64(addr.Data[0:8], 42)
	binary.LittleEndian.PutUint32(addr.Data[16:20], 1234)
	// IPv4-mapped ::ffff:192.168.1.50 in WinDivert host order: w0=0xC0A80132, w1=0x0000FFFF, w2=0, w3=0
	binary.LittleEndian.PutUint32(addr.Data[20:24], 0xC0A80132)
	binary.LittleEndian.PutUint32(addr.Data[24:28], 0x0000FFFF)
	binary.LittleEndian.PutUint16(addr.Data[52:54], 54321)
	addr.Data[56] = ProtoTCP

	sd := addr.SocketData()
	if sd.EndpointID != 42 || sd.ProcessID != 1234 || sd.LocalPort != 54321 || sd.Protocol != ProtoTCP {
		t.Fatalf("unexpected socket data: %+v", sd)
	}
	if sd.LocalAddr != netip.MustParseAddr("192.168.1.50") {
		t.Fatalf("LocalAddr = %s, want 192.168.1.50", sd.LocalAddr)
	}
}

func TestBuildAndParseUDPPacketV4AndV6(t *testing.T) {
	payload := []byte("hello sparklepro udp")
	pkt4, err := BuildUDPPacket(netip.MustParseAddr("1.1.1.1"), 53, netip.MustParseAddr("192.168.1.10"), 51234, payload)
	if err != nil {
		t.Fatalf("BuildUDPPacket v4: %v", err)
	}
	meta4, ok := ParsePacket(pkt4)
	if !ok {
		t.Fatalf("ParsePacket v4 failed")
	}
	if meta4.Version != 4 || meta4.Protocol != ProtoUDP || meta4.SrcIP.String() != "1.1.1.1" || meta4.SrcPort != 53 || meta4.DstPort != 51234 {
		t.Fatalf("unexpected v4 meta: %+v", meta4)
	}
	if string(pkt4[meta4.PayloadOff:meta4.PayloadOff+meta4.PayloadLen]) != string(payload) {
		t.Fatalf("v4 payload mismatch")
	}

	pkt6, err := BuildUDPPacket(netip.MustParseAddr("2606:4700:4700::1111"), 443, netip.MustParseAddr("2001:db8::2"), 60000, payload)
	if err != nil {
		t.Fatalf("BuildUDPPacket v6: %v", err)
	}
	meta6, ok := ParsePacket(pkt6)
	if !ok {
		t.Fatalf("ParsePacket v6 failed")
	}
	if meta6.Version != 6 || meta6.Protocol != ProtoUDP || meta6.SrcIP != netip.MustParseAddr("2606:4700:4700::1111") || meta6.DstPort != 60000 {
		t.Fatalf("unexpected v6 meta: %+v", meta6)
	}
	if string(pkt6[meta6.PayloadOff:meta6.PayloadOff+meta6.PayloadLen]) != string(payload) {
		t.Fatalf("v6 payload mismatch")
	}
}

func TestIsPrivateOrLocalIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"192.168.1.1", true},
		{"10.0.0.5", true},
		{"100.64.0.1", true},
		{"169.254.1.2", true},
		{"::1", true},
		{"fe80::1", true},
		{"1.1.1.1", false},
		{"8.8.8.8", false},
		{"2606:4700:4700::1111", false},
	}
	for _, tc := range cases {
		if got := IsPrivateOrLocalIP(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("IsPrivateOrLocalIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}
