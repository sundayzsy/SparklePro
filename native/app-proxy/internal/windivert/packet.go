package windivert

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

// TCP flag masks.
const (
	TCPFlagFIN uint8 = 0x01
	TCPFlagSYN uint8 = 0x02
	TCPFlagRST uint8 = 0x04
	TCPFlagPSH uint8 = 0x08
	TCPFlagACK uint8 = 0x10
)

// PacketMeta holds zero-copy parsed IPv4/IPv6 + TCP/UDP header metadata.
type PacketMeta struct {
	Version    uint8 // 4 or 6
	Protocol   uint8 // ProtoTCP or ProtoUDP
	SrcIP      netip.Addr
	DstIP      netip.Addr
	SrcPort    uint16
	DstPort    uint16
	TCPFlags   uint8
	TCPSeq     uint32
	TCPAck     uint32
	IPHeader   int // IP header length (including IPv6 extension headers)
	PayloadOff int // Offset of L4 payload in packet
	PayloadLen int
}

// ParsePacket extracts IPv4/IPv6 and TCP/UDP headers without copying the packet.
func ParsePacket(pkt []byte) (PacketMeta, bool) {
	if len(pkt) < 20 {
		return PacketMeta{}, false
	}
	ver := pkt[0] >> 4
	var meta PacketMeta
	meta.Version = ver

	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl {
			return PacketMeta{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen < ihl || totalLen > len(pkt) {
			totalLen = len(pkt)
		}
		meta.Protocol = pkt[9]
		meta.SrcIP = netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]})
		meta.DstIP = netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
		meta.IPHeader = ihl
		pkt = pkt[:totalLen]
	case 6:
		if len(pkt) < 40 {
			return PacketMeta{}, false
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		totalLen := 40 + payloadLen
		if totalLen > len(pkt) {
			totalLen = len(pkt)
		}
		pkt = pkt[:totalLen]
		meta.SrcIP = netip.AddrFrom16([16]byte(pkt[8:24]))
		meta.DstIP = netip.AddrFrom16([16]byte(pkt[24:40]))
		nextHdr := pkt[6]
		off := 40
		// Walk common IPv6 extension headers.
		for {
			if nextHdr == ProtoTCP || nextHdr == ProtoUDP {
				meta.Protocol = nextHdr
				meta.IPHeader = off
				break
			}
			// Hop-by-Hop(0), Routing(43), Destination Options(60)
			if nextHdr == 0 || nextHdr == 43 || nextHdr == 60 {
				if off+2 > len(pkt) {
					return PacketMeta{}, false
				}
				nextHdr = pkt[off]
				extLen := (int(pkt[off+1]) + 1) * 8
				if off+extLen > len(pkt) {
					return PacketMeta{}, false
				}
				off += extLen
				continue
			}
			return PacketMeta{}, false
		}
	default:
		return PacketMeta{}, false
	}

	l4 := pkt[meta.IPHeader:]
	switch meta.Protocol {
	case ProtoTCP:
		if len(l4) < 20 {
			return PacketMeta{}, false
		}
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || len(l4) < dataOff {
			return PacketMeta{}, false
		}
		meta.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		meta.DstPort = binary.BigEndian.Uint16(l4[2:4])
		meta.TCPSeq = binary.BigEndian.Uint32(l4[4:8])
		meta.TCPAck = binary.BigEndian.Uint32(l4[8:12])
		meta.TCPFlags = l4[13]
		meta.PayloadOff = meta.IPHeader + dataOff
		meta.PayloadLen = len(pkt) - meta.PayloadOff
		return meta, true
	case ProtoUDP:
		if len(l4) < 8 {
			return PacketMeta{}, false
		}
		meta.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		meta.DstPort = binary.BigEndian.Uint16(l4[2:4])
		udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
		if udpLen < 8 || meta.IPHeader+udpLen > len(pkt) {
			udpLen = len(l4)
		}
		meta.PayloadOff = meta.IPHeader + 8
		meta.PayloadLen = udpLen - 8
		return meta, true
	default:
		return PacketMeta{}, false
	}
}

// BuildUDPPacket constructs a raw IPv4 or IPv6 UDP packet (checksums left 0 for WinDivertHelperCalcChecksums or computed inline).
func BuildUDPPacket(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, payload []byte) ([]byte, error) {
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if srcIP.Is4() != dstIP.Is4() {
		return nil, fmt.Errorf("address family mismatch: %s -> %s", srcIP, dstIP)
	}
	udpLen := 8 + len(payload)
	if udpLen > 65535 {
		return nil, fmt.Errorf("udp payload too large: %d", len(payload))
	}

	if srcIP.Is4() {
		totalLen := 20 + udpLen
		if totalLen > 65535 {
			return nil, fmt.Errorf("ipv4 packet too large: %d", totalLen)
		}
		buf := make([]byte, totalLen)
		buf[0] = 0x45 // IPv4, IHL=5
		binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
		buf[6] = 0x40 // DF
		buf[8] = 64   // TTL
		buf[9] = ProtoUDP
		s4 := srcIP.As4()
		d4 := dstIP.As4()
		copy(buf[12:16], s4[:])
		copy(buf[16:20], d4[:])
		binary.BigEndian.PutUint16(buf[10:12], ipChecksum(buf[:20]))

		binary.BigEndian.PutUint16(buf[20:22], srcPort)
		binary.BigEndian.PutUint16(buf[22:24], dstPort)
		binary.BigEndian.PutUint16(buf[24:26], uint16(udpLen))
		copy(buf[28:], payload)
		binary.BigEndian.PutUint16(buf[26:28], udpChecksumV4(s4, d4, buf[20:]))
		return buf, nil
	}

	totalLen := 40 + udpLen
	buf := make([]byte, totalLen)
	buf[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(buf[4:6], uint16(udpLen))
	buf[6] = ProtoUDP
	buf[7] = 64 // Hop Limit
	s16 := srcIP.As16()
	d16 := dstIP.As16()
	copy(buf[8:24], s16[:])
	copy(buf[24:40], d16[:])

	binary.BigEndian.PutUint16(buf[40:42], srcPort)
	binary.BigEndian.PutUint16(buf[42:44], dstPort)
	binary.BigEndian.PutUint16(buf[44:46], uint16(udpLen))
	copy(buf[48:], payload)
	binary.BigEndian.PutUint16(buf[46:48], udpChecksumV6(s16, d16, buf[40:]))
	return buf, nil
}

// BuildTCPRSTPacket constructs a raw IPv4 or IPv6 TCP RST packet to immediately tear down an orphaned local socket.
func BuildTCPRSTPacket(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, seq uint32) ([]byte, error) {
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if srcIP.Is4() != dstIP.Is4() {
		return nil, fmt.Errorf("address family mismatch: %s -> %s", srcIP, dstIP)
	}

	if srcIP.Is4() {
		buf := make([]byte, 40)
		buf[0] = 0x45 // IPv4, IHL=5
		binary.BigEndian.PutUint16(buf[2:4], 40)
		buf[6] = 0x40 // DF
		buf[8] = 64   // TTL
		buf[9] = ProtoTCP
		s4 := srcIP.As4()
		d4 := dstIP.As4()
		copy(buf[12:16], s4[:])
		copy(buf[16:20], d4[:])
		binary.BigEndian.PutUint16(buf[10:12], ipChecksum(buf[:20]))

		binary.BigEndian.PutUint16(buf[20:22], srcPort)
		binary.BigEndian.PutUint16(buf[22:24], dstPort)
		binary.BigEndian.PutUint32(buf[24:28], seq)
		buf[32] = 0x50 // data offset = 5 (20 bytes)
		buf[33] = TCPFlagRST
		binary.BigEndian.PutUint16(buf[36:38], tcpChecksumV4(s4, d4, buf[20:40]))
		return buf, nil
	}

	buf := make([]byte, 60)
	buf[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(buf[4:6], 20)
	buf[6] = ProtoTCP
	buf[7] = 64 // Hop Limit
	s16 := srcIP.As16()
	d16 := dstIP.As16()
	copy(buf[8:24], s16[:])
	copy(buf[24:40], d16[:])

	binary.BigEndian.PutUint16(buf[40:42], srcPort)
	binary.BigEndian.PutUint16(buf[42:44], dstPort)
	binary.BigEndian.PutUint32(buf[44:48], seq)
	buf[52] = 0x50 // data offset = 5 (20 bytes)
	buf[53] = TCPFlagRST
	binary.BigEndian.PutUint16(buf[56:58], tcpChecksumV6(s16, d16, buf[40:60]))
	return buf, nil
}

// IsPrivateOrLocalIP reports whether addr is loopback, RFC1918, link-local, CGNAT, multicast, or broadcast.
func IsPrivateOrLocalIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		// 100.64.0.0/10 CGNAT, 255.255.255.255 broadcast
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
		if b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255 {
			return true
		}
	}
	return false
}

func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksumV4(src, dst [4]byte, udpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(ProtoUDP)
	sum += uint32(len(udpSeg))
	sum = addChecksumBytes(sum, udpSeg)
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		return 0xFFFF
	}
	return cs
}

func udpChecksumV6(src, dst [16]byte, udpSeg []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += uint32(len(udpSeg) >> 16)
	sum += uint32(len(udpSeg) & 0xFFFF)
	sum += uint32(ProtoUDP)
	sum = addChecksumBytes(sum, udpSeg)
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		return 0xFFFF
	}
	return cs
}

func tcpChecksumV4(src, dst [4]byte, tcpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(ProtoTCP)
	sum += uint32(len(tcpSeg))
	sum = addChecksumBytes(sum, tcpSeg)
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksumV6(src, dst [16]byte, tcpSeg []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += uint32(len(tcpSeg) >> 16)
	sum += uint32(len(tcpSeg) & 0xFFFF)
	sum += uint32(ProtoTCP)
	sum = addChecksumBytes(sum, tcpSeg)
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func addChecksumBytes(sum uint32, data []byte) uint32 {
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	return sum
}
