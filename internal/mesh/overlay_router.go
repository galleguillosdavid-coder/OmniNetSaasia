package mesh

import (
	"encoding/binary"
	"net/netip"
)

// ExtractOverlayPacketAddrs parses an IPv4 or IPv6 L3 header and validates bounds.
func ExtractOverlayPacketAddrs(pkt []byte) (int, netip.Addr, netip.Addr, bool) {
	if len(pkt) < 20 {
		return 0, netip.Addr{}, netip.Addr{}, false
	}
	ver := int(pkt[0] >> 4)
	if ver == 4 {
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		tot := int(binary.BigEndian.Uint16(pkt[2:4]))
		if tot < ihl || len(pkt) < tot {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		src := netip.AddrFrom4([4]byte(pkt[12:16]))
		dst := netip.AddrFrom4([4]byte(pkt[16:20]))
		return 4, src, dst, true
	}
	if ver == 6 && len(pkt) >= 40 {
		plen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if len(pkt) < 40+plen {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		src := netip.AddrFrom16([16]byte(pkt[8:24]))
		dst := netip.AddrFrom16([16]byte(pkt[24:40]))
		return 6, src, dst, true
	}
	return 0, netip.Addr{}, netip.Addr{}, false
}

// ValidateOverlayPacket enforces BCP38 L3 overlay source/dest bounds and prevents self-loops.
func ValidateOverlayPacket(pkt []byte, maxMTU int, fnIsOverlay func(netip.Addr) bool) bool {
	if len(pkt) == 0 || (maxMTU > 0 && len(pkt) > maxMTU) {
		return false
	}
	_, src, dst, ok := ExtractOverlayPacketAddrs(pkt)
	if !ok || src == dst {
		return false
	}
	return fnIsOverlay(src) && fnIsOverlay(dst)
}
