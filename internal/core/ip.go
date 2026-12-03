package core

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

var (
	CGNATNet       = netip.MustParsePrefix("100.64.0.0/10")
	NAT64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	NAT64Local     = netip.MustParsePrefix("64:ff9b:1::/48")
	OverlayV6      = netip.MustParsePrefix("fd77::/16")
	OverlayV4      = netip.MustParsePrefix("10.77.0.0/16")
	SiteLocalV6    = netip.MustParsePrefix("fec0::/10")
	SixToFourNet   = netip.MustParsePrefix("2002::/16")
	TeredoNet      = netip.MustParsePrefix("2001::/32")
	V4CompatNet    = netip.MustParsePrefix("::/96")

	specialNonGlobalPrefixes = []struct {
		prefix netip.Prefix
		reason string
	}{
		{CGNATNet, "CGNAT/RFC6598 carrier addresses cannot be used."},
		{NAT64Local, "Local NAT64 transition addresses cannot be targeted."},
		{netip.MustParsePrefix("0.0.0.0/8"), "This-network addresses cannot be targeted."},
		{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignment addresses cannot be targeted."},
		{netip.MustParsePrefix("192.0.2.0/24"), "Documentation TEST-NET-1 addresses cannot be targeted."},
		{netip.MustParsePrefix("198.18.0.0/15"), "Benchmarking addresses cannot be targeted."},
		{netip.MustParsePrefix("198.51.100.0/24"), "Documentation TEST-NET-2 addresses cannot be targeted."},
		{netip.MustParsePrefix("203.0.113.0/24"), "Documentation TEST-NET-3 addresses cannot be targeted."},
		{netip.MustParsePrefix("240.0.0.0/4"), "Reserved IPv4 addresses cannot be targeted."},
		{netip.MustParsePrefix("100::/64"), "Discard-only IPv6 addresses cannot be targeted."},
		{netip.MustParsePrefix("2001:db8::/32"), "Documentation IPv6 addresses cannot be targeted."},
	}

	CriticalDNSIPs = map[string]struct{}{
		"1.1.1.1": {}, "1.0.0.1": {}, "8.8.8.8": {}, "8.8.4.4": {},
		"9.9.9.9": {}, "149.112.112.112": {},
		"2606:4700:4700::1111": {}, "2606:4700:4700::1001": {},
		"2001:4860:4860::8888": {}, "2001:4860:4860::8844": {},
		"2620:fe::fe": {}, "2620:fe::9": {},
	}

	MetadataHosts = map[string]struct{}{
		"metadata.google.internal": {}, "metadata.goog": {}, "metadata.azure.com": {},
		"instance-data": {}, "instance-data.ec2.internal": {},
	}

	ProtectedCoreDomains = map[string]struct{}{
		"google.com": {}, "cloudflare.com": {}, "cloudflare-dns.com": {}, "github.com": {},
		"microsoft.com": {}, "apple.com": {}, "dns.google": {}, "one.one.one.one": {},
		"quad9.net": {}, "example.com": {},
	}

	IgnoredHosts = map[string]struct{}{
		"localhost": {}, "localhost.localdomain": {}, "local": {}, "broadcasthost": {},
		"ip6-localhost": {}, "ip6-loopback": {}, "ip6-allnodes": {}, "ip6-allrouters": {},
	}
)

// IsOverlayIP reports whether addr belongs to the IPvN7 overlay subnets fd77::/16 or 10.77.0.0/16.
func IsOverlayIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	u := addr.Unmap()
	return (u.Is6() && OverlayV6.Contains(u)) || (u.Is4() && OverlayV4.Contains(u))
}

func parseIPv4Part(part string) (uint32, bool) {
	if part == "" || len(part) > 16 || strings.ContainsAny(part, "+_-") {
		return 0, false
	}
	low := strings.ToLower(part)
	base := 10
	digits := low
	if strings.HasPrefix(low, "0x") && len(low) > 2 {
		base, digits = 16, low[2:]
	} else if len(part) > 1 && strings.HasPrefix(part, "0") {
		base, digits = 8, part[1:]
	} else {
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return 0, false
			}
		}
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil || v > 0xFFFFFFFF {
		return 0, false
	}
	return uint32(v), true
}

func parseNonCanonicalIPv4(cand string) (netip.Addr, bool, bool) {
	parts := strings.Split(cand, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false, false
	}
	nums := make([]uint32, len(parts))
	for i, p := range parts {
		n, ok := parseIPv4Part(p)
		if !ok {
			return netip.Addr{}, false, false
		}
		nums[i] = n
	}
	maxLast := uint32((uint64(1) << (8 * (5 - len(parts)))) - 1)
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return netip.Addr{}, false, false
		}
	}
	if nums[len(nums)-1] > maxLast {
		return netip.Addr{}, false, false
	}
	ipInt := nums[len(nums)-1]
	for i, n := range nums[:len(nums)-1] {
		ipInt |= n << (8 * (3 - i))
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ipInt)
	return netip.AddrFrom4(b), true, true
}

// ParseIPLiteral parses canonical or POSIX non-canonical IPv4 (decimal/octal/hex/short) and IPv6 literals.
func ParseIPLiteral(raw string, allowNonCanonical bool) (netip.Addr, bool, bool) {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
		text = strings.TrimSpace(text[1 : len(text)-1])
	}
	if text == "" {
		return netip.Addr{}, false, false
	}
	hadZone := strings.Contains(text, "%")
	cand := text
	if hadZone {
		cand = strings.TrimSpace(strings.SplitN(text, "%", 2)[0])
	}
	if cand == "" {
		return netip.Addr{}, false, false
	}
	if addr, err := netip.ParseAddr(cand); err == nil {
		return addr, hadZone, true
	}
	if !allowNonCanonical || strings.Contains(cand, ":") {
		return netip.Addr{}, false, false
	}
	return parseNonCanonicalIPv4(cand)
}

// CanonicalIPStr normalizes bracketed, host:port, zoned, and IPv4-mapped IP strings.
func CanonicalIPStr(raw string) string {
	txt := strings.TrimSpace(raw)
	if txt == "" {
		return "unknown"
	}
	clean := txt
	if strings.HasPrefix(txt, "[") {
		if end := strings.IndexByte(txt, ']'); end != -1 {
			clean = strings.TrimSpace(txt[1:end])
		} else {
			clean = strings.TrimSpace(strings.TrimPrefix(txt, "["))
		}
	} else if strings.Count(txt, ":") == 1 {
		if idx := strings.LastIndexByte(txt, ':'); idx != -1 {
			portStr := txt[idx+1:]
			if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
				clean = txt[:idx]
			}
		}
	}
	if zone := strings.IndexByte(clean, '%'); zone != -1 {
		clean = strings.TrimSpace(clean[:zone])
	}
	if clean == "" {
		return "unknown"
	}
	if addr, _, ok := ParseIPLiteral(clean, false); ok {
		return addr.Unmap().String()
	}
	return strings.ToLower(clean)
}

// ExtractEmbeddedIPv4 extracts IPv4 addresses carried inside mapped, NAT64, 6to4, Teredo, ISATAP, or v4-compat IPv6.
func ExtractEmbeddedIPv4(addr netip.Addr) []netip.Addr {
	if !addr.IsValid() || !addr.Is6() {
		return nil
	}
	b := addr.As16()
	var out []netip.Addr
	if addr.Is4In6() {
		out = append(out, addr.Unmap())
	}
	if NAT64WellKnown.Contains(addr) || NAT64Local.Contains(addr) {
		out = append(out, netip.AddrFrom4([4]byte(b[12:16])))
	}
	if SixToFourNet.Contains(addr) {
		out = append(out, netip.AddrFrom4([4]byte(b[2:6])))
	}
	if TeredoNet.Contains(addr) {
		out = append(out, netip.AddrFrom4([4]byte(b[4:8])))
		out = append(out, netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}))
	}
	if (b[8] == 0x00 || b[8] == 0x02) && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe {
		out = append(out, netip.AddrFrom4([4]byte(b[12:16])))
	}
	if V4CompatNet.Contains(addr) && !addr.IsUnspecified() && !addr.IsLoopback() {
		out = append(out, netip.AddrFrom4([4]byte(b[12:16])))
	}
	return out
}

func checkBasicNonGlobal(addr netip.Addr, allowLoopback, requireGlobal bool) string {
	if allowLoopback && addr.IsLoopback() {
		return ""
	}
	if requireGlobal || NAT64Local.Contains(addr) || CGNATNet.Contains(addr) {
		for _, spec := range specialNonGlobalPrefixes {
			if spec.prefix.Contains(addr) {
				return spec.reason
			}
		}
	}
	switch {
	case addr.IsLoopback():
		return "Loopback addresses cannot be targeted."
	case addr.IsUnspecified():
		return "Unspecified addresses cannot be targeted."
	case addr.IsMulticast():
		return "Multicast addresses cannot be targeted."
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return "Link-local addresses cannot be targeted."
	case addr.Is6() && SiteLocalV6.Contains(addr):
		return "Site-local addresses cannot be targeted."
	case addr.IsPrivate():
		return "Private LAN/RFC1918 addresses cannot be targeted."
	case requireGlobal && !addr.IsGlobalUnicast():
		return "Non-global addresses cannot be targeted."
	}
	return ""
}

// ClassifyNonGlobalIP returns a non-empty protection reason if addr is SSRF/private/transition-wrapped/critical.
func ClassifyNonGlobalIP(
	addr netip.Addr,
	allowLoopback bool,
	requireGlobal bool,
	criticalIPs map[string]struct{},
	extraProtected map[string]struct{},
) string {
	if !addr.IsValid() {
		return "Invalid IP address."
	}
	addr = addr.WithZone("")
	if addr.Is4In6() {
		return ClassifyNonGlobalIP(addr.Unmap(), false, requireGlobal, criticalIPs, extraProtected)
	}
	if addr.Is6() && NAT64WellKnown.Contains(addr) {
		b := addr.As16()
		return ClassifyNonGlobalIP(netip.AddrFrom4([4]byte(b[12:16])), false, requireGlobal, criticalIPs, extraProtected)
	}
	if addr.Is6() {
		for _, emb := range ExtractEmbeddedIPv4(addr) {
			if reason := ClassifyNonGlobalIP(emb, false, requireGlobal, criticalIPs, extraProtected); reason != "" {
				return reason
			}
		}
	}
	if reason := checkBasicNonGlobal(addr, allowLoopback, requireGlobal); reason != "" {
		return reason
	}
	canon := addr.String()
	if _, ok := criticalIPs[canon]; ok {
		return fmt.Sprintf("Critical resolver IP %s is protected against lockout.", canon)
	}
	if _, ok := extraProtected[canon]; ok {
		return fmt.Sprintf("Connectivity probe IP %s is protected against lockout.", canon)
	}
	return ""
}

// IsSSRFIP returns true if addr must be blocked by SSRF / DNS-rebinding guards.
func IsSSRFIP(addr netip.Addr, allowLoopback bool) bool {
	if addr.IsValid() && addr.Is4In6() {
		addr = addr.Unmap()
	}
	if allowLoopback && addr.IsLoopback() {
		return false
	}
	return ClassifyNonGlobalIP(addr, false, true, nil, nil) != ""
}

// IsProtectedFirewallIP checks Zero NetLoss exclusions before allowing OS firewall mutation.
func IsProtectedFirewallIP(addr netip.Addr, probeIPs map[string]struct{}) string {
	return ClassifyNonGlobalIP(addr, false, true, CriticalDNSIPs, probeIPs)
}

// ParseEndpoint validates strict host:port or [ipv6]:port endpoints.
func ParseEndpoint(endpoint string) (string, int, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return "", 0, fmt.Errorf("empty endpoint")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 32 || raw[i] == 127 {
			return "", 0, fmt.Errorf("endpoint contains whitespace or control bytes")
		}
	}
	var host, portStr string
	if strings.HasPrefix(raw, "[") {
		idx := strings.Index(raw, "]:")
		if idx == -1 {
			return "", 0, fmt.Errorf("invalid IPv6 endpoint: %s", endpoint)
		}
		host, portStr = raw[1:idx], raw[idx+2:]
		if strings.ContainsAny(host, "[]") || !strings.Contains(host, ":") {
			return "", 0, fmt.Errorf("invalid bracketed host: %s", endpoint)
		}
		if addr, err := netip.ParseAddr(strings.SplitN(host, "%", 2)[0]); err != nil || !addr.Is6() {
			return "", 0, fmt.Errorf("invalid IPv6 literal: %s", host)
		}
	} else {
		if strings.Count(raw, ":") != 1 {
			return "", 0, fmt.Errorf("endpoint must be host:port: %s", endpoint)
		}
		parts := strings.SplitN(raw, ":", 2)
		host, portStr = parts[0], parts[1]
		if host == "" || strings.ContainsAny(host, "[]") {
			return "", 0, fmt.Errorf("invalid endpoint host: %s", endpoint)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid endpoint port: %s", portStr)
	}
	return host, port, nil
}

// FormatEndpoint formats host and port, wrapping IPv6 hosts in brackets.
func FormatEndpoint(host string, port int) string {
	clean := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	if strings.Contains(clean, ":") {
		return fmt.Sprintf("[%s]:%d", clean, port)
	}
	return fmt.Sprintf("%s:%d", clean, port)
}
