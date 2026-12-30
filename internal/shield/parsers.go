package shield

import (
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"netpulse/internal/core"
)

// SocketEntry captures an active TCP/UDP endpoint owned by a local OS process.
type SocketEntry struct {
	Proto      string `json:"proto"`
	State      string `json:"state"`
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	PID        uint32 `json:"pid"`
	Process    string `json:"process"`
	ExePath      string `json:"exe_path"`
	IsTempExe    bool   `json:"is_temp_exe"`
	SignedStatus string `json:"signed_status,omitempty"`
}

// ARPNeighbor represents an observed IP -> MAC mapping on the LAN.
type ARPNeighbor struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
}

// ARPRadarResult reports LAN neighbors, Gateway MAC pinning status, and potential ARP spoofing anomalies.
type ARPRadarResult struct {
	NeighborsCount    int           `json:"neighbors_count"`
	Neighbors         []ARPNeighbor `json:"neighbors"`
	GatewayIP         string        `json:"gateway_ip,omitempty"`
	GatewayMAC        string        `json:"gateway_mac,omitempty"`
	PinnedGatewayMAC  string        `json:"pinned_gateway_mac,omitempty"`
	GatewayPinStatus  string        `json:"gateway_pin_status,omitempty"`
	Anomalies         []string      `json:"anomalies"`
	SpoofingSuspected bool          `json:"spoofing_suspected"`
	Error             string        `json:"error,omitempty"`
}

// FirewallProfilesState summarizes Domain/Private/Public OS firewall state.
type FirewallProfilesState struct {
	Available        bool            `json:"available"`
	Profiles         map[string]bool `json:"profiles"`
	DisabledProfiles []string        `json:"disabled_profiles"`
	AllEnabled       bool            `json:"all_enabled"`
	Error            string          `json:"error,omitempty"`
}

// WiFiInterface captures parsed wireless adapter link & security traits.
type WiFiInterface struct {
	Name          string  `json:"name"`
	State         string  `json:"state"`
	Connected     bool    `json:"connected"`
	SSID          string  `json:"ssid"`
	RadioType     string  `json:"radio_type"`
	WiFiGen       string  `json:"wifi_generation"`
	Auth          string  `json:"authentication"`
	Cipher        string  `json:"cipher"`
	Band          string  `json:"band"`
	MLOActive     bool    `json:"mlo_active"`
	Channel       int     `json:"channel,omitempty"`
	SignalPct     int     `json:"signal_pct,omitempty"`
	RxMbps        float64 `json:"rx_mbps,omitempty"`
	TxMbps        float64 `json:"tx_mbps,omitempty"`
	WeakSecurity  bool    `json:"weak_security"`
	WeakReason    string  `json:"weak_reason,omitempty"`
	SecurityGrade string  `json:"security_grade"`
}

// WiFiDriverCaps summarizes wireless NIC driver capabilities (Wi-Fi 7 MLO, 6 GHz, 802.11w PMF).
type WiFiDriverCaps struct {
	MaxWiFiGen       string   `json:"max_wifi_gen,omitempty"`
	Bands            []string `json:"bands,omitempty"`
	Supports6GHz     bool     `json:"supports_6ghz"`
	SupportsWiFi7MLO bool     `json:"supports_wifi7_mlo"`
	PMF80211wEnabled bool     `json:"pmf_80211w_enabled"`
}

// WiFiPostureState summarizes parsed wireless adapters and primary link health.
type WiFiPostureState struct {
	Available    bool            `json:"available"`
	Connected    bool            `json:"connected"`
	Interfaces   []WiFiInterface `json:"interfaces"`
	Primary      *WiFiInterface  `json:"primary"`
	WeakDetected bool            `json:"weak_wireless_detected"`
	DriverCaps   *WiFiDriverCaps `json:"driver_caps,omitempty"`
	Error        string          `json:"error,omitempty"`
}

// DNSInterfaceState tracks IPv4+IPv6 DNS configuration on an OS adapter.
type DNSInterfaceState struct {
	Mode        string   `json:"mode"`
	Servers     []string `json:"servers"`
	IPv4Mode    string   `json:"ipv4_mode"`
	IPv4Servers []string `json:"ipv4_servers"`
	IPv6Mode    string   `json:"ipv6_mode"`
	IPv6Servers []string `json:"ipv6_servers"`
}

// DNSEncryptionProfile reflects `netsh dns show encryption` policy for one IP.
type DNSEncryptionProfile struct {
	DoHTemplate string `json:"doh_template"`
	DoTHost     string `json:"dot_host"`
	AutoUpgrade bool   `json:"auto_upgrade"`
	UDPFallback bool   `json:"udp_fallback"`
}

// TCPStackPosture captures EN/ES Windows, Linux & macOS TCP/UDP stack + NIC offload + RFC 9331 L4S/ECN readiness.
type TCPStackPosture struct {
	Available          bool   `json:"available"`
	Platform           string `json:"platform,omitempty"`
	AutoTuning         string `json:"auto_tuning,omitempty"`
	RSS                string `json:"rss,omitempty"`
	RSC                string `json:"rsc,omitempty"`
	UDPRSC             string `json:"udp_rsc,omitempty"`
	UDPUSO             string `json:"udp_uso,omitempty"`
	OffloadAdvisory    string `json:"offload_advisory,omitempty"`
	ECN                string `json:"ecn,omitempty"`
	ECNSysctl          string `json:"ecn_sysctl,omitempty"`
	DefaultQdisc       string `json:"default_qdisc,omitempty"`
	L4SReadiness       string `json:"l4s_readiness,omitempty"`
	L4SNote            string `json:"l4s_note,omitempty"`
	Timestamps         string `json:"timestamps,omitempty"`
	FastOpen           string `json:"fast_open,omitempty"`
	InitialRTOMs       int    `json:"initial_rto_ms,omitempty"`
	CongestionProvider string `json:"congestion_provider,omitempty"`
	RACK               string `json:"rack,omitempty"`
	TailLossProbe      string `json:"tail_loss_probe,omitempty"`
	PacingProfile      string `json:"pacing_profile,omitempty"`
	HyStart            string `json:"hystart,omitempty"`
	PRR                string `json:"prr,omitempty"`
}

// AuditFinding describes a security or reliability finding surfaced by EndpointShield.
type AuditFinding struct {
	Severity string `json:"severity"`
	Type     string `json:"type"`
	Detail   string `json:"detail"`
}

// AuditReport aggregates socket egress telemetry, LAN ARP radar, and perimeter posture.
type AuditReport struct {
	ThreatLevel          string                `json:"threat_level"`
	RiskScore            int                   `json:"risk_score"`
	EstablishedConns     int                   `json:"established_connections"`
	WildcardListeners    int                   `json:"wildcard_listeners_count"`
	TempProcesses        []SocketEntry         `json:"temp_network_processes"`
	CollectiveIPHits     []SocketEntry         `json:"collective_ip_hits"`
	ActiveSockets        []SocketEntry         `json:"active_sockets_sample"`
	WildcardSample       []SocketEntry         `json:"wildcard_listeners_sample,omitempty"`
	ARP                  ARPRadarResult        `json:"arp"`
	Firewall             FirewallProfilesState `json:"firewall"`
	WiFi                 WiFiPostureState      `json:"wifi"`
	TCPStack             TCPStackPosture       `json:"tcp_stack"`
	ActiveFirewallBlocks int                   `json:"active_firewall_blocks"`
	Findings             []AuditFinding        `json:"findings"`
}

var (
	arpLineRe    = regexp.MustCompile(`\(?(\d{1,3}(?:\.\d{1,3}){3})\)?\s+(?:at\s+|dev\s+\S+\s+lladdr\s+)?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})`)
	winGwLineRe  = regexp.MustCompile(`^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)`)
	quotedNameRe = regexp.MustCompile(`"([^"]+)"`)
	firstIntRe   = regexp.MustCompile(`\d+`)
	firstFloatRe = regexp.MustCompile(`\d+(?:[.,]\d+)?`)
	spacesRe     = regexp.MustCompile(`\s+`)

	accentFold = strings.NewReplacer(
		"á", "a", "é", "e", "í", "i", "ó", "o", "ú", "u", "ü", "u", "ñ", "n",
		"Á", "a", "É", "e", "Í", "i", "Ó", "o", "Ú", "u", "Ü", "u", "Ñ", "n",
	)
)

// StripAccentsFold normalizes accented Latin console output into lowercase ASCII.
func StripAccentsFold(s string) string {
	return strings.ToLower(accentFold.Replace(s))
}

var cp850High = map[byte]rune{
	0x81: 'ü', 0x82: 'é', 0x83: 'â', 0x84: 'ä', 0x85: 'à', 0x87: 'ç', 0x88: 'ê', 0x89: 'ë',
	0x8a: 'è', 0x8b: 'ï', 0x8c: 'î', 0x8d: 'ì', 0x8e: 'Ä', 0x90: 'É', 0x93: 'ô', 0x94: 'ö',
	0x95: 'ò', 0x96: 'û', 0x97: 'ù', 0x9a: 'Ü', 0xa0: 'á', 0xa1: 'í', 0xa2: 'ó', 0xa3: 'ú',
	0xa4: 'ñ', 0xa5: 'Ñ', 0xa6: 'ª', 0xa7: 'º', 0xa8: '¿', 0xad: '¡', 0xb5: 'Á', 0xd6: 'Í',
	0xe0: 'Ó', 0xe9: 'Ú', 0xf8: '°', 0xff: ' ',
}

// DecodeConsoleBytes converts UTF-8 or Windows OEM/CP850 bytes cleanly into UTF-8 text.
func DecodeConsoleBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	var b strings.Builder
	for _, ch := range raw {
		if ch < 0x80 {
			b.WriteByte(ch)
		} else if r, ok := cp850High[ch]; ok {
			b.WriteRune(r)
		} else {
			b.WriteRune(rune(ch))
		}
	}
	return b.String()
}

// ParseARPOutput parses `arp -a` text and flags duplicate MACs or IP-MAC conflicts.
func ParseARPOutput(output string) ARPRadarResult {
	neighbors := []ARPNeighbor{}
	macToIPs := map[string][]string{}
	ipToMACs := map[string][]string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		m := arpLineRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		ipStr, mac := m[1], strings.ReplaceAll(strings.ToLower(m[2]), ":", "-")
		if mac == "ff-ff-ff-ff-ff-ff" || mac == "00-00-00-00-00-00" ||
			strings.HasPrefix(mac, "01-00-5e-") || strings.HasPrefix(mac, "33-33-") || strings.HasSuffix(ipStr, ".255") {
			continue
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		key := ipStr + "|" + mac
		if seen[key] {
			continue
		}
		seen[key] = true
		neighbors = append(neighbors, ARPNeighbor{IP: ipStr, MAC: mac})
		macToIPs[mac] = append(macToIPs[mac], ipStr)
		ipToMACs[ipStr] = append(ipToMACs[ipStr], mac)
	}
	anomalies := []string{}
	for mac, ips := range macToIPs {
		if len(ips) > 1 {
			anomalies = append(anomalies, fmt.Sprintf("Duplicate MAC %s mapped to IPs: %s", mac, strings.Join(ips, ", ")))
		}
	}
	for ip, macs := range ipToMACs {
		if len(macs) > 1 {
			anomalies = append(anomalies, fmt.Sprintf("Conflicting MACs for IP %s: %s", ip, strings.Join(macs, ", ")))
		}
	}
	return ARPRadarResult{NeighborsCount: len(neighbors), Neighbors: neighbors, Anomalies: anomalies, SpoofingSuspected: len(anomalies) > 0}
}

// ParseDefaultGatewayOutput extracts active IPv4 default gateway from Windows `route print`, Linux `ip route`, or macOS `route -n get default`.
func ParseDefaultGatewayOutput(osName, output string) string {
	for _, line := range strings.Split(output, "\n") {
		if osName == "windows" {
			if m := winGwLineRe.FindStringSubmatch(line); len(m) == 2 {
				return m[1]
			}
		} else if osName == "darwin" {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && strings.EqualFold(strings.TrimSpace(k), "gateway") {
				return strings.TrimSpace(v)
			}
		} else if fields := strings.Fields(line); len(fields) >= 3 && fields[0] == "default" && fields[1] == "via" {
			return fields[2]
		}
	}
	return ""
}

func matchFirewallProfileHeader(norm string) (string, bool) {
	headers := []struct{ key, en, es string }{
		{"domain", "domain profile", "perfil de dominio"},
		{"private", "private profile", "perfil privado"},
		{"public", "public profile", "perfil publico"},
	}
	for _, h := range headers {
		if strings.Contains(norm, h.en) || strings.Contains(norm, h.es) {
			return h.key, true
		}
	}
	return "", false
}

// ParseWindowsFirewallProfiles parses EN/ES `netsh advfirewall show allprofiles state`.
func ParseWindowsFirewallProfiles(output string) FirewallProfilesState {
	profiles, current := map[string]bool{}, ""
	for _, line := range strings.Split(output, "\n") {
		norm := strings.TrimSpace(StripAccentsFold(line))
		if norm == "" {
			continue
		}
		if hdr, matched := matchFirewallProfileHeader(norm); matched {
			current = hdr
			continue
		}
		if current == "" {
			continue
		}
		toks := strings.Fields(strings.ReplaceAll(norm, ":", " "))
		if len(toks) >= 2 && (toks[0] == "state" || toks[0] == "estado") {
			v := toks[len(toks)-1]
			if v == "on" || v == "activar" || v == "activado" || v == "activo" || v == "enabled" {
				profiles[current], current = true, ""
			} else if v == "off" || v == "desactivar" || v == "desactivado" || v == "inactivo" || v == "disabled" {
				profiles[current], current = false, ""
			}
		}
	}
	disabled := []string{}
	allOn := len(profiles) > 0
	for _, k := range []string{"domain", "private", "public"} {
		if v, ok := profiles[k]; !ok || !v {
			if ok && !v {
				disabled = append(disabled, k)
			}
			allOn = false
		}
	}
	return FirewallProfilesState{Available: len(profiles) > 0, Profiles: profiles, DisabledProfiles: disabled, AllEnabled: allOn}
}

func applyWLANField(cur *WiFiInterface, keyNorm, valClean string) {
	switch keyNorm {
	case "state", "estado":
		cur.State = valClean
		s := StripAccentsFold(valClean)
		cur.Connected = s == "connected" || s == "conectado" || s == "conectada"
	case "ssid":
		cur.SSID = valClean
	case "radio type", "tipo de radio":
		cur.RadioType = valClean
	case "authentication", "autenticacion":
		cur.Auth = valClean
	case "cipher", "cifrado":
		cur.Cipher = valClean
	case "band", "banda":
		cur.Band = valClean
		if strings.Contains(StripAccentsFold(valClean), "mlo") || strings.ContainsAny(valClean, ",+") {
			cur.MLOActive = true
		}
	case "channel", "canal":
		if m := firstIntRe.FindString(valClean); m != "" {
			cur.Channel, _ = strconv.Atoi(m)
		}
	case "signal", "senal":
		if m := firstIntRe.FindString(valClean); m != "" {
			v, _ := strconv.Atoi(m)
			cur.SignalPct = core.ClampInt(v, 0, 0, 100)
		}
	case "receive rate (mbps)", "velocidad de recepcion (mbps)":
		if m := firstFloatRe.FindString(valClean); m != "" {
			cur.RxMbps, _ = strconv.ParseFloat(strings.ReplaceAll(m, ",", "."), 64)
		}
	case "transmit rate (mbps)", "velocidad de transmision (mbps)":
		if m := firstFloatRe.FindString(valClean); m != "" {
			cur.TxMbps, _ = strconv.ParseFloat(strings.ReplaceAll(m, ",", "."), 64)
		}
	}
}

// ParseWindowsWLANState parses EN/ES `netsh wlan show interfaces` output cleanly.
func ParseWindowsWLANState(output string) WiFiPostureState {
	ifaces := []WiFiInterface{}
	curIdx := -1
	for _, line := range strings.Split(output, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kn := strings.TrimSpace(spacesRe.ReplaceAllString(StripAccentsFold(strings.ReplaceAll(key, "\u00a0", " ")), " "))
		vc := strings.TrimSpace(spacesRe.ReplaceAllString(strings.ReplaceAll(val, "\u00a0", " "), " "))
		if (kn == "name" || kn == "nombre") && vc != "" {
			ifaces = append(ifaces, WiFiInterface{Name: vc, SecurityGrade: "UNKNOWN"})
			curIdx = len(ifaces) - 1
			continue
		}
		if curIdx >= 0 {
			applyWLANField(&ifaces[curIdx], kn, vc)
		}
	}
	var connected bool
	var weakDetected bool
	var primary *WiFiInterface
	for i := range ifaces {
		ifaces[i].WiFiGen = core.ClassifyWiFiGen(ifaces[i].RadioType, ifaces[i].Band)
		ifaces[i].WeakSecurity, ifaces[i].SecurityGrade, ifaces[i].WeakReason = core.EvaluateWiFiSecurity(
			ifaces[i].Connected, ifaces[i].Auth, ifaces[i].Cipher,
		)
		if ifaces[i].Connected {
			connected = true
			if primary == nil {
				primary = &ifaces[i]
			}
			if ifaces[i].WeakSecurity {
				weakDetected = true
			}
		}
	}
	if primary == nil && len(ifaces) > 0 {
		primary = &ifaces[0]
	}
	return WiFiPostureState{Available: len(ifaces) > 0, Connected: connected, Interfaces: ifaces, Primary: primary, WeakDetected: weakDetected}
}

// ParseWindowsWLANDrivers parses EN/ES `netsh wlan show drivers` for Wi-Fi 7 MLO, bands & 802.11w PMF.
func ParseWindowsWLANDrivers(output string) *WiFiDriverCaps {
	clean := StripAccentsFold(strings.ReplaceAll(output, "\u00a0", " "))
	if strings.TrimSpace(clean) == "" {
		return nil
	}
	caps := &WiFiDriverCaps{}
	var radios string
	for _, line := range strings.Split(clean, "\n") {
		if strings.Contains(line, "radio types supported") || strings.Contains(line, "tipos de radio admitidos") {
			radios = line
		}
		if strings.Contains(line, "802.11w") {
			_, val, _ := strings.Cut(line, ":")
			v := strings.TrimSpace(val)
			caps.PMF80211wEnabled = v == "si" || v == "yes" || v == "enabled" || v == "habilitada" || v == "true"
		}
		for _, band := range []struct{ tok, label string }{{"2.4 ghz", "2.4 GHz"}, {"2,4 ghz", "2.4 GHz"}, {"5 ghz", "5 GHz"}, {"6 ghz", "6 GHz"}} {
			if strings.Contains(line, band.tok) && !containsStr(caps.Bands, band.label) {
				caps.Bands = append(caps.Bands, band.label)
				if band.label == "6 GHz" {
					caps.Supports6GHz = true
				}
			}
		}
	}
	bandHint := strings.Join(caps.Bands, " ")
	caps.MaxWiFiGen = core.ClassifyWiFiGen(radios, bandHint)
	caps.SupportsWiFi7MLO = strings.Contains(radios, "802.11be") && len(caps.Bands) >= 2
	if caps.MaxWiFiGen == "" && len(caps.Bands) == 0 && !caps.PMF80211wEnabled {
		return nil
	}
	return caps
}

// ParseWindowsDNSOutput parses localized EN/ES `netsh interface ip/ipv6 show dnsservers`.
func ParseWindowsDNSOutput(output string) map[string]DNSInterfaceState {
	out := map[string]DNSInterfaceState{}
	current := ""
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		low := StripAccentsFold(trimmed)
		if strings.Contains(trimmed, `"`) && (strings.Contains(low, "interface") || strings.Contains(low, "interfaz")) {
			if m := quotedNameRe.FindStringSubmatch(trimmed); len(m) == 2 {
				current = m[1]
				if _, exists := out[current]; !exists {
					out[current] = DNSInterfaceState{Mode: "unknown"}
				}
			}
			continue
		}
		if current == "" {
			continue
		}
		st := out[current]
		if strings.Contains(low, "dhcp") {
			st.Mode = "dhcp"
		} else if strings.Contains(low, "statically") || strings.Contains(low, "estaticamente") {
			st.Mode = "static"
		}
		for _, tok := range strings.Fields(trimmed) {
			clean := strings.Trim(tok, "[](),;")
			clean = strings.SplitN(clean, "%", 2)[0]
			if addr, err := netip.ParseAddr(clean); err == nil {
				s := addr.String()
				if !containsStr(st.Servers, s) {
					st.Servers = append(st.Servers, s)
				}
			}
		}
		out[current] = st
	}
	return out
}

func matchDNSEncryptionHeader(norm string, profiles map[string]DNSEncryptionProfile) (string, bool) {
	for _, pref := range []string{"encryption settings for ", "configuracion de cifrado para "} {
		if strings.HasPrefix(norm, pref) {
			cand := strings.TrimSpace(strings.TrimRight(norm[len(pref):], ": "))
			if addr, err := netip.ParseAddr(cand); err == nil {
				ip := addr.String()
				if _, exists := profiles[ip]; !exists {
					profiles[ip] = DNSEncryptionProfile{}
				}
				return ip, true
			}
			return "", true
		}
	}
	return "", false
}

// ParseWindowsDNSEncryption parses EN/ES `netsh dns show encryption` DoH/DoT records.
func ParseWindowsDNSEncryption(output string) map[string]DNSEncryptionProfile {
	profiles := map[string]DNSEncryptionProfile{}
	currentIP := ""
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		norm := strings.TrimSpace(spacesRe.ReplaceAllString(StripAccentsFold(trimmed), " "))
		if nextIP, matched := matchDNSEncryptionHeader(norm, profiles); matched {
			currentIP = nextIP
			continue
		}
		if currentIP == "" {
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		kn := strings.TrimSpace(spacesRe.ReplaceAllString(StripAccentsFold(key), " "))
		vc := strings.TrimSpace(val)
		vl := StripAccentsFold(vc)
		yes := vl == "yes" || vl == "si" || vl == "true" || vl == "1"
		p := profiles[currentIP]
		switch {
		case strings.Contains(kn, "https"):
			p.DoHTemplate = vc
		case strings.Contains(kn, "tls"):
			p.DoTHost = vc
		case strings.Contains(kn, "auto-upgrade") || strings.Contains(kn, "actualizacion-automatica") || strings.Contains(kn, "auto upgrade"):
			p.AutoUpgrade = yes
		case strings.Contains(kn, "udp-fallback") || strings.Contains(kn, "udp fallback"):
			p.UDPFallback = yes
		}
		profiles[currentIP] = p
	}
	return profiles
}

// ParseWindowsDNSGlobal parses EN/ES `netsh dns show global` DoH & RFC 9463 DDR status cleanly.
func ParseWindowsDNSGlobal(output string) (dohMode, ddrMode string) {
	for _, line := range strings.Split(output, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kn := strings.TrimSpace(spacesRe.ReplaceAllString(StripAccentsFold(key), " "))
		vc := strings.ToLower(strings.TrimSpace(spacesRe.ReplaceAllString(val, " ")))
		if vc == "" {
			continue
		}
		switch {
		case strings.Contains(kn, "ddr"):
			ddrMode = vc
		case strings.Contains(kn, "doh") || strings.Contains(kn, "dns over https"):
			dohMode = vc
		}
	}
	return dohMode, ddrMode
}

func containsStr(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func isTempExePath(exe string) bool {
	low := strings.ToLower(exe)
	if runtime.GOOS == "windows" {
		return strings.Contains(low, `\temp\`) || strings.Contains(low, `\appdata\local\temp\`) || strings.Contains(low, "/tmp/")
	}
	return strings.Contains(low, "/tmp/") || strings.Contains(low, "/dev/shm/")
}

var tcpStackFieldSpecs = []struct {
	en, es, excl string
	apply        func(*TCPStackPosture, string)
}{
	{en: "auto-tuning", es: "ajuste automatico", apply: func(s *TCPStackPosture, v string) { s.AutoTuning = v }},
	{en: "receive-side scaling", es: "escalado de lado de recepcion", apply: func(s *TCPStackPosture, v string) { s.RSS = v }},
	{en: "receive segment coalescing", es: "fusion de segmento", apply: func(s *TCPStackPosture, v string) { s.RSC = v }},
	{en: "ecn capability", es: "funcionalidad de ecn", apply: func(s *TCPStackPosture, v string) { s.ECN = v }},
	{en: "timestamps", es: "marcas de hora", apply: func(s *TCPStackPosture, v string) { s.Timestamps = v }},
	{en: "fast open", es: "fast open", apply: func(s *TCPStackPosture, v string) { s.FastOpen = v }},
	{en: "enable rack", es: "habilitar rack", apply: func(s *TCPStackPosture, v string) { s.RACK = v }},
	{en: "tail loss probe", es: "sondeo de perdida de cola", apply: func(s *TCPStackPosture, v string) { s.TailLossProbe = v }},
	{en: "pacing profile", es: "perfil de velocidad", apply: func(s *TCPStackPosture, v string) { s.PacingProfile = v }},
	{en: "hystart", es: "hystart", apply: func(s *TCPStackPosture, v string) { s.HyStart = v }},
	{en: "proportional rate reduction", es: "reduccion de tasa proporcional", apply: func(s *TCPStackPosture, v string) { s.PRR = v }},
	{en: "initial rto", es: "rto inicial", apply: func(s *TCPStackPosture, v string) {
		if m := firstIntRe.FindString(v); m != "" {
			s.InitialRTOMs, _ = strconv.Atoi(m)
		}
	}},
	{en: "congestion control provider", es: "proveedor de control de congestion", excl: "add-on|complemento", apply: func(s *TCPStackPosture, v string) {
		s.CongestionProvider = v
	}},
}

// ParseWindowsTCPStack parses EN/ES `netsh int tcp show global` and `show supplemental` outputs.
func ParseWindowsTCPStack(globalOut, suppOut string) TCPStackPosture {
	var st TCPStackPosture
	for _, line := range strings.Split(globalOut+"\n"+suppOut, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kn := strings.TrimSpace(spacesRe.ReplaceAllString(StripAccentsFold(key), " "))
		vc := strings.ToLower(strings.TrimSpace(spacesRe.ReplaceAllString(val, " ")))
		if vc == "" {
			continue
		}
		for _, spec := range tcpStackFieldSpecs {
			if !strings.Contains(kn, spec.en) && !strings.Contains(kn, spec.es) {
				continue
			}
			if spec.excl != "" && (strings.Contains(kn, "add-on") || strings.Contains(kn, "complemento")) {
				continue
			}
			spec.apply(&st, vc)
			st.Available = true
			break
		}
	}
	if st.Available {
		st.Platform = "windows"
		ClassifyECNL4SPosture(&st)
	}
	return st
}

// ParseLinuxTCPStack parses `sysctl` Linux TCP ECN, congestion control & qdisc state cleanly.
func ParseLinuxTCPStack(sysctlOut string) TCPStackPosture {
	st := TCPStackPosture{Platform: "linux"}
	for _, line := range strings.Split(sysctlOut, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			k, v, ok = strings.Cut(line, ":")
			if !ok {
				continue
			}
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		vl := strings.ToLower(strings.TrimSpace(v))
		switch kl {
		case "net.ipv4.tcp_ecn":
			st.Available, st.ECNSysctl = true, vl
			mapECN := map[string]string{"0": "disabled", "1": "enabled", "2": "passive_default", "3": "accecn_l4s"}
			if m, has := mapECN[vl]; has {
				st.ECN = m
			} else {
				st.ECN = vl
			}
		case "net.ipv4.tcp_congestion_control":
			st.Available, st.CongestionProvider = true, vl
		case "net.core.default_qdisc":
			st.Available, st.DefaultQdisc = true, vl
		}
	}
	if st.Available {
		ClassifyECNL4SPosture(&st)
	}
	return st
}

// ParseDarwinTCPStack parses macOS `sysctl net.inet.tcp.{ecn_initiate_out,l4s,accurate_ecn}`.
func ParseDarwinTCPStack(sysctlOut string) TCPStackPosture {
	st := TCPStackPosture{Platform: "darwin"}
	var l4sVal, accVal string
	for _, line := range strings.Split(sysctlOut, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			if k, v, ok = strings.Cut(line, "="); !ok {
				continue
			}
		}
		kl, vl := strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
		switch kl {
		case "net.inet.tcp.ecn_initiate_out":
			st.Available, st.ECN = true, map[bool]string{true: "enabled", false: "disabled"}[vl == "1"]
		case "net.inet.tcp.l4s":
			st.Available, l4sVal = true, "l4s="+vl
		case "net.inet.tcp.accurate_ecn":
			st.Available, accVal = true, "accecn="+vl
		}
	}
	st.ECNSysctl = strings.TrimSpace(strings.Trim(l4sVal+" "+accVal, " "))
	if st.Available {
		ClassifyECNL4SPosture(&st)
	}
	return st
}

// ParseWindowsUDPGlobal parses EN/ES `netsh int udp show global` URO/USO/RSC state cleanly.
func ParseWindowsUDPGlobal(output string, dst *TCPStackPosture) {
	if dst == nil {
		return
	}
	for _, line := range strings.Split(output, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kn := strings.TrimSpace(spacesRe.ReplaceAllString(StripAccentsFold(key), " "))
		vc := strings.ToLower(strings.TrimSpace(spacesRe.ReplaceAllString(val, " ")))
		if vc == "" {
			continue
		}
		switch {
		case strings.Contains(kn, "uso") || strings.Contains(kn, "udp send offload"):
			dst.UDPUSO = vc
			dst.Available = true
		case strings.Contains(kn, "uro") || strings.Contains(kn, "receive segment coalescing") || strings.Contains(kn, "descarga de recepcion") || strings.Contains(kn, "fusion de segmento"):
			dst.UDPRSC = vc
			dst.Available = true
		}
	}
	ClassifyECNL4SPosture(dst)
}

// ParseLinuxEthtoolOffload parses `ethtool -k <iface>` GRO/GSO/TSO latency vs throughput posture.
func ParseLinuxEthtoolOffload(output string, dst *TCPStackPosture) {
	if dst == nil {
		return
	}
	for _, line := range strings.Split(output, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		vl := strings.Fields(strings.ToLower(strings.TrimSpace(v)))
		if len(vl) == 0 {
			continue
		}
		val := vl[0]
		switch kl {
		case "generic-receive-offload", "rx-gro":
			dst.UDPRSC = "gro:" + val
			dst.Available = true
		case "generic-segmentation-offload", "tx-generic-segmentation":
			dst.UDPUSO = "gso:" + val
			dst.Available = true
		case "large-receive-offload":
			if val == "on" {
				dst.RSC = "lro:on"
			}
		}
	}
	ClassifyECNL4SPosture(dst)
}

func classifyUnixECNL4S(p *TCPStackPosture, cc, qd string) {
	isModernQdisc := qd == "dualpi2" || qd == "fq" || qd == "fq_codel" || qd == "cake"
	if p.Platform == "darwin" {
		switch {
		case strings.Contains(p.ECNSysctl, "l4s=1") || strings.Contains(p.ECNSysctl, "l4s=3"):
			p.L4SReadiness, p.L4SNote = "L4S_PRAGUE_READY", "macOS L4S (net.inet.tcp.l4s / AccECN) habilitado."
		case strings.Contains(p.ECNSysctl, "accecn=1"):
			p.L4SReadiness, p.L4SNote = "ACCECN_READY", "macOS Accurate ECN activo (RFC 9331); activar defaults write -g network_enable_l4s -bool true para L4S."
		case p.ECN == "enabled":
			p.L4SReadiness, p.L4SNote = "CLASSIC_ECN", "ECN RFC 3168 activo en macOS; habilitar net.inet.tcp.accurate_ecn=1 y network_enable_l4s."
		default:
			p.L4SReadiness, p.L4SNote = "ECN_DISABLED", "ECN saliente desactivado en macOS."
		}
		return
	}
	switch {
	case (p.ECNSysctl == "3" || strings.Contains(p.ECN, "l4s")) && (cc == "prague" || cc == "bbr" || cc == "bbr3") && isModernQdisc:
		p.L4SReadiness, p.L4SNote = "L4S_PRAGUE_READY", "Kernel Linux con tcp_ecn=3 (AccECN RFC 9331) + "+cc+"/"+qd+"."
	case (p.ECN == "enabled" || p.ECN == "passive_default") && (cc == "bbr" || isModernQdisc):
		p.L4SReadiness, p.L4SNote = "CLASSIC_ECN_BBR", "ECN + "+cc+"/"+qd+" activo; usar tcp_ecn=3 + DualPI2 para L4S ECT(1) completo."
	case p.ECN == "disabled":
		p.L4SReadiness, p.L4SNote = "ECN_DISABLED", "ECN deshabilitado (net.ipv4.tcp_ecn=0)."
	default:
		p.L4SReadiness, p.L4SNote = "CLASSIC_ECN", "ECN básico presente en Linux."
	}
}

// ClassifyECNL4SPosture grades multi-OS RFC 3168 ECN / RFC 9331 L4S AccECN & NIC offload readiness.
func ClassifyECNL4SPosture(p *TCPStackPosture) {
	if p == nil || !p.Available {
		return
	}
	cc, qd := strings.ToLower(p.CongestionProvider), strings.ToLower(p.DefaultQdisc)
	if p.Platform == "linux" || p.Platform == "darwin" {
		classifyUnixECNL4S(p, cc, qd)
	} else {
		classifyWindowsECNL4S(p, cc)
	}
	rscOn := p.RSC == "enabled" || p.RSC == "lro:on"
	udpOn := p.UDPRSC == "enabled" || strings.HasSuffix(p.UDPRSC, ":on")
	if rscOn || udpOn {
		p.OffloadAdvisory = "Coalescing NIC activo (TCP/UDP RSC/URO) favorece throughput; en gaming/VoIP con jitter probar desactivarlo."
	} else if p.RSC != "" || p.UDPRSC != "" {
		p.OffloadAdvisory = "Coalescing NIC desactivado: mínima latencia por paquete (bajo jitter)."
	}
}

func classifyWindowsECNL4S(p *TCPStackPosture, cc string) {
	switch {
	case p.ECN == "enabled" && (cc == "bbr2" || cc == "bbr" || cc == "prague"):
		p.L4SReadiness = "CLASSIC_ECN_BBR"
		p.L4SNote = "ECN activo + " + cc + " en Windows (AccECN RFC 9331 no expuesto por netsh)."
	case p.ECN == "enabled":
		p.L4SReadiness = "CLASSIC_ECN"
		p.L4SNote = "ECN RFC 3168 activo + RACK; requiere CAKE/DualPI2 en router para extremo L4S."
	case p.ECN == "default":
		p.L4SReadiness = "PASSIVE_ECN_DEFAULT"
		p.L4SNote = "ECN pasivo en Windows; optimize --execute habilita ecncapability=enabled."
	default:
		p.L4SReadiness = "ECN_DISABLED"
		p.L4SNote = "ECN deshabilitado en Windows netsh."
	}
	if p.PacingProfile == "off" {
		p.L4SNote += " Pacing TCP=off (optimize --execute habilita pacingprofile=slowstart)."
	}
}

var systemListenerProcs = map[string]bool{
	"system":          true,
	"svchost.exe":     true,
	"services.exe":    true,
	"lsass.exe":       true,
	"wininit.exe":     true,
	"spoolsv.exe":     true,
	"netpulse.exe":    true,
	"systemd-resolve": true,
	"mdnsresponder":   true,
}

// IsSystemListenerProcess identifies well-known OS kernel/service listeners separated from third-party apps.
func IsSystemListenerProcess(proc string) bool {
	return systemListenerProcs[strings.ToLower(strings.TrimSpace(proc))]
}

// SummarizeWildcardListeners deduplicates, prioritizes non-system/temp wildcard listeners, and formats a concise summary.
func SummarizeWildcardListeners(listeners []SocketEntry, maxSample int) ([]SocketEntry, int, string) {
	var tempList, nonSysList, sysList []SocketEntry
	seen := map[string]bool{}
	for _, sk := range listeners {
		key := fmt.Sprintf("%s|%d|%s", sk.Proto, sk.LocalPort, strings.ToLower(sk.Process))
		if seen[key] {
			continue
		}
		seen[key] = true
		if sk.IsTempExe {
			tempList = append(tempList, sk)
		} else if !IsSystemListenerProcess(sk.Process) {
			nonSysList = append(nonSysList, sk)
		} else {
			sysList = append(sysList, sk)
		}
	}
	nonSysCount := len(tempList) + len(nonSysList)
	ordered := append(append(tempList, nonSysList...), sysList...)
	if maxSample > 0 && len(ordered) > maxSample {
		ordered = ordered[:maxSample]
	}
	var tags []string
	for i := 0; i < len(ordered) && i < 4; i++ {
		name := ordered[i].Process
		if name == "" {
			name = fmt.Sprintf("pid:%d", ordered[i].PID)
		}
		tags = append(tags, fmt.Sprintf("%s:%d", name, ordered[i].LocalPort))
	}
	return ordered, nonSysCount, strings.Join(tags, ", ")
}
