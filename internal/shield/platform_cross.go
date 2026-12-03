package shield

import (
	"context"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/core"
)

// PlatformInfo identifies host OS, container/ChromeOS Crostini variant, and supported NetPulse drivers.
type PlatformInfo struct {
	OS             string   `json:"os"`
	Variant        string   `json:"variant"`
	Arch           string   `json:"arch"`
	IsContainer    bool     `json:"is_container"`
	SupportsWintun bool     `json:"supports_wintun"`
	Capabilities   []string `json:"capabilities"`
}

// DetectPlatformFromInputs classifies Windows, Linux, macOS, and ChromeOS Crostini deterministically.
func DetectPlatformFromInputs(goos, arch, osRelease, procVersion string, crosMarker, crosEnv bool) PlatformInfo {
	lowRel := strings.ToLower(osRelease)
	lowProc := strings.ToLower(procVersion)
	info := PlatformInfo{
		OS:           goos,
		Variant:      goos,
		Arch:         arch,
		Capabilities: []string{"dns_guard_pqc", "socks5_anti_ssrf", "pac_proxy", "probe_causal", "mesh_pqc"},
	}
	switch goos {
	case "windows":
		info.Variant = "windows"
		info.SupportsWintun = true
		info.Capabilities = append(info.Capabilities, "win32_iphlpapi_sockets", "wintrust_authenticode", "crypt32_root_cas", "tcp_qos_zero_netloss", "defender_asr")
	case "darwin":
		info.Variant = "macos"
		info.Capabilities = append(info.Capabilities, "macos_pf_airport", "xprotect_gatekeeper", "apple_mobileconfig")
	default:
		if crosMarker || crosEnv || strings.Contains(lowRel, "cros") || strings.Contains(lowProc, "chromiumos") {
			info.Variant = "chromeos_crostini"
			info.IsContainer = true
			info.Capabilities = append(info.Capabilities, "crostini_veth_telemetry", "pwa_dashboard")
		} else {
			info.Variant = "linux"
			if strings.Contains(lowProc, "microsoft") {
				info.Variant = "linux_wsl"
				info.IsContainer = true
			}
			info.Capabilities = append(info.Capabilities, "proc_net_sockets", "ip_neigh_arp", "ufw_nft_firewall", "clamav_posture")
		}
	}
	return info
}

// InspectHostPlatform detects the active OS/architecture/ChromeOS Crostini runtime.
func InspectHostPlatform() PlatformInfo {
	relBytes, _ := os.ReadFile("/etc/os-release")
	procBytes, _ := os.ReadFile("/proc/version")
	_, crosErr := os.Stat("/dev/.cros_milestone")
	crosEnv := strings.TrimSpace(os.Getenv("SOMMELIER_VERSION")) != "" || strings.TrimSpace(os.Getenv("CHROMEOS_USER_HOME")) != ""
	return DetectPlatformFromInputs(runtime.GOOS, runtime.GOARCH, string(relBytes), string(procBytes), crosErr == nil, crosEnv)
}

// ParseUnixFirewallOutput evaluates `ufw status` (Linux), `nft` (Linux), or `pfctl -s info` (macOS).
func ParseUnixFirewallOutput(osName, out string) FirewallProfilesState {
	low := strings.ToLower(out)
	st := FirewallProfilesState{Profiles: map[string]bool{}, DisabledProfiles: []string{}}
	if strings.TrimSpace(low) == "" {
		return st
	}
	if osName == "darwin" {
		enabled := strings.Contains(low, "status: enabled")
		st.Available = strings.Contains(low, "status:")
		st.Profiles["pf"] = enabled
		st.AllEnabled = enabled
		if st.Available && !enabled {
			st.DisabledProfiles = append(st.DisabledProfiles, "pf")
		}
		return st
	}
	if strings.Contains(low, "status:") {
		enabled := strings.Contains(low, "status: active")
		st.Available = true
		st.Profiles["ufw"] = enabled
		st.AllEnabled = enabled
		if !enabled {
			st.DisabledProfiles = append(st.DisabledProfiles, "ufw")
		}
		return st
	}
	if strings.Contains(low, "table ") || strings.Contains(low, "chain ") {
		st.Available = true
		st.Profiles["nftables"] = true
		st.AllEnabled = true
	}
	return st
}

// ParseUnixWiFiOutput parses `nmcli -t -f ACTIVE,SSID,SIGNAL,SECURITY dev wifi` (Linux) or `airport -I` (macOS).
func ParseUnixWiFiOutput(osName, out string) WiFiPostureState {
	st := WiFiPostureState{Interfaces: []WiFiInterface{}}
	if strings.TrimSpace(out) == "" {
		return st
	}
	var iface WiFiInterface
	if osName == "darwin" {
		iface = parseDarwinAirportWiFi(out)
	} else {
		iface = parseLinuxNmcliWiFi(out)
	}
	if iface.Connected {
		weak, grade, reason := core.EvaluateWiFiSecurity(true, iface.Auth, iface.Cipher)
		iface.WeakSecurity, iface.SecurityGrade, iface.WeakReason = weak, grade, reason
		st.Available, st.Connected = true, true
		st.WeakDetected = weak
		st.Interfaces = []WiFiInterface{iface}
		st.Primary = &iface
	}
	return st
}

func parseDarwinAirportWiFi(out string) WiFiInterface {
	var iface WiFiInterface
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "ssid":
			iface.SSID = strings.TrimSpace(v)
		case "link auth":
			iface.Auth = strings.TrimSpace(v)
		case "channel":
			iface.Channel, _ = strconv.Atoi(strings.Split(strings.TrimSpace(v), ",")[0])
			if iface.Channel > 14 {
				iface.Band = "5 GHz"
			} else if iface.Channel > 0 {
				iface.Band = "2.4 GHz"
			}
		case "agrctlrssi":
			if rssi, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				iface.SignalPct = core.ClampInt((rssi+100)*2, 70, 0, 100)
			}
		}
	}
	if iface.SSID != "" {
		iface.Name, iface.State, iface.Connected = "en0", "connected", true
	}
	return iface
}

func parseLinuxNmcliWiFi(out string) WiFiInterface {
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(strings.TrimSpace(line), ":")
		if len(parts) >= 4 && strings.EqualFold(parts[0], "yes") {
			pct, _ := strconv.Atoi(parts[2])
			return WiFiInterface{Name: "wlan0", State: "connected", Connected: true, SSID: parts[1], SignalPct: pct, Auth: parts[3], Cipher: "CCMP"}
		}
	}
	return WiFiInterface{}
}

func (s *EndpointShield) inspectUnixPerimeter(ctx context.Context) (FirewallProfilesState, WiFiPostureState) {
	var fw FirewallProfilesState
	var wifi WiFiPostureState
	if s.OSName == "darwin" {
		fw = ParseUnixFirewallOutput(s.OSName, s.Runner(ctx, "pfctl", "-s", "info").Stdout)
		wifi = ParseUnixWiFiOutput(s.OSName, s.Runner(ctx, "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport", "-I").Stdout)
		return fw, wifi
	}
	if s.HasBinary("ufw") {
		fw = ParseUnixFirewallOutput(s.OSName, s.Runner(ctx, "ufw", "status").Stdout)
	} else if s.HasBinary("nft") {
		fw = ParseUnixFirewallOutput(s.OSName, s.Runner(ctx, "nft", "list", "tables").Stdout)
	}
	if s.HasBinary("nmcli") {
		wifi = ParseUnixWiFiOutput(s.OSName, s.Runner(ctx, "nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,SECURITY", "dev", "wifi").Stdout)
	}
	return fw, wifi
}

func (s *EndpointShield) runUnixARP(ctx context.Context) CmdResult {
	res := s.Runner(ctx, "arp", "-a")
	if (res.Err != nil || strings.TrimSpace(res.Stdout) == "") && s.OSName != "darwin" && s.HasBinary("ip") {
		ctx2, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return s.Runner(ctx2, "ip", "neigh", "show")
	}
	return res
}

func appendUniqueIPToken(dst []string, tok string) []string {
	clean := strings.TrimSpace(strings.SplitN(tok, "#", 2)[0])
	if addr, err := netip.ParseAddr(clean); err == nil {
		s := addr.String()
		if !containsStr(dst, s) {
			return append(dst, s)
		}
	}
	return dst
}

// ParseLinuxResolvectlStatus parses `resolvectl status` + `/etc/resolv.conf` for RFC 9463 DNR/DoT posture.
func ParseLinuxResolvectlStatus(resolvectlOut, resolvConfOut string) ([]string, string, bool) {
	var servers []string
	low := strings.ToLower(resolvectlOut)
	for _, line := range strings.Split(resolvectlOut, "\n") {
		trim := strings.TrimSpace(line)
		lowLine := strings.ToLower(trim)
		if strings.HasPrefix(lowLine, "current dns server:") || strings.HasPrefix(lowLine, "dns servers:") {
			_, val, _ := strings.Cut(trim, ":")
			for _, f := range strings.Fields(val) {
				servers = appendUniqueIPToken(servers, f)
			}
		}
	}
	if len(servers) == 0 {
		for _, line := range strings.Split(resolvConfOut, "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && strings.EqualFold(f[0], "nameserver") {
				servers = appendUniqueIPToken(servers, f[1])
			}
		}
	}
	switch {
	case strings.Contains(low, "dnsovertls setting: yes") || strings.Contains(low, "+dnsovertls"):
		return servers, "LINUX_DOT_STRICT", true
	case strings.Contains(low, "usednr=yes") || strings.Contains(low, "+dnr") || strings.Contains(low, "+doh"):
		return servers, "LINUX_DNR_ACTIVE", true
	case strings.Contains(low, "dnsovertls setting: opportunistic"):
		return servers, "LINUX_DOT_OPPORTUNISTIC", false
	case len(servers) > 0:
		return servers, "LINUX_PLAINTEXT", false
	default:
		return nil, "GUARD_LOCAL", false
	}
}

// ParseDarwinScutilDNS extracts configured DNS resolvers from macOS `scutil --dns`.
func ParseDarwinScutilDNS(out string) ([]string, string) {
	var servers []string
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trim), "nameserver[") {
			if _, val, ok := strings.Cut(trim, ":"); ok {
				servers = appendUniqueIPToken(servers, val)
			}
		}
	}
	if len(servers) == 0 {
		return nil, "GUARD_LOCAL"
	}
	return servers, "DARWIN_RESOLVER_ACTIVE"
}
