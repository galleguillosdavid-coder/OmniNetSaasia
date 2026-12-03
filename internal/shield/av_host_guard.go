package shield

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/core"
)

// AVPosture summarizes multi-OS antivirus/EDR status (Defender, ClamAV, Gatekeeper/XProtect).
type AVPosture struct {
	Platform          string   `json:"platform"`
	Engine            string   `json:"engine"`
	Available         bool     `json:"available"`
	AntivirusEnabled  bool     `json:"antivirus_enabled"`
	RealtimeEnabled   bool     `json:"realtime_enabled"`
	BehaviorMonitor   bool     `json:"behavior_monitor"`
	NetworkProtection bool     `json:"network_protection"`
	SignatureAgeDays  int      `json:"signature_age_days"`
	Issues            []string `json:"issues"`
	Error             string   `json:"error,omitempty"`
}

// HostsEntry represents one non-comment host mapping and whether it risks security/AV hijacking.
type HostsEntry struct {
	IP         string `json:"ip"`
	Domain     string `json:"domain"`
	Suspicious bool   `json:"suspicious"`
	Reason     string `json:"reason,omitempty"`
}

// HostsAuditResult reports OS hosts file integrity findings.
type HostsAuditResult struct {
	Path            string       `json:"path"`
	Available       bool         `json:"available"`
	EntriesCount    int          `json:"entries_count"`
	SuspiciousCount int          `json:"suspicious_count"`
	Suspicious      []HostsEntry `json:"suspicious"`
	Error           string       `json:"error,omitempty"`
}

// DefenseAuditReport aggregates Item 9 host defense signals (AV, hosts, Root CAs, DarkNode, self-integrity).
type DefenseAuditReport struct {
	AV            AVPosture           `json:"av"`
	Hosts         HostsAuditResult    `json:"hosts"`
	RootCAs       RootCAAudit         `json:"root_ca"`
	DarkNode      map[string]any      `json:"darknode"`
	SelfIntegrity SelfIntegrityStatus `json:"self_integrity"`
}

var protectedHostsBrands = []string{
	"microsoft.com", "windowsupdate.com", "defender", "virustotal.com",
	"malwarebytes.com", "kaspersky.com", "bitdefender.com", "google.com",
	"cloudflare.com", "paypal.com", "github.com", "deepseek.com",
}

var darkNodeProtectedPorts = map[int]string{
	22:    "ssh_management",
	53:    "dns_service",
	80:    "http_egress",
	443:   "https_doh_egress",
	1080:  "netpulse_socks5",
	8770:  "netpulse_api",
	51877: "netpulse_mesh",
	53553: "netpulse_dns_guard",
}

func parseDefenderJSON(txt string, out *AVPosture) bool {
	var jm map[string]any
	if txt[0] != 0x7b || json.Unmarshal([]byte(txt), &jm) != nil {
		return false
	}
	out.Available = true
	out.AntivirusEnabled, _ = jm["AntivirusEnabled"].(bool)
	out.RealtimeEnabled, _ = jm["RealTimeProtectionEnabled"].(bool)
	out.BehaviorMonitor, _ = jm["BehaviorMonitorEnabled"].(bool)
	out.NetworkProtection, _ = jm["NISEnabled"].(bool)
	if age, ok := jm["AntivirusSignatureAge"].(float64); ok {
		out.SignatureAgeDays = int(age)
	}
	evaluateAVIssues(out)
	return true
}

// ParseDefenderStatus parses `Get-MpComputerStatus` text or JSON output into AVPosture.
func ParseDefenderStatus(raw string) AVPosture {
	out := AVPosture{Platform: "windows", Engine: "Windows Defender", Issues: []string{}, SignatureAgeDays: -1}
	txt := strings.TrimSpace(raw)
	if txt == "" {
		return out
	}
	if parseDefenderJSON(txt, &out) {
		return out
	}
	for _, line := range strings.Split(txt, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k, v := strings.ToLower(strings.TrimSpace(line[:idx])), strings.ToLower(strings.TrimSpace(line[idx+1:]))
		out.Available = true
		b := v == "true" || v == "yes" || v == "1" || v == "si"
		switch k {
		case "antivirusenabled":
			out.AntivirusEnabled = b
		case "realtimeprotectionenabled":
			out.RealtimeEnabled = b
		case "behaviormonitorenabled":
			out.BehaviorMonitor = b
		case "nisenabled", "networkinspectionsystemenabled":
			out.NetworkProtection = b
		case "antivirussignatureage":
			if n, err := strconv.Atoi(v); err == nil {
				out.SignatureAgeDays = n
			}
		}
	}
	evaluateAVIssues(&out)
	return out
}

func evaluateAVIssues(out *AVPosture) {
	if !out.Available {
		return
	}
	if !out.AntivirusEnabled {
		out.Issues = append(out.Issues, "antivirus_disabled")
	}
	if !out.RealtimeEnabled {
		out.Issues = append(out.Issues, "realtime_protection_off")
	}
	if !out.BehaviorMonitor {
		out.Issues = append(out.Issues, "behavior_monitor_off")
	}
	if out.SignatureAgeDays > 7 {
		out.Issues = append(out.Issues, fmt.Sprintf("stale_signatures_%dd", out.SignatureAgeDays))
	}
}

// InspectAVPosture reads Windows Defender, Linux ClamAV, or macOS Gatekeeper/XProtect safely.
func (s *EndpointShield) InspectAVPosture() AVPosture {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	switch s.OSName {
	case "windows":
		res := s.Runner(ctx, "powershell", "-NoProfile", "-Command",
			"Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,NISEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress")
		if res.Err == nil && strings.TrimSpace(res.Stdout) != "" {
			return ParseDefenderStatus(res.Stdout)
		}
		out := AVPosture{Platform: "windows", Engine: "Windows Defender", Issues: []string{}, Error: firstErrText(res)}
		return out
	case "darwin":
		res := s.Runner(ctx, "spctl", "--status")
		ok := res.Err == nil && strings.Contains(strings.ToLower(res.Stdout+res.Stderr), "enabled")
		out := AVPosture{Platform: "darwin", Engine: "XProtect / Gatekeeper", Available: res.Err == nil, AntivirusEnabled: ok, RealtimeEnabled: ok, Issues: []string{}}
		if !ok && res.Err == nil {
			out.Issues = append(out.Issues, "gatekeeper_disabled")
		}
		return out
	default:
		res := s.Runner(ctx, "systemctl", "is-active", "clamav-daemon")
		active := res.Err == nil && strings.TrimSpace(res.Stdout) == "active"
		out := AVPosture{Platform: s.OSName, Engine: "ClamAV", Available: res.Err == nil || active, AntivirusEnabled: active, RealtimeEnabled: active, Issues: []string{}}
		if !active {
			out.Issues = append(out.Issues, "clamav_daemon_inactive")
		}
		return out
	}
}

// OptimizeAVPosture reversibly hardens/updates OS AV protection under Zero NetLoss.
func (s *EndpointShield) OptimizeAVPosture(execute bool) ActionResult {
	var bin string
	var args []string
	switch s.OSName {
	case "windows":
		bin = "powershell"
		args = []string{"-NoProfile", "-Command", "Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false; Update-MpSignature -ErrorAction SilentlyContinue"}
	case "darwin":
		bin = "spctl"
		args = []string{"--master-enable"}
	default:
		bin = "freshclam"
	}
	cmdStr := strings.TrimSpace(bin + " " + strings.Join(args, " "))
	if !execute {
		return ActionResult{Success: true, Simulated: true, Command: cmdStr}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res := s.Runner(ctx, bin, args...)
	if res.Err != nil || res.Code != 0 {
		return ActionResult{Success: false, Command: cmdStr, Error: firstErrText(res)}
	}
	return ActionResult{Success: true, Enabled: true, Command: cmdStr}
}

// ParseHostsIntegrity scans OS hosts mappings for AV/security blackholing or external MITM redirects.
func ParseHostsIntegrity(path, raw string) HostsAuditResult {
	out := HostsAuditResult{Path: path, Available: true, Suspicious: []HostsEntry{}}
	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		isLoop := ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0"
		for _, dom := range fields[1:] {
			out.EntriesCount++
			lowDom := strings.ToLower(strings.TrimSuffix(dom, "."))
			if lowDom == "localhost" || strings.HasSuffix(lowDom, ".local") || strings.HasSuffix(lowDom, ".ipv7") {
				continue
			}
			if !isLoop {
				out.Suspicious = append(out.Suspicious, HostsEntry{IP: ip, Domain: lowDom, Suspicious: true, Reason: "external_hosts_redirect"})
				continue
			}
			for _, brand := range protectedHostsBrands {
				if strings.Contains(lowDom, brand) {
					out.Suspicious = append(out.Suspicious, HostsEntry{IP: ip, Domain: lowDom, Suspicious: true, Reason: "security_or_brand_blackholed:" + brand})
					break
				}
			}
		}
	}
	out.SuspiciousCount = len(out.Suspicious)
	return out
}

// InspectHostsFile audits the local OS hosts file without modifying system configuration.
func (s *EndpointShield) InspectHostsFile() HostsAuditResult {
	p := "/etc/hosts"
	if s.OSName == "windows" || (s.OSName == "" && runtime.GOOS == "windows") {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		p = filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return HostsAuditResult{Path: p, Suspicious: []HostsEntry{}, Error: err.Error()}
	}
	return ParseHostsIntegrity(p, string(raw))
}

// EvaluateBlastRadius enforces Zero NetLoss boundaries before hardening inbound wildcard ports.
func EvaluateBlastRadius(ports []int) ([]int, error) {
	if len(ports) == 0 {
		ports = []int{445, 3389, 135}
	}
	var clean []int
	seen := map[int]bool{}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %d", p)
		}
		if reason, blocked := darkNodeProtectedPorts[p]; blocked {
			return nil, fmt.Errorf("blast_radius_guard refused critical port %d (%s)", p, reason)
		}
		if !seen[p] {
			seen[p] = true
			clean = append(clean, p)
		}
	}
	return clean, nil
}

func (s *EndpointShield) darkNodeSnapPath() string { return filepath.Join(s.StateDir, "darknode_snapshot.json") }

// DarkNodeEgressOnly reversibly blocks risky inbound wildcard ports (445/3389/135) under Zero NetLoss.
func (s *EndpointShield) DarkNodeEgressOnly(ports []int, enable, execute bool) ActionResult {
	cleanPorts, err := EvaluateBlastRadius(ports)
	if err != nil {
		return ActionResult{Success: false, Protected: true, Error: err.Error()}
	}
	cmds := make([]string, 0, len(cleanPorts))
	for _, p := range cleanPorts {
		rule := fmt.Sprintf("NetPulse_DarkNode_In_%d", p)
		if s.OSName == "windows" {
			if enable {
				cmds = append(cmds, fmt.Sprintf("netsh advfirewall firewall add rule name=%s dir=in action=block protocol=TCP localport=%d", rule, p))
			} else {
				cmds = append(cmds, fmt.Sprintf("netsh advfirewall firewall delete rule name=%s", rule))
			}
		} else if enable {
			cmds = append(cmds, fmt.Sprintf("iptables -I INPUT 1 -p tcp --dport %d -j DROP", p))
		} else {
			cmds = append(cmds, fmt.Sprintf("iptables -D INPUT -p tcp --dport %d -j DROP", p))
		}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, Enabled: enable, Commands: cmds}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyDarkNodeLocked(cleanPorts, cmds, enable)
}

func (s *EndpointShield) applyDarkNodeLocked(ports []int, cmds []string, enable bool) ActionResult {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, p := range ports {
		rule := fmt.Sprintf("NetPulse_DarkNode_In_%d", p)
		res := s.execDarkNodeRule(ctx, rule, p, enable)
		if res.Err != nil || res.Code != 0 {
			return ActionResult{Success: false, Commands: cmds, Error: firstErrText(res)}
		}
	}
	if enable {
		raw, _ := json.Marshal(map[string]any{"enabled": true, "ports": ports, "updated_at": time.Now().Unix()})
		_ = core.AtomicWriteFile(s.darkNodeSnapPath(), raw)
		if !s.ProbeConnectivity() {
			for _, p := range ports {
				_ = s.execDarkNodeRule(ctx, fmt.Sprintf("NetPulse_DarkNode_In_%d", p), p, false)
			}
			_ = os.Remove(s.darkNodeSnapPath())
			return ActionResult{Success: false, RolledBack: true, Commands: cmds, Error: "Connectivity probe failed; DarkNode Zero NetLoss rollback executed."}
		}
	} else {
		_ = os.Remove(s.darkNodeSnapPath())
	}
	return ActionResult{Success: true, Enabled: enable, Commands: cmds}
}

func (s *EndpointShield) execDarkNodeRule(ctx context.Context, rule string, port int, enable bool) CmdResult {
	if s.OSName == "windows" {
		if enable {
			return s.Runner(ctx, "netsh", "advfirewall", "firewall", "add", "rule", "name="+rule, "dir=in", "action=block", "protocol=TCP", "localport="+strconv.Itoa(port))
		}
		return s.Runner(ctx, "netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule)
	}
	if enable {
		return s.Runner(ctx, "iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "DROP")
	}
	return s.Runner(ctx, "iptables", "-D", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "DROP")
}

// RunDefenseAudit collects AV, hosts file, Root CA store, DarkNode, and self-integrity telemetry.
func (s *EndpointShield) RunDefenseAudit() DefenseAuditReport {
	dn := map[string]any{"enabled": false, "ports": []int{}}
	if raw, err := os.ReadFile(s.darkNodeSnapPath()); err == nil {
		_ = json.Unmarshal(raw, &dn)
	}
	return DefenseAuditReport{
		AV:            s.InspectAVPosture(),
		Hosts:         s.InspectHostsFile(),
		RootCAs:       InspectRootCAs(),
		DarkNode:      dn,
		SelfIntegrity: VerifySelfBinaryIntegrity(s.StateDir, ""),
	}
}
