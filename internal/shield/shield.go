package shield

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"netpulse/internal/core"
)

const (
	internetSettingsSubkey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	runSubkey              = `Software\Microsoft\Windows\CurrentVersion\Run`
	autostartValueName     = "NetPulse"
)

// CmdResult holds decoded OS command output.
type CmdResult struct {
	Code   int
	Stdout string
	Stderr string
	Err    error
}

// CmdRunner runs OS subprocesses cleanly, replaceable in unit tests.
type CmdRunner func(ctx context.Context, name string, args ...string) CmdResult

// FirewallRule represents a persisted reversible firewall rule entry.
type FirewallRule struct {
	IP        string `json:"ip"`
	RuleName  string `json:"rule_name"`
	Reason    string `json:"reason"`
	CreatedAt int64  `json:"created_at"`
}

// ActionResult is the uniform JSON-serializable outcome for Zero NetLoss operations.
type ActionResult struct {
	Success       bool     `json:"success"`
	Simulated     bool     `json:"simulated,omitempty"`
	Protected     bool     `json:"protected,omitempty"`
	Blocked       bool     `json:"blocked,omitempty"`
	RolledBack    bool     `json:"rolled_back,omitempty"`
	AlreadyAbsent bool     `json:"already_absent,omitempty"`
	Enabled       bool     `json:"enabled,omitempty"`
	AlreadyElev   bool     `json:"already_elevated,omitempty"`
	UACNeeded     bool     `json:"uac_needed,omitempty"`
	IP            string   `json:"ip,omitempty"`
	RuleName      string   `json:"rule_name,omitempty"`
	Interface     string   `json:"interface,omitempty"`
	Command       string   `json:"command,omitempty"`
	Commands      []string `json:"commands,omitempty"`
	Error         string   `json:"error,omitempty"`
	Warning       string   `json:"warning,omitempty"`
}

// EndpointShield governs read-only auditing and Zero NetLoss reversible OS protections.
type EndpointShield struct {
	StateDir          string
	OSName            string
	ProbeTargets      []string
	Runner            CmdRunner
	Bridge            OSBridge
	ListSockets       func() ([]SocketEntry, error)
	HasBinary         func(string) bool
	ProbeConnectivity func() bool
	ProbeLocalDNS     func(ip string, port int) bool
	ActiveUpIfaces    func() []string
	mu                sync.Mutex
}

// NewEndpointShield constructs a live EndpointShield rooted at stateDir.
func NewEndpointShield(stateDir string) *EndpointShield {
	probes := []string{"1.1.1.1:443", "8.8.8.8:443"}
	return &EndpointShield{
		StateDir:     stateDir,
		OSName:       runtime.GOOS,
		ProbeTargets: probes,
		Runner:       defaultCmdRunner,
		Bridge:       NewDefaultOSBridge(),
		ListSockets:  ListLiveSockets,
		HasBinary:    func(n string) bool { _, err := exec.LookPath(n); return err == nil },
		ProbeConnectivity: func() bool {
			for _, ep := range probes {
				if c, err := net.DialTimeout("tcp", ep, 2500*time.Millisecond); err == nil {
					_ = c.Close()
					return true
				}
			}
			return false
		},
		ProbeLocalDNS:  probeUDP53,
		ActiveUpIfaces: defaultActiveIfaces,
	}
}

func defaultCmdRunner(ctx context.Context, name string, args ...string) CmdResult {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr strings.Builder
	outBytes, err := cmd.Output()
	stdout.WriteString(DecodeConsoleBytes(outBytes))
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			stderr.WriteString(DecodeConsoleBytes(ee.Stderr))
			return CmdResult{Code: ee.ExitCode(), Stdout: stdout.String(), Stderr: stderr.String()}
		}
		return CmdResult{Code: -1, Stdout: stdout.String(), Err: err}
	}
	return CmdResult{Code: 0, Stdout: stdout.String()}
}

func defaultActiveIfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var names []string
	for _, ifc := range ifaces {
		low := strings.ToLower(ifc.Name)
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || strings.Contains(low, "loopback") || low == "lo" {
			continue
		}
		names = append(names, ifc.Name)
	}
	sort.Strings(names)
	return names
}

func probeUDP53(dnsIP string, port int) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(dnsIP))
	if err != nil {
		return false
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(addr.String(), fmt.Sprintf("%d", port)), 1500*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	q := core.BuildDNSQuery(0x7707, "cloudflare.com", core.DNSTypeA)
	if _, err := conn.Write(q); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	return err == nil && n >= 12 && buf[0] == 0x77 && buf[1] == 0x07
}

func (s *EndpointShield) rulesPath() string { return filepath.Join(s.StateDir, "firewall_rules.json") }
func (s *EndpointShield) dnsSnapshotPath() string {
	return filepath.Join(s.StateDir, "dns_snapshot.json")
}
func (s *EndpointShield) pacSnapshotPath() string {
	return filepath.Join(s.StateDir, "pac_proxy_snapshot.json")
}
func (s *EndpointShield) optSnapshotPath() string {
	return filepath.Join(s.StateDir, "net_opt_snapshot.json")
}
func (s *EndpointShield) gatewayPinPath() string {
	return filepath.Join(s.StateDir, "gateway_arp_pin.json")
}

type gatewayPinEntry struct {
	GatewayIP string `json:"gateway_ip"`
	SSID      string `json:"ssid,omitempty"`
	MAC       string `json:"mac"`
	PinnedAt  int64  `json:"pinned_at"`
}

func (s *EndpointShield) loadRules() []FirewallRule {
	raw, err := os.ReadFile(s.rulesPath())
	if err != nil {
		return nil
	}
	var rules []FirewallRule
	if json.Unmarshal(raw, &rules) != nil {
		return nil
	}
	return rules
}

func (s *EndpointShield) saveRules(rules []FirewallRule) error {
	raw, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	return core.AtomicWriteFile(s.rulesPath(), raw)
}

type socketAuditSummary struct {
	estCount       int
	wcCount        int
	wcNonSysCount  int
	wcSummary      string
	tempProcs      []SocketEntry
	colHits        []SocketEntry
	sample         []SocketEntry
	wildcardSample []SocketEntry
}

func recordTempAuditProc(out *socketAuditSummary, seen map[uint32]bool, sk SocketEntry, checkLoopback bool) {
	if !sk.IsTempExe || sk.PID == 0 || seen[sk.PID] {
		return
	}
	if checkLoopback {
		canon := core.CanonicalIPStr(sk.RemoteIP)
		if addr, err := netip.ParseAddr(canon); err == nil && addr.IsLoopback() {
			return
		}
	}
	seen[sk.PID] = true
	out.tempProcs = append(out.tempProcs, sk)
}

func analyzeSocketsAudit(sockets []SocketEntry, collectiveBadIPs map[string]struct{}) socketAuditSummary {
	out := socketAuditSummary{
		tempProcs: []SocketEntry{}, colHits: []SocketEntry{}, sample: []SocketEntry{}, wildcardSample: []SocketEntry{},
	}
	var wildcards []SocketEntry
	seenTemp := map[uint32]bool{}
	for _, sk := range sockets {
		if sk.State == "LISTEN" && (sk.LocalIP == "0.0.0.0" || sk.LocalIP == "::") {
			out.wcCount++
			wildcards = append(wildcards, sk)
			recordTempAuditProc(&out, seenTemp, sk, false)
			continue
		}
		if sk.State == "ESTABLISHED" {
			out.estCount++
			if len(out.sample) < 30 && sk.RemoteIP != "" {
				out.sample = append(out.sample, sk)
			}
			if _, bad := collectiveBadIPs[core.CanonicalIPStr(sk.RemoteIP)]; bad && len(out.colHits) < 15 {
				out.colHits = append(out.colHits, sk)
			}
			recordTempAuditProc(&out, seenTemp, sk, true)
		}
	}
	wcSample, nonSys, summary := SummarizeWildcardListeners(wildcards, 20)
	if wcSample != nil {
		out.wildcardSample = wcSample
	}
	out.wcNonSysCount, out.wcSummary = nonSys, summary
	annotateSocketSignatures(out.tempProcs, out.sample, out.wildcardSample)
	return out
}

func annotateSocketSignatures(groups ...[]SocketEntry) {
	checked := 0
	for _, grp := range groups {
		for i := range grp {
			p := strings.TrimSpace(grp[i].ExePath)
			if p == "" || (!grp[i].IsTempExe && checked >= 18) {
				continue
			}
			_, st := verifyCachedAuthenticode(p)
			grp[i].SignedStatus = st
			checked++
		}
	}
}

func scoreSocketFindings(sa socketAuditSummary) (int, []AuditFinding) {
	var risk int
	var findings []AuditFinding
	if len(sa.colHits) > 0 {
		risk += min(60, 45*len(sa.colHits))
		findings = append(findings, AuditFinding{Severity: "HIGH", Type: "collective_malicious_ip_connection", Detail: fmt.Sprintf("%d active connection(s) to flagged malicious IPs.", len(sa.colHits))})
	}
	if len(sa.tempProcs) > 0 {
		risk += min(60, 30*len(sa.tempProcs))
		findings = append(findings, AuditFinding{Severity: "HIGH", Type: "temp_process_beaconing", Detail: fmt.Sprintf("%d process(es) in temp folders hold active sockets or listeners.", len(sa.tempProcs))})
	}
	if sa.wcCount >= 10 || sa.wcNonSysCount >= 3 {
		risk += 15
		detail := fmt.Sprintf("%d system wildcard listeners on 0.0.0.0/:: (%s)", sa.wcCount, sa.wcSummary)
		if sa.wcNonSysCount > 0 {
			detail = fmt.Sprintf("%d wildcard listeners on 0.0.0.0/:: (%d non-system: %s)", sa.wcCount, sa.wcNonSysCount, sa.wcSummary)
		}
		findings = append(findings, AuditFinding{Severity: "MEDIUM", Type: "exposed_wildcard_ports", Detail: detail})
	}
	return risk, findings
}

// RunAudit executes read-only socket, ARP, firewall, and Wi-Fi audits without altering OS state.
func (s *EndpointShield) RunAudit(collectiveBadIPs map[string]struct{}) AuditReport {
	findings := []AuditFinding{}
	sockets, err := s.ListSockets()
	if err != nil {
		findings = append(findings, AuditFinding{Severity: "LOW", Type: "telemetry_limited", Detail: err.Error()})
	}
	sa := analyzeSocketsAudit(sockets, collectiveBadIPs)
	sRisk, sFindings := scoreSocketFindings(sa)
	fw, wifi, arp, pRisk, pFindings := s.collectPerimeterFindings()
	risk := min(100, sRisk+pRisk)
	findings = append(append(findings, sFindings...), pFindings...)
	lvl := "LOW"
	if risk >= 50 {
		lvl = "HIGH"
	} else if risk >= 20 {
		lvl = "ELEVATED"
	}
	s.mu.Lock()
	blocks := len(s.loadRules())
	s.mu.Unlock()
	return AuditReport{
		ThreatLevel: lvl, RiskScore: risk, EstablishedConns: sa.estCount, WildcardListeners: sa.wcCount,
		TempProcesses: sa.tempProcs, CollectiveIPHits: sa.colHits, ActiveSockets: sa.sample, WildcardSample: sa.wildcardSample,
		ARP: arp, Firewall: fw, WiFi: wifi, TCPStack: s.InspectTCPStack(), ActiveFirewallBlocks: blocks, Findings: findings,
	}
}

func (s *EndpointShield) collectPerimeterFindings() (FirewallProfilesState, WiFiPostureState, ARPRadarResult, int, []AuditFinding) {
	fw, wifi := s.InspectHostPerimeter()
	var findings []AuditFinding
	var risk int
	if len(fw.DisabledProfiles) > 0 {
		risk += 20
		findings = append(findings, AuditFinding{Severity: "MEDIUM", Type: "os_firewall_profile_disabled", Detail: "Disabled firewall profile(s): " + strings.Join(fw.DisabledProfiles, ", ")})
	}
	if wifi.WeakDetected && wifi.Primary != nil {
		risk += 35
		findings = append(findings, AuditFinding{Severity: "HIGH", Type: "weak_wifi_encryption", Detail: wifi.Primary.WeakReason})
	}
	ssid := ""
	if wifi.Connected && wifi.Primary != nil {
		ssid = wifi.Primary.SSID
	}
	arp := s.auditARPWithSSID(ssid)
	if len(arp.Anomalies) > 0 {
		risk += 45
		findings = append(findings, AuditFinding{Severity: "HIGH", Type: "arp_spoofing_anomaly", Detail: arp.Anomalies[0]})
	}
	return fw, wifi, arp, risk, findings
}

// InspectTCPStack inspects Windows, Linux & macOS TCP/UDP stack + NIC offload + ECN/L4S readiness (read-only).
func (s *EndpointShield) InspectTCPStack() TCPStackPosture {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	switch s.OSName {
	case "windows":
		g := s.Runner(ctx, "netsh", "int", "tcp", "show", "global")
		sup := s.Runner(ctx, "netsh", "int", "tcp", "show", "supplemental")
		st := ParseWindowsTCPStack(g.Stdout, sup.Stdout)
		if udp := s.Runner(ctx, "netsh", "int", "udp", "show", "global"); udp.Err == nil && udp.Stdout != "" {
			ParseWindowsUDPGlobal(udp.Stdout, &st)
		}
		return st
	case "linux":
		out := s.Runner(ctx, "sysctl", "net.ipv4.tcp_ecn", "net.ipv4.tcp_congestion_control", "net.core.default_qdisc")
		st := ParseLinuxTCPStack(out.Stdout)
		if ifcs := s.ActiveUpIfaces(); len(ifcs) > 0 && s.HasBinary("ethtool") {
			if et := s.Runner(ctx, "ethtool", "-k", ifcs[0]); et.Err == nil && et.Stdout != "" {
				ParseLinuxEthtoolOffload(et.Stdout, &st)
			}
		}
		return st
	case "darwin":
		out := s.Runner(ctx, "sysctl", "net.inet.tcp.ecn_initiate_out", "net.inet.tcp.l4s", "net.inet.tcp.accurate_ecn")
		return ParseDarwinTCPStack(out.Stdout)
	default:
		return TCPStackPosture{}
	}
}

func (s *EndpointShield) defaultGatewayIP() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.OSName == "windows" {
		return ParseDefaultGatewayOutput(s.OSName, s.Runner(ctx, "route", "print", "0.0.0.0").Stdout)
	}
	if s.OSName == "darwin" {
		return ParseDefaultGatewayOutput(s.OSName, s.Runner(ctx, "route", "-n", "get", "default").Stdout)
	}
	return ParseDefaultGatewayOutput(s.OSName, s.Runner(ctx, "ip", "route", "show", "default").Stdout)
}

func findNeighborMAC(neighbors []ARPNeighbor, ip string) string {
	for _, nb := range neighbors {
		if nb.IP == ip {
			return nb.MAC
		}
	}
	return ""
}

func (s *EndpointShield) reconcileGatewayPin(arp *ARPRadarResult, gwIP, wifiSSID string) {
	if gwIP == "" {
		arp.GatewayPinStatus = "UNOBSERVED"
		return
	}
	arp.GatewayIP = gwIP
	gwMAC := findNeighborMAC(arp.Neighbors, gwIP)
	if gwMAC == "" {
		arp.GatewayPinStatus = "UNOBSERVED"
		return
	}
	arp.GatewayMAC = gwMAC
	key := gwIP
	if strings.TrimSpace(wifiSSID) != "" {
		key += "|ssid:" + strings.TrimSpace(wifiSSID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	pins := map[string]gatewayPinEntry{}
	if raw, err := os.ReadFile(s.gatewayPinPath()); err == nil {
		_ = json.Unmarshal(raw, &pins)
	}
	if prev, ok := pins[key]; ok {
		arp.PinnedGatewayMAC = prev.MAC
		if prev.MAC == gwMAC {
			arp.GatewayPinStatus = "MATCH"
			return
		}
		arp.GatewayPinStatus, arp.SpoofingSuspected = "MISMATCH", true
		arp.Anomalies = append(arp.Anomalies, fmt.Sprintf("Gateway %s MAC mismatch: pinned %s != observed %s", gwIP, prev.MAC, gwMAC))
		return
	}
	if arp.SpoofingSuspected {
		arp.GatewayPinStatus = "MISMATCH"
		return
	}
	pins[key] = gatewayPinEntry{GatewayIP: gwIP, SSID: strings.TrimSpace(wifiSSID), MAC: gwMAC, PinnedAt: time.Now().Unix()}
	if raw, err := json.MarshalIndent(pins, "", "  "); err == nil {
		_ = core.AtomicWriteFile(s.gatewayPinPath(), raw)
	}
	arp.PinnedGatewayMAC, arp.GatewayPinStatus = gwMAC, "PINNED_NEW"
}

// ResetGatewayPin clears the trusted gateway MAC baseline and re-pins active LAN gateway cleanly.
func (s *EndpointShield) ResetGatewayPin(execute bool) ActionResult {
	if !execute {
		return ActionResult{Success: true, Simulated: true, Command: "clear gateway_arp_pin.json"}
	}
	s.mu.Lock()
	err := os.Remove(s.gatewayPinPath())
	s.mu.Unlock()
	absent := os.IsNotExist(err)
	if err != nil && !absent {
		return ActionResult{Success: false, Error: err.Error()}
	}
	_, wifi := s.InspectHostPerimeter()
	ssid := ""
	if wifi.Connected && wifi.Primary != nil {
		ssid = wifi.Primary.SSID
	}
	arp := s.auditARPWithSSID(ssid)
	return ActionResult{
		Success: true, AlreadyAbsent: absent,
		IP: arp.GatewayIP, Command: arp.PinnedGatewayMAC,
		Warning: arp.GatewayPinStatus,
	}
}

func (s *EndpointShield) auditARPWithSSID(wifiSSID string) ARPRadarResult {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var res CmdResult
	if s.OSName == "windows" {
		res = s.Runner(ctx, "arp", "-a")
	} else {
		res = s.runUnixARP(ctx)
	}
	if res.Err != nil && strings.TrimSpace(res.Stdout) == "" {
		return ARPRadarResult{Neighbors: []ARPNeighbor{}, Anomalies: []string{}, Error: res.Err.Error()}
	}
	arp := ParseARPOutput(res.Stdout)
	s.reconcileGatewayPin(&arp, s.defaultGatewayIP(), wifiSSID)
	return arp
}

// AuditARPTable inspects `arp -a` safely and verifies persistent Zero-Trust Gateway MAC pinning.
func (s *EndpointShield) AuditARPTable() ARPRadarResult {
	return s.auditARPWithSSID("")
}

// InspectHostPerimeter reads OS firewall profiles and Wi-Fi link security.
func (s *EndpointShield) InspectHostPerimeter() (FirewallProfilesState, WiFiPostureState) {
	var fw FirewallProfilesState
	var wifi WiFiPostureState
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if s.OSName == "windows" {
		if r := s.Runner(ctx, "netsh", "advfirewall", "show", "allprofiles", "state"); r.Err == nil {
			fw = ParseWindowsFirewallProfiles(r.Stdout)
		} else {
			fw.Error = r.Err.Error()
		}
		if r := s.Runner(ctx, "netsh", "wlan", "show", "interfaces"); r.Err == nil {
			wifi = ParseWindowsWLANState(r.Stdout)
			if wifi.Available {
				if drv := s.Runner(ctx, "netsh", "wlan", "show", "drivers"); drv.Err == nil {
					wifi.DriverCaps = ParseWindowsWLANDrivers(drv.Stdout)
				}
			}
		} else {
			wifi.Error = r.Err.Error()
		}
		return fw, wifi
	}
	return s.inspectUnixPerimeter(ctx)
}

func (s *EndpointShield) firewallBackend() string {
	if s.OSName == "windows" {
		return "netsh"
	}
	if s.HasBinary("nft") {
		return "nft"
	}
	return "iptables"
}

func (s *EndpointShield) firewallCmd(ruleName, ipStr string, delete bool) (string, []string) {
	switch s.firewallBackend() {
	case "netsh":
		if delete {
			return "netsh", []string{"advfirewall", "firewall", "delete", "rule", "name=" + ruleName}
		}
		return "netsh", []string{"advfirewall", "firewall", "add", "rule", "name=" + ruleName, "dir=out", "action=block", "remoteip=" + ipStr}
	case "nft":
		op, set := "add", "blocked_v4"
		if delete {
			op = "delete"
		}
		if strings.Contains(ipStr, ":") {
			set = "blocked_v6"
		}
		return "nft", []string{op, "element", "inet", "ipvn7", set, "{", ipStr, "}"}
	default:
		bin, flag := "iptables", "-I"
		if strings.Contains(ipStr, ":") {
			bin = "ip6tables"
		}
		if delete {
			flag = "-D"
		}
		return bin, []string{flag, "OUTPUT", "-d", ipStr, "-j", "DROP", "-m", "comment", "--comment", ruleName}
	}
}

func parseFirewallAddr(raw string, probes []string) (netip.Addr, string, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" || strings.Contains(clean, "%") {
		return netip.Addr{}, "Invalid or scoped IP address: " + raw, false
	}
	addr, err := netip.ParseAddr(clean)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, "Invalid or scoped IP address: " + raw, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	probeSet := map[string]struct{}{}
	for _, ep := range probes {
		if h, _, herr := net.SplitHostPort(ep); herr == nil {
			probeSet[h] = struct{}{}
		}
	}
	if guard := core.IsProtectedFirewallIP(addr, probeSet); guard != "" {
		return addr, guard, true
	}
	return addr, "", false
}

// BlockIP adds an OS firewall block for a public malicious IP under Zero NetLoss.
func (s *EndpointShield) BlockIP(ip, reason string, execute bool) ActionResult {
	addr, errMsg, isProtected := parseFirewallAddr(ip, s.ProbeTargets)
	if errMsg != "" {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		return ActionResult{Success: false, Protected: isProtected, IP: ipStr, Error: errMsg}
	}
	ruleName := "IPvN7_Block_" + strings.ReplaceAll(addr.String(), ":", "_")
	bin, args := s.firewallCmd(ruleName, addr.String(), false)
	cmdStr := bin + " " + strings.Join(args, " ")
	if !execute {
		return ActionResult{Success: true, Simulated: true, IP: addr.String(), RuleName: ruleName, Command: cmdStr}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res := s.Runner(ctx, bin, args...)
	if res.Err != nil || res.Code != 0 {
		return ActionResult{Success: false, IP: addr.String(), Error: firstErrText(res)}
	}
	rules := s.loadRules()
	filtered := make([]FirewallRule, 0, len(rules)+1)
	for _, r := range rules {
		if r.IP != addr.String() {
			filtered = append(filtered, r)
		}
	}
	filtered = append(filtered, FirewallRule{IP: addr.String(), RuleName: ruleName, Reason: reason, CreatedAt: time.Now().Unix()})
	_ = s.saveRules(filtered)

	if !s.ProbeConnectivity() {
		rb := s.unblockLocked(addr, ruleName)
		return ActionResult{
			Success: false, Blocked: !rb.Success, RolledBack: rb.Success, IP: addr.String(),
			Error: "Connectivity check failed after firewall rule; Zero NetLoss rollback executed.",
		}
	}
	return ActionResult{Success: true, Blocked: true, IP: addr.String(), RuleName: ruleName}
}

// UnblockIP removes a previously created NetPulse firewall block rule.
func (s *EndpointShield) UnblockIP(ip string, execute bool) ActionResult {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ActionResult{Success: false, Error: "Invalid IP address: " + ip}
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	ruleName := "IPvN7_Block_" + strings.ReplaceAll(addr.String(), ":", "_")
	bin, args := s.firewallCmd(ruleName, addr.String(), true)
	if !execute {
		return ActionResult{Success: true, Simulated: true, IP: addr.String(), RuleName: ruleName, Command: bin + " " + strings.Join(args, " ")}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unblockLocked(addr, ruleName)
}

func (s *EndpointShield) unblockLocked(addr netip.Addr, ruleName string) ActionResult {
	bin, args := s.firewallCmd(ruleName, addr.String(), true)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res := s.Runner(ctx, bin, args...)
	combined := StripAccentsFold(res.Stderr + " " + res.Stdout)
	absent := res.Code != 0 && (strings.Contains(combined, "no rules match") || strings.Contains(combined, "ninguna regla") || strings.Contains(combined, "does a matching rule exist") || strings.Contains(combined, "does not exist"))
	ok := res.Err == nil && (res.Code == 0 || absent)
	if ok {
		var kept []FirewallRule
		for _, r := range s.loadRules() {
			if r.IP != addr.String() {
				kept = append(kept, r)
			}
		}
		_ = s.saveRules(kept)
	}
	return ActionResult{Success: ok, AlreadyAbsent: absent, IP: addr.String(), RuleName: ruleName, Error: func() string {
		if ok {
			return ""
		}
		return firstErrText(res)
	}()}
}

func sanitizeIface(name string) string {
	t := strings.TrimSpace(name)
	if t == "" || strings.HasPrefix(t, "-") || strings.ContainsAny(t, "\"=\r\n\t") {
		return ""
	}
	return t
}

// GetSystemDNSState inspects dual-stack IPv4+IPv6 DNS configuration on active adapters.
func (s *EndpointShield) GetSystemDNSState() map[string]DNSInterfaceState {
	out := map[string]DNSInterfaceState{}
	if s.OSName == "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		v4 := ParseWindowsDNSOutput(s.Runner(ctx, "netsh", "interface", "ip", "show", "dnsservers").Stdout)
		v6 := ParseWindowsDNSOutput(s.Runner(ctx, "netsh", "interface", "ipv6", "show", "dnsservers").Stdout)
		for name, st4 := range v4 {
			st6 := v6[name]
			merged := append(append([]string(nil), st4.Servers...), st6.Servers...)
			mode := st4.Mode
			if mode == "unknown" && st6.Mode != "" {
				mode = st6.Mode
			}
			out[name] = DNSInterfaceState{
				Mode: mode, Servers: merged, IPv4Mode: st4.Mode, IPv4Servers: st4.Servers,
				IPv6Mode: st6.Mode, IPv6Servers: st6.Servers,
			}
		}
	}
	return out
}

// DNSEncryptionReadiness captures OS encrypted DNS capability (Windows AutoDoH/DNR RFC 9463).
type DNSEncryptionReadiness struct {
	Platform          string                          `json:"platform"`
	WindowsAutoDoH    *uint32                         `json:"windows_auto_doh"`
	WindowsEnableDNR  *uint32                         `json:"windows_enable_dnr"`
	WindowsGlobalDoH  string                          `json:"windows_global_doh,omitempty"`
	WindowsGlobalDDR  string                          `json:"windows_global_ddr,omitempty"`
	DNRStatus         string                          `json:"dnr_status,omitempty"`
	EncryptionCount   int                             `json:"windows_encryption_count"`
	Profiles          map[string]DNSEncryptionProfile `json:"windows_encryption_profiles"`
	ActiveDNSServers  []string                        `json:"active_dns_servers"`
	ActiveDNSEncryptd bool                            `json:"active_dns_encrypted"`
}

func isDNROnVal(v string) bool {
	s := StripAccentsFold(v)
	return s == "enabled" || s == "yes" || s == "si" || s == "true" || s == "1" || s == "habilitado" || s == "activado"
}

func (s *EndpointShield) inspectUnixDNSReadiness(ctx context.Context, rep *DNSEncryptionReadiness) {
	if s.OSName == "darwin" {
		srvs, st := ParseDarwinScutilDNS(s.Runner(ctx, "scutil", "--dns").Stdout)
		rep.ActiveDNSServers, rep.DNRStatus = srvs, st
		return
	}
	resOut := ""
	if s.HasBinary("resolvectl") {
		resOut = s.Runner(ctx, "resolvectl", "status").Stdout
	}
	rcBytes, _ := os.ReadFile("/etc/resolv.conf")
	srvs, st, enc := ParseLinuxResolvectlStatus(resOut, string(rcBytes))
	rep.ActiveDNSServers, rep.DNRStatus, rep.ActiveDNSEncryptd = srvs, st, enc
}

// InspectEncryptedDNSReadiness reads AutoDoH/DNR registry settings and cross-OS DNS encryption readiness.
func (s *EndpointShield) InspectEncryptedDNSReadiness() DNSEncryptionReadiness {
	dnsState := s.GetSystemDNSState()
	rep := DNSEncryptionReadiness{Platform: s.OSName, Profiles: map[string]DNSEncryptionProfile{}, DNRStatus: "GUARD_LOCAL"}
	seen := map[string]bool{}
	for _, ifc := range s.ActiveUpIfaces() {
		for _, srv := range dnsState[ifc].Servers {
			if srv != "" && !seen[srv] {
				seen[srv] = true
				rep.ActiveDNSServers = append(rep.ActiveDNSServers, srv)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if s.OSName != "windows" {
		s.inspectUnixDNSReadiness(ctx, &rep)
		return rep
	}
	s.evaluateWindowsDNSReadiness(ctx, &rep)
	return rep
}

func (s *EndpointShield) evaluateWindowsDNSReadiness(ctx context.Context, rep *DNSEncryptionReadiness) {
	if v, ok, _ := s.Bridge.ReadRegDWORD(RegHKLM, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`, "EnableAutoDoh"); ok {
		rep.WindowsAutoDoH = &v
	}
	if v, ok, _ := s.Bridge.ReadRegDWORD(RegHKLM, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`, "EnableDnr"); ok {
		rep.WindowsEnableDNR = &v
	}
	rep.Profiles = ParseWindowsDNSEncryption(s.Runner(ctx, "netsh", "dns", "show", "encryption").Stdout)
	rep.WindowsGlobalDoH, rep.WindowsGlobalDDR = ParseWindowsDNSGlobal(s.Runner(ctx, "netsh", "dns", "show", "global").Stdout)
	rep.EncryptionCount = len(rep.Profiles)
	autoMode := rep.WindowsAutoDoH != nil && (*rep.WindowsAutoDoH == 1 || *rep.WindowsAutoDoH == 2)
	allEnc := len(rep.ActiveDNSServers) > 0
	for _, srv := range rep.ActiveDNSServers {
		p, ok := rep.Profiles[srv]
		if !ok || (!p.AutoUpgrade && !(autoMode && (p.DoHTemplate != "" || p.DoTHost != ""))) {
			allEnc = false
			break
		}
	}
	rep.ActiveDNSEncryptd = allEnc
	dnrOn := (rep.WindowsEnableDNR != nil && *rep.WindowsEnableDNR >= 1) || isDNROnVal(rep.WindowsGlobalDDR)
	dohOn := (rep.WindowsAutoDoH != nil && *rep.WindowsAutoDoH == 2) || isDNROnVal(rep.WindowsGlobalDoH)
	switch {
	case dnrOn && dohOn:
		rep.DNRStatus = "DNR_AND_DOH_READY"
	case dohOn:
		rep.DNRStatus = "DOH_GLOBAL_ENABLED"
	case rep.WindowsAutoDoH != nil && *rep.WindowsAutoDoH == 1:
		rep.DNRStatus = "PASSIVE_AUTO"
	case allEnc:
		rep.DNRStatus = "PER_SERVER_ENCRYPTED"
	default:
		rep.DNRStatus = "UNCONFIGURED"
	}
}

// EnableSystemDNSGuard switches active interface DNS to local DNS Guard with snapshot + rollback.
func (s *EndpointShield) EnableSystemDNSGuard(iface, dnsIP string, dnsPort int, execute bool) ActionResult {
	addr, target, fam, bin, args, errMsg := s.resolveDNSGuardCommand(iface, dnsIP)
	if errMsg != "" {
		return ActionResult{Success: false, Error: errMsg}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, Interface: target, Command: bin + " " + strings.Join(args, " ")}
	}
	if addr.IsLoopback() && dnsPort > 0 && dnsPort != 53 {
		return ActionResult{Success: false, Error: fmt.Sprintf("Refusing OS DNS switch: DNS Guard on port %d, not 53 (Zero NetLoss).", dnsPort)}
	}
	if addr.IsLoopback() && dnsPort == 53 && !s.ProbeLocalDNS(addr.String(), 53) {
		return ActionResult{Success: false, Error: "Refusing OS DNS switch: no DNS responder on UDP/53 (Zero NetLoss)."}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveDNSSnapshotLocked(target, fam)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res := s.Runner(ctx, bin, args...)
	if res.Err != nil || res.Code != 0 {
		_ = os.Remove(s.dnsSnapshotPath())
		return ActionResult{Success: false, Interface: target, Error: firstErrText(res)}
	}
	if !s.ProbeConnectivity() {
		rb := s.restoreDNSLocked()
		return ActionResult{
			Success: false, RolledBack: rb.Success, Interface: target,
			Error: "Connectivity probe failed after OS DNS switch; automatic rollback executed.",
		}
	}
	return ActionResult{Success: true, Interface: target, Enabled: true}
}

func (s *EndpointShield) resolveDNSGuardCommand(iface, dnsIP string) (netip.Addr, string, string, string, []string, string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(dnsIP))
	if err != nil {
		return netip.Addr{}, "", "", "", nil, "Invalid DNS IP: " + dnsIP
	}
	target := sanitizeIface(iface)
	if target == "" {
		if up := s.ActiveUpIfaces(); len(up) > 0 {
			target = sanitizeIface(up[0])
		}
	}
	if target == "" {
		return netip.Addr{}, "", "", "", nil, "No active non-loopback interface detected."
	}
	fam := "ip"
	if addr.Is6() {
		fam = "ipv6"
	}
	bin, args := "resolvectl", []string{"dns", target, addr.String()}
	if s.OSName == "windows" {
		bin, args = "netsh", []string{"interface", fam, "set", "dnsservers", "name=" + target, "static", addr.String(), "primary"}
	}
	return addr, target, fam, bin, args, ""
}

func (s *EndpointShield) saveDNSSnapshotLocked(target, fam string) {
	if _, err := os.Stat(s.dnsSnapshotPath()); err == nil {
		return
	}
	prev := s.GetSystemDNSState()[target]
	snap := map[string]any{"interface": target, "previous": prev, "target_families": []string{fam}, "saved_at": time.Now().Unix()}
	raw, _ := json.MarshalIndent(snap, "", "  ")
	_ = core.AtomicWriteFile(s.dnsSnapshotPath(), raw)
}

// RestoreSystemDNS restores OS DNS configuration from dns_snapshot.json.
func (s *EndpointShield) RestoreSystemDNS(execute bool) ActionResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.dnsSnapshotPath())
	if err != nil {
		return ActionResult{Success: false, Error: "No DNS snapshot found to restore."}
	}
	var snap struct {
		Interface string            `json:"interface"`
		Previous  DNSInterfaceState `json:"previous"`
	}
	if json.Unmarshal(raw, &snap) != nil || sanitizeIface(snap.Interface) == "" {
		return ActionResult{Success: false, Error: "Corrupted DNS snapshot."}
	}
	cmdStr := "resolvectl revert " + snap.Interface
	if s.OSName == "windows" {
		cmdStr = fmt.Sprintf("netsh interface ip set dnsservers name=%s dhcp", snap.Interface)
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, Interface: snap.Interface, Commands: []string{cmdStr}}
	}
	return s.restoreDNSLocked()
}

func (s *EndpointShield) restoreDNSLocked() ActionResult {
	raw, err := os.ReadFile(s.dnsSnapshotPath())
	if err != nil {
		return ActionResult{Success: false, Error: "No DNS snapshot found."}
	}
	var snap struct {
		Interface string            `json:"interface"`
		Previous  DNSInterfaceState `json:"previous"`
	}
	if json.Unmarshal(raw, &snap) != nil || sanitizeIface(snap.Interface) == "" {
		return ActionResult{Success: false, Error: "Corrupted DNS snapshot."}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	var res CmdResult
	if s.OSName == "windows" {
		if snap.Previous.Mode == "static" && len(snap.Previous.IPv4Servers) > 0 {
			res = s.Runner(ctx, "netsh", "interface", "ip", "set", "dnsservers", "name="+snap.Interface, "static", snap.Previous.IPv4Servers[0], "primary")
		} else {
			res = s.Runner(ctx, "netsh", "interface", "ip", "set", "dnsservers", "name="+snap.Interface, "dhcp")
		}
	} else {
		res = s.Runner(ctx, "resolvectl", "revert", snap.Interface)
	}
	if res.Err != nil || res.Code != 0 {
		return ActionResult{Success: false, Error: firstErrText(res)}
	}
	_ = os.Remove(s.dnsSnapshotPath())
	return ActionResult{Success: true, Interface: snap.Interface}
}

func validateLoopbackPACURL(pacURL string) (string, error) {
	raw := strings.TrimSpace(pacURL)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", fmt.Errorf("invalid PAC URL scheme or credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return raw, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
		return raw, nil
	}
	return "", fmt.Errorf("Zero NetLoss refuses non-loopback AutoConfigURL")
}

// GetSystemPACState inspects HKCU WinINET AutoConfigURL cleanly.
func (s *EndpointShield) GetSystemPACState() (bool, string) {
	if s.OSName != "windows" {
		return false, ""
	}
	val, _, _ := s.Bridge.ReadRegString(RegHKCU, internetSettingsSubkey, "AutoConfigURL")
	if _, err := validateLoopbackPACURL(val); err == nil && strings.HasSuffix(strings.ToLower(val), "/proxy.pac") {
		return true, val
	}
	return false, val
}

// EnableSystemPACProxy points WinINET AutoConfigURL to local loopback /proxy.pac (with snapshot).
func (s *EndpointShield) EnableSystemPACProxy(pacURL string, execute bool) ActionResult {
	clean, err := validateLoopbackPACURL(pacURL)
	if err != nil {
		return ActionResult{Success: false, Error: err.Error()}
	}
	if s.OSName != "windows" {
		return ActionResult{Success: false, Error: "WinINET PAC proxy unsupported on " + s.OSName}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, Command: clean}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, statErr := os.Stat(s.pacSnapshotPath()); statErr != nil {
		prev, had, _ := s.Bridge.ReadRegString(RegHKCU, internetSettingsSubkey, "AutoConfigURL")
		raw, _ := json.MarshalIndent(map[string]any{"had_value": had, "autoconfig_url": prev}, "", "  ")
		_ = core.AtomicWriteFile(s.pacSnapshotPath(), raw)
	}
	if err := s.Bridge.WriteRegString(RegHKCU, internetSettingsSubkey, "AutoConfigURL", clean); err != nil {
		return ActionResult{Success: false, Error: err.Error()}
	}
	s.Bridge.RefreshWinINET()
	return ActionResult{Success: true, Enabled: true, Command: clean}
}

// RestoreSystemPACProxy restores WinINET AutoConfigURL from pac_proxy_snapshot.json.
func (s *EndpointShield) RestoreSystemPACProxy(execute bool) ActionResult {
	if s.OSName != "windows" {
		return ActionResult{Success: false, Error: "WinINET PAC restore unsupported on " + s.OSName}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.pacSnapshotPath())
	if err != nil {
		return ActionResult{Success: false, Error: "No PAC snapshot found to restore."}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true}
	}
	var snap struct {
		HadValue bool   `json:"had_value"`
		URL      string `json:"autoconfig_url"`
	}
	_ = json.Unmarshal(raw, &snap)
	if snap.HadValue && strings.TrimSpace(snap.URL) != "" {
		_ = s.Bridge.WriteRegString(RegHKCU, internetSettingsSubkey, "AutoConfigURL", snap.URL)
	} else {
		_ = s.Bridge.DeleteRegValue(RegHKCU, internetSettingsSubkey, "AutoConfigURL")
	}
	s.Bridge.RefreshWinINET()
	_ = os.Remove(s.pacSnapshotPath())
	return ActionResult{Success: true}
}

// SetAutostart manages HKCU Run autostart cleanly.
func (s *EndpointShield) SetAutostart(enabled bool, cmd string, execute bool) ActionResult {
	if s.OSName != "windows" {
		return ActionResult{Success: false, Error: "Windows autostart unsupported on " + s.OSName}
	}
	targetCmd := strings.TrimSpace(cmd)
	if targetCmd == "" {
		if exe, err := os.Executable(); err == nil {
			targetCmd = fmt.Sprintf("%q tray", exe)
		}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, Enabled: enabled, Command: targetCmd}
	}
	var err error
	if enabled {
		err = s.Bridge.WriteRegString(RegHKCU, runSubkey, autostartValueName, targetCmd)
	} else {
		err = s.Bridge.DeleteRegValue(RegHKCU, runSubkey, autostartValueName)
	}
	if err != nil {
		return ActionResult{Success: false, Error: err.Error()}
	}
	return ActionResult{Success: true, Enabled: enabled, Command: targetCmd}
}

// GetAutostartState reports whether NetPulse HKCU Run autostart is configured.
func (s *EndpointShield) GetAutostartState() (bool, string) {
	if s.OSName != "windows" {
		return false, ""
	}
	val, ok, err := s.Bridge.ReadRegString(RegHKCU, runSubkey, autostartValueName)
	if err != nil || !ok || strings.TrimSpace(val) == "" {
		return false, ""
	}
	return true, val
}

func runRollbackStep(tag string, res ActionResult, done, errs *[]string) {
	*done = append(*done, tag)
	if !res.Success && res.Error != "" {
		*errs = append(*errs, res.Error)
	}
}

// RollbackAll reverts PAC, OS DNS, TCP/QoS optimization snapshots and firewall rules.
func (s *EndpointShield) RollbackAll(execute bool) ActionResult {
	s.mu.Lock()
	rules := s.loadRules()
	s.mu.Unlock()
	hasPAC, _ := s.GetSystemPACState()
	_, pacErr := os.Stat(s.pacSnapshotPath())
	_, dnsErr := os.Stat(s.dnsSnapshotPath())
	_, optErr := os.Stat(s.optSnapshotPath())
	var pending []string
	if pacErr == nil || hasPAC {
		pending = append(pending, "restore_pac_proxy")
	}
	if dnsErr == nil {
		pending = append(pending, "restore_system_dns")
	}
	if optErr == nil {
		pending = append(pending, "rollback_network_optimizations")
	}
	for _, r := range rules {
		pending = append(pending, "unblock:"+r.IP)
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, Commands: pending}
	}
	var errs, done []string
	if pacErr == nil {
		runRollbackStep("restore_pac_proxy", s.RestoreSystemPACProxy(true), &done, &errs)
	}
	if dnsErr == nil {
		runRollbackStep("restore_system_dns", s.RestoreSystemDNS(true), &done, &errs)
	}
	if optErr == nil {
		runRollbackStep("rollback_network_optimizations", s.RollbackNetworkOptimizations(true), &done, &errs)
	}
	for _, r := range rules {
		runRollbackStep("unblock:"+r.IP, s.UnblockIP(r.IP, true), &done, &errs)
	}
	return ActionResult{Success: len(errs) == 0, RolledBack: len(done) > 0, Commands: done, Error: strings.Join(errs, "; ")}
}

// RequestUACAction launches allow-listed UAC elevated actions via Win32 ShellExecuteW.
func (s *EndpointShield) RequestUACAction(action string, execute bool) ActionResult {
	allowed := map[string]string{
		"dns_guard_enable":  "system-dns --enable --execute",
		"dns_guard_restore": "system-dns --restore --execute",
		"optimize_apply":    "optimize --execute",
		"optimize_rollback": "rollback --execute",
	}
	params, ok := allowed[action]
	if !ok {
		return ActionResult{Success: false, Error: "Unsupported UAC action: " + action}
	}
	if s.OSName != "windows" {
		return ActionResult{Success: false, Error: "UAC unsupported on " + s.OSName}
	}
	if s.Bridge.IsAdmin() {
		return ActionResult{Success: true, AlreadyElev: true}
	}
	exe, _ := os.Executable()
	if !execute {
		return ActionResult{Success: true, Simulated: true, UACNeeded: true, Command: exe + " " + params}
	}
	_, err := s.Bridge.LaunchElevated(exe, params, defaultSafeWorkDir(exe))
	if err != nil {
		return ActionResult{Success: false, Error: err.Error()}
	}
	return ActionResult{Success: true}
}

func firstErrText(r CmdResult) string {
	if s := strings.TrimSpace(r.Stderr); s != "" {
		return s
	}
	if s := strings.TrimSpace(r.Stdout); s != "" {
		return s
	}
	if r.Err != nil {
		return r.Err.Error()
	}
	return fmt.Sprintf("exit %d", r.Code)
}
