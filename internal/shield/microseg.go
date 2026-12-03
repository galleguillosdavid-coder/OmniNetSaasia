package shield

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/core"
)

// MicrosegRule persists one reversible process-egress or inbound virtual-patch rule.
type MicrosegRule struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // "program_egress" or "virtual_patch_in"
	RuleName  string `json:"rule_name"`
	ExePath   string `json:"exe_path,omitempty"`
	Process   string `json:"process,omitempty"`
	RemoteIP  string `json:"remote_ip,omitempty"`
	Port      int    `json:"port,omitempty"`
	Reason    string `json:"reason,omitempty"`
	OSCommand string `json:"os_command"`
	CreatedAt int64  `json:"created_at"`
}

// VirtualExposureCandidate describes a non-system wildcard listener evaluated for virtual patching.
type VirtualExposureCandidate struct {
	Port           int    `json:"port"`
	Proto          string `json:"proto"`
	Process        string `json:"process"`
	ExePath        string `json:"exe_path,omitempty"`
	IsTempExe      bool   `json:"is_temp_exe"`
	SignedStatus   string `json:"signed_status,omitempty"`
	Severity       string `json:"severity"`
	Patched        bool   `json:"patched"`
	Protected      bool   `json:"protected"`
	ProtectionNote string `json:"protection_note,omitempty"`
	SuggestedCmd   string `json:"suggested_cmd,omitempty"`
}

// ConvergenceAssessment requires >=2 independent telemetry signals before recommending autonomous containment.
type ConvergenceAssessment struct {
	ShouldIsolate  bool                       `json:"should_isolate"`
	SignalsCount   int                        `json:"signals_count"`
	Signals        []string                   `json:"signals"`
	TargetProcess  string                     `json:"target_process,omitempty"`
	TargetExePath  string                     `json:"target_exe_path,omitempty"`
	TargetRemoteIP string                     `json:"target_remote_ip,omitempty"`
	TargetPort     int                        `json:"target_port,omitempty"`
	ExposedPorts   []VirtualExposureCandidate `json:"exposed_ports"`
	Summary        string                     `json:"summary"`
}

var protectedMicrosegProcs = map[string]bool{
	"system": true, "idle": true, "registry": true, "svchost.exe": true, "lsass.exe": true,
	"services.exe": true, "csrss.exe": true, "smss.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "explorer.exe": true, "spoolsv.exe": true, "netpulse.exe": true,
	"netpulse": true, "systemd": true, "systemd-resolve": true, "init": true,
	"launchd": true, "mdnsresponder": true, "networkmanager": true,
}

// IsProtectedMicrosegBinary prevents BlastRadiusGuard self-lockout or OS kernel/service isolation.
func IsProtectedMicrosegBinary(exePath, proc string) (bool, string) {
	base := strings.ToLower(strings.TrimSpace(proc))
	if base == "" && strings.TrimSpace(exePath) != "" {
		base = strings.ToLower(filepath.Base(strings.TrimSpace(exePath)))
	}
	if base == "" {
		return true, "empty_process_target"
	}
	if IsSystemListenerProcess(base) || protectedMicrosegProcs[base] {
		return true, "critical_os_or_self_binary"
	}
	if clean := strings.TrimSpace(exePath); clean != "" {
		if selfExe, err := os.Executable(); err == nil && strings.EqualFold(filepath.Clean(selfExe), filepath.Clean(clean)) {
			return true, "self_netpulse_binary_protected"
		}
		if strings.ContainsAny(clean, "\"\r\n;|&<>`$") {
			return true, "unsafe_exe_path_characters"
		}
	}
	return false, ""
}

// EvaluateVirtualExposure ranks non-system wildcard listeners against active patches and BlastRadiusGuard.
func EvaluateVirtualExposure(osName string, wildcards []SocketEntry, activeRules []MicrosegRule) []VirtualExposureCandidate {
	patchedPorts := map[int]bool{}
	for _, r := range activeRules {
		if r.Kind == "virtual_patch_in" && r.Port > 0 {
			patchedPorts[r.Port] = true
		}
	}
	seen := map[string]bool{}
	out := make([]VirtualExposureCandidate, 0, len(wildcards))
	for _, sk := range wildcards {
		if IsSystemListenerProcess(sk.Process) || sk.LocalPort <= 0 {
			continue
		}
		key := fmt.Sprintf("%s|%d|%s", sk.Proto, sk.LocalPort, strings.ToLower(sk.Process))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, buildExposureCandidate(osName, sk, patchedPorts[sk.LocalPort]))
	}
	return out
}

func buildExposureCandidate(osName string, sk SocketEntry, patched bool) VirtualExposureCandidate {
	sev := "HIGH"
	if sk.IsTempExe && sk.SignedStatus != "SIGNED" {
		sev = "CRITICAL"
	} else if sk.SignedStatus == "SIGNED" {
		sev = "MEDIUM"
	}
	_, err := EvaluateBlastRadius([]int{sk.LocalPort})
	prot := err != nil
	note := ""
	if prot {
		note = err.Error()
	}
	cmd := vpatchPreviewCmd(osName, sk.LocalPort, fmt.Sprintf("NetPulse_VPatch_%d", sk.LocalPort), true)
	if prot {
		cmd = ""
	}
	return VirtualExposureCandidate{
		Port: sk.LocalPort, Proto: sk.Proto, Process: sk.Process, ExePath: sk.ExePath,
		IsTempExe: sk.IsTempExe, SignedStatus: sk.SignedStatus, Severity: sev,
		Patched: patched, Protected: prot, ProtectionNote: note, SuggestedCmd: cmd,
	}
}

// EvaluateMicrosegConvergence requires >=2 independent anomaly signals before recommending containment.
func EvaluateMicrosegConvergence(osName string, audit AuditReport, extraSignals []string, activeRules []MicrosegRule) ConvergenceAssessment {
	exposed := EvaluateVirtualExposure(osName, audit.WildcardSample, activeRules)
	signals, seen := []string{}, map[string]bool{}
	addSig := func(sig string) {
		if s := strings.TrimSpace(sig); s != "" && !seen[s] {
			seen[s] = true
			signals = append(signals, s)
		}
	}
	for _, es := range extraSignals {
		addSig(es)
	}
	var cand SocketEntry
	for _, sk := range audit.ActiveSockets {
		if sk.IsTempExe && sk.SignedStatus != "SIGNED" {
			addSig("UNSIGNED_TEMP_BINARY")
			if cand.Process == "" {
				cand = sk
			}
		}
	}
	if len(audit.CollectiveIPHits) > 0 {
		addSig("COLLECTIVE_IP_HIT")
	}
	for _, ex := range exposed {
		if ex.Severity == "CRITICAL" && !ex.Patched {
			addSig("CRITICAL_WILDCARD_EXPOSURE")
			break
		}
	}
	isolate := len(signals) >= 2 && cand.Process != ""
	summary := fmt.Sprintf("%d señal(es) convergente(s) sin umbral crítico de aislamiento.", len(signals))
	if isolate {
		summary = fmt.Sprintf("Convergencia multi-señal (%d): %s candidato a cuarentena reversible.", len(signals), cand.Process)
	}
	return ConvergenceAssessment{
		ShouldIsolate: isolate, SignalsCount: len(signals), Signals: signals,
		TargetProcess: cand.Process, TargetExePath: cand.ExePath,
		TargetRemoteIP: cand.RemoteIP, TargetPort: cand.RemotePort,
		ExposedPorts: exposed, Summary: summary,
	}
}

func (s *EndpointShield) microsegPath() string {
	return filepath.Join(s.StateDir, "microseg_rules.json")
}

// LoadMicrosegRules returns persisted reversible process-egress and virtual-patch rules.
func (s *EndpointShield) LoadMicrosegRules() []MicrosegRule {
	raw, err := os.ReadFile(s.microsegPath())
	if err != nil {
		return []MicrosegRule{}
	}
	var rules []MicrosegRule
	if json.Unmarshal(raw, &rules) != nil || rules == nil {
		return []MicrosegRule{}
	}
	return rules
}

func (s *EndpointShield) saveMicrosegRulesLocked(rules []MicrosegRule) error {
	raw, _ := json.MarshalIndent(rules, "", "  ")
	return core.AtomicWriteFile(s.microsegPath(), raw)
}

func quarantineRuleID(kind, target string) (string, string) {
	sum := sha256.Sum256([]byte(kind + "|" + strings.ToLower(target)))
	tag := hex.EncodeToString(sum[:4])
	if kind == "virtual_patch_in" {
		return "vp-" + tag, "NetPulse_VPatch_" + target
	}
	return "ms-" + tag, "NetPulse_Quar_" + tag
}

func vpatchPreviewCmd(osName string, port int, rule string, enable bool) string {
	if osName == "windows" {
		if enable {
			return fmt.Sprintf("netsh advfirewall firewall add rule name=%s dir=in action=block protocol=TCP localport=%d enable=yes", rule, port)
		}
		return fmt.Sprintf("netsh advfirewall firewall delete rule name=%s", rule)
	}
	if enable {
		return fmt.Sprintf("iptables -I INPUT 1 -p tcp --dport %d -j DROP", port)
	}
	return fmt.Sprintf("iptables -D INPUT -p tcp --dport %d -j DROP", port)
}

func quarantinePreviewCmd(osName, rule, exePath, remoteIP string, enable bool) (string, []string, error) {
	if osName == "windows" {
		if !enable {
			args := []string{"advfirewall", "firewall", "delete", "rule", "name=" + rule}
			return "netsh " + strings.Join(args, " "), args, nil
		}
		args := []string{"advfirewall", "firewall", "add", "rule", "name=" + rule, "dir=out", "action=block", "program=" + exePath}
		if remoteIP != "" {
			args = append(args, "remoteip="+remoteIP)
		}
		args = append(args, "enable=yes")
		return "netsh " + strings.Join(args, " "), args, nil
	}
	if remoteIP == "" {
		return "", nil, fmt.Errorf("posix_egress_isolation_requires_remote_ip")
	}
	op := "-I"
	if !enable {
		op = "-D"
	}
	args := []string{op, "OUTPUT"}
	if enable {
		args = append(args, "1")
	}
	args = append(args, "-d", remoteIP, "-j", "DROP")
	return "iptables " + strings.Join(args, " "), args, nil
}

// QuarantineProcessEgress reversibly blocks outbound traffic from a binary/remoteIP under Zero NetLoss.
func (s *EndpointShield) QuarantineProcessEgress(exePath, remoteIP, reason string, execute bool) ActionResult {
	cleanExe := strings.TrimSpace(exePath)
	if prot, note := IsProtectedMicrosegBinary(cleanExe, filepath.Base(cleanExe)); prot {
		return ActionResult{Success: false, Protected: true, Error: note}
	}
	cleanIP := strings.TrimSpace(remoteIP)
	if cleanIP != "" {
		addr, errMsg, _ := parseFirewallAddr(cleanIP, s.ProbeTargets)
		if errMsg != "" {
			return ActionResult{Success: false, Protected: true, IP: cleanIP, Error: errMsg}
		}
		cleanIP = addr.Unmap().String()
	}
	id, rule := quarantineRuleID("program_egress", cleanExe+"|"+cleanIP)
	cmdPreview, argv, err := quarantinePreviewCmd(s.OSName, rule, cleanExe, cleanIP, true)
	if err != nil {
		return ActionResult{Success: false, Protected: true, Error: err.Error()}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, RuleName: rule, IP: cleanIP, Commands: []string{cmdPreview}}
	}
	return s.applyMicrosegRule(MicrosegRule{
		ID: id, Kind: "program_egress", RuleName: rule, ExePath: cleanExe,
		Process: filepath.Base(cleanExe), RemoteIP: cleanIP, Reason: reason,
		OSCommand: cmdPreview, CreatedAt: time.Now().Unix(),
	}, argv)
}

// VirtualPatchPort applies a reversible inbound virtual firewall patch on an exposed port under BlastRadiusGuard.
func (s *EndpointShield) VirtualPatchPort(port int, reason string, execute bool) ActionResult {
	cleanPorts, err := EvaluateBlastRadius([]int{port})
	if err != nil || len(cleanPorts) == 0 {
		return ActionResult{Success: false, Protected: true, Error: fmt.Sprintf("%v", err)}
	}
	p := cleanPorts[0]
	id, rule := quarantineRuleID("virtual_patch_in", strconv.Itoa(p))
	cmdPreview := vpatchPreviewCmd(s.OSName, p, rule, true)
	argv := vpatchArgv(s.OSName, p, rule, true)
	if !execute {
		return ActionResult{Success: true, Simulated: true, RuleName: rule, Commands: []string{cmdPreview}}
	}
	return s.applyMicrosegRule(MicrosegRule{
		ID: id, Kind: "virtual_patch_in", RuleName: rule, Port: p,
		Reason: reason, OSCommand: cmdPreview, CreatedAt: time.Now().Unix(),
	}, argv)
}

func vpatchArgv(osName string, port int, rule string, enable bool) []string {
	if osName == "windows" {
		if enable {
			return []string{"advfirewall", "firewall", "add", "rule", "name=" + rule, "dir=in", "action=block", "protocol=TCP", "localport=" + strconv.Itoa(port), "enable=yes"}
		}
		return []string{"advfirewall", "firewall", "delete", "rule", "name=" + rule}
	}
	if enable {
		return []string{"-I", "INPUT", "1", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "DROP"}
	}
	return []string{"-D", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "DROP"}
}

func (s *EndpointShield) applyMicrosegRule(entry MicrosegRule, argv []string) ActionResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bin := "netsh"
	if s.OSName != "windows" {
		bin = "iptables"
	}
	res := s.Runner(ctx, bin, argv...)
	if res.Err != nil || res.Code != 0 {
		return ActionResult{Success: false, RuleName: entry.RuleName, Commands: []string{entry.OSCommand}, Error: firstErrText(res)}
	}
	if !s.ProbeConnectivity() {
		_, delArgv, _ := s.deleteMicrosegArgv(entry)
		if len(delArgv) > 0 {
			_ = s.Runner(ctx, bin, delArgv...)
		}
		return ActionResult{Success: false, RolledBack: true, RuleName: entry.RuleName, Commands: []string{entry.OSCommand}, Error: "connectivity probe failed; Zero NetLoss rollback executed"}
	}
	rules := s.LoadMicrosegRules()
	filtered := make([]MicrosegRule, 0, len(rules)+1)
	for _, r := range rules {
		if r.RuleName != entry.RuleName {
			filtered = append(filtered, r)
		}
	}
	filtered = append(filtered, entry)
	_ = s.saveMicrosegRulesLocked(filtered)
	return ActionResult{Success: true, Enabled: true, RuleName: entry.RuleName, IP: entry.RemoteIP, Commands: []string{entry.OSCommand}}
}

func (s *EndpointShield) deleteMicrosegArgv(r MicrosegRule) (string, []string, error) {
	if r.Kind == "virtual_patch_in" {
		return vpatchPreviewCmd(s.OSName, r.Port, r.RuleName, false), vpatchArgv(s.OSName, r.Port, r.RuleName, false), nil
	}
	return quarantinePreviewCmd(s.OSName, r.RuleName, r.ExePath, r.RemoteIP, false)
}

// ReleaseMicrosegRule reversibly removes an active quarantine or virtual patch rule by ID or rule name.
func (s *EndpointShield) ReleaseMicrosegRule(idOrName string, execute bool) ActionResult {
	key := strings.TrimSpace(idOrName)
	rules := s.LoadMicrosegRules()
	var target *MicrosegRule
	kept := make([]MicrosegRule, 0, len(rules))
	for i := range rules {
		if key != "" && (rules[i].ID == key || rules[i].RuleName == key) {
			cp := rules[i]
			target = &cp
			continue
		}
		kept = append(kept, rules[i])
	}
	if target == nil {
		return ActionResult{Success: true, AlreadyAbsent: true}
	}
	cmdPreview, argv, err := s.deleteMicrosegArgv(*target)
	if err != nil {
		return ActionResult{Success: false, Error: err.Error()}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true, RuleName: target.RuleName, Commands: []string{cmdPreview}}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bin := "netsh"
	if s.OSName != "windows" {
		bin = "iptables"
	}
	res := s.Runner(ctx, bin, argv...)
	if res.Err != nil || res.Code != 0 {
		return ActionResult{Success: false, RuleName: target.RuleName, Commands: []string{cmdPreview}, Error: firstErrText(res)}
	}
	_ = s.saveMicrosegRulesLocked(kept)
	return ActionResult{Success: true, RuleName: target.RuleName, Commands: []string{cmdPreview}}
}

// InspectMicrosegState summarizes active quarantine/virtual-patch rules, wildcard exposures, and P3 convergence.
func (s *EndpointShield) InspectMicrosegState(audit AuditReport, extraSignals []string) map[string]any {
	rules := s.LoadMicrosegRules()
	conv := EvaluateMicrosegConvergence(s.OSName, audit, extraSignals, rules)
	return map[string]any{
		"rules_count":       len(rules),
		"rules":             rules,
		"virtual_exposures": conv.ExposedPorts,
		"convergence":       conv,
	}
}
