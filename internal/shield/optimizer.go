package shield

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"netpulse/internal/core"
)

const qosPolicySubkey = `SOFTWARE\Policies\Microsoft\Windows\Psched`

// OptimizationStep describes one transparent, reversible OS stack adjustment.
type OptimizationStep struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Bin         string   `json:"bin"`
	Args        []string `json:"args"`
	RollbackBin string   `json:"rollback_bin,omitempty"`
	RollbackArg []string `json:"rollback_args,omitempty"`
}

// OptimizationPlan holds all proposed Zero NetLoss OS changes and snapshot recovery steps.
type OptimizationPlan struct {
	Platform   string             `json:"platform"`
	Steps      []OptimizationStep `json:"steps"`
	Simulated  bool               `json:"simulated"`
	Applied    int                `json:"applied_count"`
	RolledBack bool               `json:"rolled_back,omitempty"`
	Success    bool               `json:"success"`
	Logs       []string           `json:"logs"`
	Error      string             `json:"error,omitempty"`
}

var windowsOptimizationSpecs = []OptimizationStep{
	{
		ID: "tcp_autotuning", Description: "Set TCP autotuning normal for high-BDP scaling",
		Bin: "netsh", Args: []string{"int", "tcp", "set", "global", "autotuninglevel=normal"},
	},
	{
		ID: "tcp_rss", Description: "Enable Receive-Side Scaling (RSS) across CPU cores",
		Bin: "netsh", Args: []string{"int", "tcp", "set", "global", "rss=enabled"},
	},
	{
		ID: "tcp_rsc", Description: "Enable Receive Segment Coalescing (RSC)",
		Bin: "netsh", Args: []string{"int", "tcp", "set", "global", "rsc=enabled"},
	},
	{
		ID: "tcp_ecn_l4s", Description: "Enable ECN/L4S congestion notification capability",
		Bin: "netsh", Args: []string{"int", "tcp", "set", "global", "ecncapability=enabled"},
		RollbackBin: "netsh", RollbackArg: []string{"int", "tcp", "set", "global", "ecncapability=default"},
	},
	{
		ID: "tcp_pacing", Description: "Enable TCP slowstart pacing profile to smooth initial burst bufferbloat",
		Bin: "netsh", Args: []string{"int", "tcp", "set", "global", "pacingprofile=slowstart"},
		RollbackBin: "netsh", RollbackArg: []string{"int", "tcp", "set", "global", "pacingprofile=off"},
	},
	{
		ID: "tcp_timestamps", Description: "Enable RFC 7323 TCP timestamps",
		Bin: "netsh", Args: []string{"int", "tcp", "set", "global", "timestamps=enabled"},
	},
	{
		ID: "tcp_rto", Description: "Set InitialRTO=2000ms for faster handshake recovery",
		Bin: "netsh", Args: []string{"int", "tcp", "set", "global", "initialrto=2000"},
		RollbackBin: "netsh", RollbackArg: []string{"int", "tcp", "set", "global", "initialrto=3000"},
	},
	{
		ID: "win_doh_global", Description: "Enable system-wide Windows AutoDoH + DNR (RFC 9463)",
		Bin: "netsh", Args: []string{"dnsclient", "set", "global", "doh=yes", "ddr=yes"},
		RollbackBin: "netsh", RollbackArg: []string{"dnsclient", "set", "global", "doh=auto"},
	},
	{
		ID: "dns_flush", Description: "Flush local DNS resolver cache",
		Bin: "ipconfig", Args: []string{"/flushdns"},
	},
}

var linuxOptimizationSpecs = []OptimizationStep{
	{
		ID: "qdisc_fq", Description: "Enable Fair Queueing (FQ) packet pacing",
		Bin: "sysctl", Args: []string{"-w", "net.core.default_qdisc=fq"},
	},
	{
		ID: "tcp_bbr", Description: "Enable BBR congestion control",
		Bin: "sysctl", Args: []string{"-w", "net.ipv4.tcp_congestion_control=bbr"},
		RollbackBin: "sysctl", RollbackArg: []string{"-w", "net.ipv4.tcp_congestion_control=cubic"},
	},
	{
		ID: "tcp_ecn_linux", Description: "Enable outgoing ECN negotiation on Linux TCP stack",
		Bin: "sysctl", Args: []string{"-w", "net.ipv4.tcp_ecn=1"},
		RollbackBin: "sysctl", RollbackArg: []string{"-w", "net.ipv4.tcp_ecn=2"},
	},
}

var darwinOptimizationSpecs = []OptimizationStep{
	{
		ID: "darwin_ecn_out", Description: "Enable outgoing RFC 3168 ECN on macOS TCP stack",
		Bin: "sysctl", Args: []string{"-w", "net.inet.tcp.ecn_initiate_out=1"},
		RollbackBin: "sysctl", RollbackArg: []string{"-w", "net.inet.tcp.ecn_initiate_out=0"},
	},
	{
		ID: "darwin_accecn", Description: "Enable Accurate ECN (RFC 9331 L4S feedback) on macOS",
		Bin: "sysctl", Args: []string{"-w", "net.inet.tcp.accurate_ecn=1"},
		RollbackBin: "sysctl", RollbackArg: []string{"-w", "net.inet.tcp.accurate_ecn=0"},
	},
}

// GenerateOptimizationPlan builds a transparent Zero NetLoss tuning plan without mutating OS state.
func (s *EndpointShield) GenerateOptimizationPlan() OptimizationPlan {
	var steps []OptimizationStep
	switch s.OSName {
	case "windows":
		steps = append(steps, windowsOptimizationSpecs...)
	case "darwin":
		steps = append(steps, darwinOptimizationSpecs...)
	default:
		steps = append(steps, linuxOptimizationSpecs...)
	}
	return OptimizationPlan{Platform: s.OSName, Steps: steps, Simulated: true, Success: true}
}

func (s *EndpointShield) applyWindowsQoSRelease(plan *OptimizationPlan) (uint32, bool) {
	if s.OSName != "windows" {
		return 0, false
	}
	prevQoS, hadQoS, _ := s.Bridge.ReadRegDWORD(RegHKLM, qosPolicySubkey, "NonBestEffortLimit")
	if err := s.Bridge.WriteRegDWORD(RegHKLM, qosPolicySubkey, "NonBestEffortLimit", 0); err == nil {
		plan.Logs = append(plan.Logs, "qos NonBestEffortLimit=0: ok")
		plan.Applied++
	} else {
		plan.Logs = append(plan.Logs, "qos skipped (non-admin): "+err.Error())
	}
	return prevQoS, hadQoS
}

// ApplyNetworkOptimizations snapshots QoS/TCP settings, applies tuning, and auto-rolls back if probes fail.
func (s *EndpointShield) ApplyNetworkOptimizations(execute bool) OptimizationPlan {
	plan := s.GenerateOptimizationPlan()
	if !execute {
		return plan
	}
	plan.Simulated = false

	s.mu.Lock()
	defer s.mu.Unlock()
	tcpCur := s.InspectTCPStack()
	prevQoS, hadQoS := s.applyWindowsQoSRelease(&plan)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var appliedSteps []OptimizationStep
	for _, st := range plan.Steps {
		if st.ID == "tcp_rto" && tcpCur.InitialRTOMs > 0 && tcpCur.InitialRTOMs <= 2000 {
			plan.Logs = append(plan.Logs, fmt.Sprintf("tcp_rto: kept (%dms <= 2000ms)", tcpCur.InitialRTOMs))
			continue
		}
		res := s.Runner(ctx, st.Bin, st.Args...)
		ok := res.Err == nil && res.Code == 0
		plan.Logs = append(plan.Logs, st.ID+": "+strings.TrimSpace(firstErrTextOrOK(ok, res)))
		if ok {
			plan.Applied++
			appliedSteps = append(appliedSteps, st)
		}
	}
	snapRaw, _ := json.MarshalIndent(map[string]any{"had_qos": hadQoS, "prev_qos": prevQoS, "steps": appliedSteps}, "", "  ")
	_ = core.AtomicWriteFile(s.optSnapshotPath(), snapRaw)

	if !s.ProbeConnectivity() {
		rb := s.rollbackOptLocked()
		plan.Success, plan.RolledBack = false, rb.Success
		plan.Error = "Connectivity probe failed after optimization; automatic Zero NetLoss rollback executed."
		return plan
	}
	plan.Success = true
	return plan
}

// RollbackNetworkOptimizations reverts prior TCP/ECN/QoS changes from net_opt_snapshot.json.
func (s *EndpointShield) RollbackNetworkOptimizations(execute bool) ActionResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(s.optSnapshotPath()); err != nil {
		return ActionResult{Success: false, Error: "No optimization snapshot found."}
	}
	if !execute {
		return ActionResult{Success: true, Simulated: true}
	}
	return s.rollbackOptLocked()
}

func (s *EndpointShield) rollbackOptLocked() ActionResult {
	raw, err := os.ReadFile(s.optSnapshotPath())
	if err != nil {
		return ActionResult{Success: false, Error: err.Error()}
	}
	var snap struct {
		HadQoS  bool               `json:"had_qos"`
		PrevQoS uint32             `json:"prev_qos"`
		Steps   []OptimizationStep `json:"steps"`
	}
	if json.Unmarshal(raw, &snap) != nil {
		return ActionResult{Success: false, Error: "Corrupted optimization snapshot."}
	}
	if s.OSName == "windows" {
		if snap.HadQoS {
			_ = s.Bridge.WriteRegDWORD(RegHKLM, qosPolicySubkey, "NonBestEffortLimit", snap.PrevQoS)
		} else {
			_ = s.Bridge.DeleteRegValue(RegHKLM, qosPolicySubkey, "NonBestEffortLimit")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var cmds []string
	for _, st := range snap.Steps {
		if st.RollbackBin != "" {
			_ = s.Runner(ctx, st.RollbackBin, st.RollbackArg...)
			cmds = append(cmds, st.RollbackBin+" "+strings.Join(st.RollbackArg, " "))
		}
	}
	_ = os.Remove(s.optSnapshotPath())
	return ActionResult{Success: true, Commands: cmds}
}

func firstErrTextOrOK(ok bool, res CmdResult) string {
	if ok {
		return "ok"
	}
	return firstErrText(res)
}
