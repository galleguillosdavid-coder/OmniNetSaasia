package shield

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// TransientSocketEvent captures short-lived connections appearing or closing between sub-second ticks.
type TransientSocketEvent struct {
	Proto      string `json:"proto"`
	State      string `json:"state"`
	LocalAddr  string `json:"local_addr"`
	RemoteAddr string `json:"remote_addr"`
	PID        uint32 `json:"pid"`
	Process    string `json:"process"`
	Pattern    string `json:"pattern"`
}

// KernelTelemetryReport summarizes zero-CGo kernel observability, ETW/eBPF readiness, and sub-second socket churn.
type KernelTelemetryReport struct {
	Platform               string                 `json:"platform"`
	TelemetryBackend       string                 `json:"telemetry_backend"`
	CGoFree                bool                   `json:"cgo_free"`
	ETWOrAuditReady        bool                   `json:"etw_or_audit_ready"`
	BTFAvailable           bool                   `json:"btf_available"`
	KernelTelemetrySignals []string               `json:"kernel_telemetry_signals"`
	KernelTelemetryGaps    []string               `json:"kernel_telemetry_gaps"`
	BurstSampleCount       int                    `json:"burst_sample_count"`
	BurstWindowMs          int64                  `json:"burst_window_ms"`
	TransientSockets       []TransientSocketEvent `json:"transient_sockets"`
	ShortLivedChurnCount   int                    `json:"short_lived_churn_count"`
	KernelScore            int                    `json:"kernel_score"`
	Summary                string                 `json:"summary"`
}

// InspectKernelTelemetry audits OS kernel event observability without CGo and samples sub-second socket churn.
func (s *EndpointShield) InspectKernelTelemetry(burstSamples int, burstInterval time.Duration) KernelTelemetryReport {
	if burstSamples < 2 {
		burstSamples = 2
	}
	if burstSamples > 5 {
		burstSamples = 5
	}
	rep := KernelTelemetryReport{
		Platform:               s.OSName,
		CGoFree:                true,
		BurstSampleCount:       burstSamples,
		KernelTelemetrySignals: []string{},
		KernelTelemetryGaps:    []string{},
		TransientSockets:       []TransientSocketEvent{},
	}
	s.probeKernelBackend(&rep)
	events, winMs := s.sampleShortLivedSockets(burstSamples, burstInterval)
	rep.BurstWindowMs = winMs
	rep.TransientSockets = events
	rep.ShortLivedChurnCount = len(events)
	scoreKernelTelemetry(&rep)
	return rep
}

func (s *EndpointShield) probeKernelBackend(rep *KernelTelemetryReport) {
	if s.ListSockets != nil {
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "live_socket_table")
	}
	switch rep.Platform {
	case "windows":
		s.probeWindowsKernelBackend(rep)
	case "linux":
		s.probeLinuxKernelBackend(rep)
	case "darwin":
		s.probeDarwinKernelBackend(rep)
	default:
		rep.TelemetryBackend = "generic_stdlib_probe"
		rep.KernelTelemetryGaps = append(rep.KernelTelemetryGaps, "unsupported_os_kernel_probe")
	}
}

func etwChannelEnabled(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "enabled: true") || strings.Contains(low, "habilitado: true")
}

func (s *EndpointShield) probeWindowsKernelBackend(rep *KernelTelemetryReport) {
	rep.TelemetryBackend = "win32_iphlpapi_etw_audit"
	if s.Runner == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	defRes := s.Runner(ctx, "wevtutil", "gl", "Microsoft-Windows-Windows Defender/Operational")
	if defRes.Code == 0 && etwChannelEnabled(defRes.Stdout) {
		rep.ETWOrAuditReady = true
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "defender_operational_etw")
	} else {
		rep.KernelTelemetryGaps = append(rep.KernelTelemetryGaps, "defender_operational_etw_unavailable")
	}
	fwRes := s.Runner(ctx, "wevtutil", "gl", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall")
	if fwRes.Code == 0 && etwChannelEnabled(fwRes.Stdout) {
		rep.ETWOrAuditReady = true
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "firewall_etw_active")
	} else {
		rep.KernelTelemetryGaps = append(rep.KernelTelemetryGaps, "firewall_etw_disabled")
	}
}

func (s *EndpointShield) probeLinuxKernelBackend(rep *KernelTelemetryReport) {
	rep.TelemetryBackend = "linux_proc_netlink_ebpf_probe"
	if _, err := os.Stat("/proc/net/tcp"); err == nil {
		rep.ETWOrAuditReady = true
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "proc_net_tcp_live")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		rep.BTFAvailable = true
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "ebpf_btf_vmlinux_ready")
	} else {
		rep.KernelTelemetryGaps = append(rep.KernelTelemetryGaps, "ebpf_btf_vmlinux_absent")
	}
	if _, err := os.Stat("/sys/kernel/security/lsm"); err == nil {
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "kernel_lsm_exposed")
	}
	if s.HasBinary != nil && (s.HasBinary("auditctl") || s.HasBinary("ss")) {
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "auditd_or_iproute2_available")
	}
}

func (s *EndpointShield) probeDarwinKernelBackend(rep *KernelTelemetryReport) {
	rep.TelemetryBackend = "darwin_lsof_pf_probe"
	if s.HasBinary != nil && s.HasBinary("pfctl") {
		rep.ETWOrAuditReady = true
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "pfctl_firewall_ready")
	}
	if s.HasBinary != nil && s.HasBinary("lsof") {
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "lsof_socket_inspector_ready")
	}
	if _, err := os.Stat("/var/audit"); err == nil {
		rep.ETWOrAuditReady = true
		rep.KernelTelemetrySignals = append(rep.KernelTelemetrySignals, "openbsm_audit_trail_present")
	}
}

func buildTransientSocketEvents(seenCount map[string]int, sockMeta map[string]SocketEntry, samples int) []TransientSocketEvent {
	var keys []string
	for k, c := range seenCount {
		if c < samples {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	events := make([]TransientSocketEvent, 0, len(keys))
	for _, k := range keys {
		se := sockMeta[k]
		pat := "short_lived_churn"
		if se.RemoteIP != "" && se.RemoteIP != "127.0.0.1" && se.RemoteIP != "::1" && se.RemoteIP != "0.0.0.0" {
			pat = "ephemeral_outbound"
		}
		events = append(events, TransientSocketEvent{
			Proto: se.Proto, State: se.State,
			LocalAddr:  fmt.Sprintf("%s:%d", se.LocalIP, se.LocalPort),
			RemoteAddr: fmt.Sprintf("%s:%d", se.RemoteIP, se.RemotePort),
			PID:        se.PID, Process: se.Process, Pattern: pat,
		})
	}
	return events
}

func (s *EndpointShield) sampleShortLivedSockets(samples int, interval time.Duration) ([]TransientSocketEvent, int64) {
	if s.ListSockets == nil {
		return nil, 0
	}
	started := time.Now()
	seenCount := map[string]int{}
	sockMeta := map[string]SocketEntry{}
	for i := 0; i < samples; i++ {
		if i > 0 && interval > 0 {
			time.Sleep(interval)
		}
		list, err := s.ListSockets()
		if err != nil {
			continue
		}
		tickSeen := map[string]bool{}
		for _, se := range list {
			if strings.EqualFold(se.State, "LISTEN") || se.LocalPort == 0 {
				continue
			}
			key := fmt.Sprintf("%s|%s:%d->%s:%d|%d", se.Proto, se.LocalIP, se.LocalPort, se.RemoteIP, se.RemotePort, se.PID)
			if !tickSeen[key] {
				tickSeen[key] = true
				seenCount[key]++
				sockMeta[key] = se
			}
		}
	}
	return buildTransientSocketEvents(seenCount, sockMeta, samples), time.Since(started).Milliseconds()
}

func scoreKernelTelemetry(rep *KernelTelemetryReport) {
	score := 45
	if rep.ETWOrAuditReady {
		score += 30
	}
	if rep.BTFAvailable || len(rep.KernelTelemetrySignals) >= 2 {
		score += 15
	}
	if rep.BurstSampleCount >= 2 && rep.ShortLivedChurnCount <= 8 {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	rep.KernelScore = score
	rep.Summary = fmt.Sprintf(
		"Observabilidad Kernel %s (%s): score=%d/100, %d señales, %d gaps, %d sockets efímeros en %dms.",
		rep.Platform, rep.TelemetryBackend, score, len(rep.KernelTelemetrySignals),
		len(rep.KernelTelemetryGaps), rep.ShortLivedChurnCount, rep.BurstWindowMs,
	)
}
