package shield

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInspectKernelTelemetryWindowsAndShortLivedChurn(t *testing.T) {
	sh := NewEndpointShield(t.TempDir())
	sh.OSName = "windows"
	sh.Runner = func(_ context.Context, name string, args ...string) CmdResult {
		if name == "wevtutil" && len(args) >= 2 && strings.Contains(args[1], "Defender/Operational") {
			return CmdResult{Code: 0, Stdout: "name: Microsoft-Windows-Windows Defender/Operational\nenabled: true\n"}
		}
		if name == "wevtutil" && len(args) >= 2 && strings.Contains(args[1], "Firewall") {
			return CmdResult{Code: 0, Stdout: "name: Microsoft-Windows-Windows Firewall With Advanced Security/Firewall\nenabled: false\n"}
		}
		return CmdResult{Code: 1}
	}

	var tick atomic.Int32
	sh.ListSockets = func() ([]SocketEntry, error) {
		n := tick.Add(1)
		base := []SocketEntry{
			{Proto: "tcp", State: "ESTABLISHED", LocalIP: "192.168.1.10", LocalPort: 50000, RemoteIP: "1.1.1.1", RemotePort: 443, PID: 100, Process: "browser.exe"},
		}
		if n == 2 {
			base = append(base, SocketEntry{
				Proto: "tcp", State: "SYN_SENT", LocalIP: "192.168.1.10", LocalPort: 51234, RemoteIP: "203.0.113.55", RemotePort: 4444, PID: 9876, Process: "beacon.exe",
			})
		}
		return base, nil
	}

	rep := sh.InspectKernelTelemetry(3, time.Millisecond)
	if !rep.CGoFree || !rep.ETWOrAuditReady || rep.TelemetryBackend != "win32_iphlpapi_etw_audit" {
		t.Fatalf("unexpected Windows kernel report metadata: %+v", rep)
	}
	if rep.ShortLivedChurnCount != 1 || len(rep.TransientSockets) != 1 {
		t.Fatalf("expected exactly 1 short-lived churn socket on tick 2, got %+v", rep.TransientSockets)
	}
	if rep.TransientSockets[0].Process != "beacon.exe" || rep.TransientSockets[0].Pattern != "ephemeral_outbound" {
		t.Fatalf("unexpected transient socket classification: %+v", rep.TransientSockets[0])
	}
	if rep.KernelScore < 80 {
		t.Fatalf("expected healthy kernel score >=80 when ETW + socket table present, got %d", rep.KernelScore)
	}
}

func TestInspectKernelTelemetryLinuxAndDarwinBackends(t *testing.T) {
	shLin := NewEndpointShield(t.TempDir())
	shLin.OSName = "linux"
	shLin.HasBinary = func(bin string) bool { return bin == "ss" }
	shLin.ListSockets = func() ([]SocketEntry, error) { return nil, nil }
	repLin := shLin.InspectKernelTelemetry(2, 0)
	if !repLin.CGoFree || repLin.TelemetryBackend != "linux_proc_netlink_ebpf_probe" {
		t.Fatalf("unexpected Linux backend metadata: %+v", repLin)
	}

	shMac := NewEndpointShield(t.TempDir())
	shMac.OSName = "darwin"
	shMac.HasBinary = func(bin string) bool { return bin == "pfctl" || bin == "lsof" }
	shMac.ListSockets = func() ([]SocketEntry, error) { return nil, nil }
	repMac := shMac.InspectKernelTelemetry(2, 0)
	if !repMac.ETWOrAuditReady || repMac.TelemetryBackend != "darwin_lsof_pf_probe" {
		t.Fatalf("unexpected Darwin backend metadata: %+v", repMac)
	}
}
