package shield

import (
	"context"
	"strings"
	"testing"
)

func TestMicrosegConvergenceExposureAndZeroNetLoss(t *testing.T) {
	sh := &EndpointShield{
		StateDir:          t.TempDir(),
		OSName:            "windows",
		ProbeTargets:      []string{"1.1.1.1:443"},
		ProbeConnectivity: func() bool { return true },
		Runner: func(ctx context.Context, name string, args ...string) CmdResult {
			return CmdResult{Code: 0}
		},
	}

	// BlastRadiusGuard must protect OS binaries, self, protected IPs, and critical ports.
	if res := sh.QuarantineProcessEgress(`C:\Windows\System32\svchost.exe`, "93.184.216.34", "bad", true); res.Success || !res.Protected {
		t.Fatalf("expected critical OS binary protected, got %+v", res)
	}
	if res := sh.QuarantineProcessEgress(`C:\Users\me\AppData\Local\Temp\evil.exe`, "127.0.0.1", "bad", true); res.Success || !res.Protected {
		t.Fatalf("expected loopback remote IP protected, got %+v", res)
	}
	if res := sh.VirtualPatchPort(8770, "bad", true); res.Success || !res.Protected {
		t.Fatalf("expected BlastRadiusGuard to protect NetPulse API port 8770, got %+v", res)
	}

	// Single signal must NOT cross >=2 convergence threshold.
	auditSingle := AuditReport{
		ActiveSockets: []SocketEntry{{Process: "evil.exe", ExePath: `C:\Temp\evil.exe`, RemoteIP: "93.184.216.34", RemotePort: 443, IsTempExe: true, SignedStatus: "UNSIGNED"}},
	}
	c1 := EvaluateMicrosegConvergence("windows", auditSingle, nil, nil)
	if c1.ShouldIsolate || c1.SignalsCount != 1 {
		t.Fatalf("expected single signal to withhold isolation recommendation, got %+v", c1)
	}

	// Dual signal convergence + exposed wildcard listener must trigger recommendation and virtual patch candidate.
	auditDual := AuditReport{
		ActiveSockets:  auditSingle.ActiveSockets,
		WildcardSample: []SocketEntry{{Proto: "TCP", LocalPort: 4444, Process: "evil.exe", ExePath: `C:\Temp\evil.exe`, IsTempExe: true, SignedStatus: "UNSIGNED"}},
	}
	c2 := EvaluateMicrosegConvergence("windows", auditDual, []string{"DECEPTION_CANARY_HIT"}, nil)
	if !c2.ShouldIsolate || c2.SignalsCount < 3 || len(c2.ExposedPorts) != 1 || c2.ExposedPorts[0].Severity != "CRITICAL" {
		t.Fatalf("expected convergence isolation + CRITICAL exposure candidate, got %+v", c2)
	}

	// Simulated dry-run vs real execute + rollback on ProbeConnectivity failure.
	sim := sh.QuarantineProcessEgress(`C:\Temp\evil.exe`, "93.184.216.34", "beacon", false)
	if !sim.Success || !sim.Simulated || !strings.Contains(sim.Commands[0], "program=C:\\Temp\\evil.exe") {
		t.Fatalf("expected simulated WFP program rule, got %+v", sim)
	}
	if execOK := sh.QuarantineProcessEgress(`C:\Temp\evil.exe`, "93.184.216.34", "beacon", true); !execOK.Success {
		t.Fatalf("expected quarantine execute success, got %+v", execOK)
	}
	if vpOK := sh.VirtualPatchPort(4444, "exposed_wildcard", true); !vpOK.Success {
		t.Fatalf("expected virtual patch on port 4444 success, got %+v", vpOK)
	}
	st := sh.InspectMicrosegState(auditDual, []string{"DECEPTION_CANARY_HIT"})
	if st["rules_count"].(int) != 2 {
		t.Fatalf("expected 2 persisted microseg rules, got %+v", st)
	}
	if rel := sh.ReleaseMicrosegRule("NetPulse_VPatch_4444", true); !rel.Success {
		t.Fatalf("expected reversible release of virtual patch, got %+v", rel)
	}

	// Connectivity probe failure must trigger automatic rollback.
	sh.ProbeConnectivity = func() bool { return false }
	if rb := sh.VirtualPatchPort(9001, "rollback_test", true); rb.Success || !rb.RolledBack {
		t.Fatalf("expected Zero NetLoss rollback when ProbeConnectivity fails, got %+v", rb)
	}
}
