package shield

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseDefenderHostsAndBlastRadius(t *testing.T) {
	av := ParseDefenderStatus(`{"AntivirusEnabled":true,"RealTimeProtectionEnabled":false,"BehaviorMonitorEnabled":true,"NISEnabled":true,"AntivirusSignatureAge":12}`)
	if !av.Available || !av.AntivirusEnabled || av.RealtimeEnabled || av.SignatureAgeDays != 12 || len(av.Issues) < 2 {
		t.Fatalf("unexpected ParseDefenderStatus result: %+v", av)
	}

	hostsRaw := `
# normal comments
127.0.0.1 localhost
127.0.0.1 windowsupdate.microsoft.com
185.10.20.30 paypal.com
`
	hr := ParseHostsIntegrity("/etc/hosts", hostsRaw)
	if !hr.Available || hr.EntriesCount != 3 || hr.SuspiciousCount != 2 {
		t.Fatalf("expected 2 suspicious host mappings (blackholed MS + external paypal), got: %+v", hr)
	}

	for _, badPort := range []int{8770, 53553, 1080, 443, 53} {
		if _, err := EvaluateBlastRadius([]int{badPort}); err == nil {
			t.Fatalf("expected BlastRadiusGuard to refuse critical port %d", badPort)
		}
	}
	cleanPorts, err := EvaluateBlastRadius([]int{445, 3389, 445})
	if err != nil || len(cleanPorts) != 2 || cleanPorts[0] != 445 || cleanPorts[1] != 3389 {
		t.Fatalf("unexpected clean BlastRadius ports: %v err=%v", cleanPorts, err)
	}
}

func TestRootCAsAVOptimizeAndDarkNodeZeroNetLoss(t *testing.T) {
	if runtime.GOOS == "windows" {
		ca := InspectRootCAs()
		if !ca.Available || ca.TotalCAs < 5 {
			t.Fatalf("expected real Windows ROOT CA store inspection via crypt32.dll, got: %+v", ca)
		}
	}

	s := NewEndpointShield(t.TempDir())
	s.OSName = "windows"
	if simAV := s.OptimizeAVPosture(false); !simAV.Success || !simAV.Simulated {
		t.Fatalf("expected simulated AV plan, got: %+v", simAV)
	}
	if badDN := s.DarkNodeEgressOnly([]int{443}, true, true); badDN.Success || !badDN.Protected {
		t.Fatalf("expected BlastRadiusGuard to block mutating 443: %+v", badDN)
	}
	if simDN := s.DarkNodeEgressOnly([]int{445, 3389}, true, false); !simDN.Success || !simDN.Simulated || len(simDN.Commands) != 2 {
		t.Fatalf("expected dry-run DarkNode rules, got: %+v", simDN)
	}

	var calls []string
	s.Runner = func(_ context.Context, name string, args ...string) CmdResult {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return CmdResult{Code: 0}
	}
	s.ProbeConnectivity = func() bool { return false }
	rb := s.DarkNodeEgressOnly([]int{445, 3389}, true, true)
	if rb.Success || !rb.RolledBack || len(calls) != 4 {
		t.Fatalf("expected Zero NetLoss rollback for DarkNode on failed probe: %+v calls=%v", rb, calls)
	}

	s.ProbeConnectivity = func() bool { return true }
	okDN := s.DarkNodeEgressOnly([]int{445}, true, true)
	if !okDN.Success || !okDN.Enabled {
		t.Fatalf("expected DarkNode enable success: %+v", okDN)
	}
	offDN := s.DarkNodeEgressOnly([]int{445}, false, true)
	if !offDN.Success || offDN.Enabled {
		t.Fatalf("expected DarkNode disable rollback success: %+v", offDN)
	}
}

func TestSelfIntegrityAndSignedAntiDowngradeManifest(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "netpulse.bin")
	if err := os.WriteFile(bin, []byte("netpulse-binary-v200"), 0o600); err != nil {
		t.Fatal(err)
	}
	st1 := VerifySelfBinaryIntegrity(dir, bin)
	if !st1.OK || !st1.BaselineNew || len(st1.SHA256) != 64 {
		t.Fatalf("expected initial binary integrity baseline, got: %+v", st1)
	}
	st2 := VerifySelfBinaryIntegrity(dir, bin)
	if !st2.OK || st2.BaselineNew || st2.Tampered {
		t.Fatalf("expected repeat integrity verification OK, got: %+v", st2)
	}
	if err := os.WriteFile(bin, []byte("trojanized-binary-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	stBad := VerifySelfBinaryIntegrity(dir, bin)
	if stBad.OK || !stBad.Tampered {
		t.Fatalf("expected tampering alert on modified binary SHA-256, got: %+v", stBad)
	}
	// Zero NetLoss: dry-run reseal simulates mismatch without mutating self_integrity.json
	simReseal := ResealSelfBinaryIntegrity(dir, bin, false)
	if !simReseal.Simulated || simReseal.Resealed || !simReseal.Tampered || simReseal.OK {
		t.Fatalf("expected dry-run reseal to preserve tamper detection, got: %+v", simReseal)
	}
	if stillBad := VerifySelfBinaryIntegrity(dir, bin); stillBad.OK || !stillBad.Tampered {
		t.Fatalf("expected baseline untouched after execute=false reseal, got: %+v", stillBad)
	}
	// Explicit execute=true reseals baseline atomically and restores clean verification
	execReseal := ResealSelfBinaryIntegrity(dir, bin, true)
	if !execReseal.OK || !execReseal.Resealed || execReseal.Tampered || execReseal.SHA256 == st1.SHA256 {
		t.Fatalf("expected authorized execute=true reseal success, got: %+v", execReseal)
	}
	if afterOK := VerifySelfBinaryIntegrity(dir, bin); !afterOK.OK || afterOK.Tampered {
		t.Fatalf("expected clean integrity verification after authorized reseal, got: %+v", afterOK)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signedV201, err := SignReleaseManifest(priv, SignedReleaseManifest{
		Version: "2.0.1", VersionNum: 201, MinVersion: 200, SHA256Hex: st1.SHA256,
		DownloadURL: "https://updates.example.com/NetPulse.exe",
	})
	if err != nil {
		t.Fatal(err)
	}
	if m, verr := VerifySignedReleaseManifest(pub, signedV201, 200); verr != nil || m.VersionNum != 201 {
		t.Fatalf("expected valid v201 manifest verification, got m=%+v err=%v", m, verr)
	}
	if _, derr := VerifySignedReleaseManifest(pub, signedV201, 202); derr == nil || !strings.Contains(derr.Error(), "anti_downgrade") {
		t.Fatalf("expected anti-downgrade rejection for v201 < current v202, got err=%v", derr)
	}
	tampered := strings.Replace(string(signedV201), "2.0.1", "2.9.9", 1)
	if _, terr := VerifySignedReleaseManifest(pub, []byte(tampered), 200); terr == nil {
		t.Fatal("expected Ed25519 signature rejection on tampered manifest")
	}
}
