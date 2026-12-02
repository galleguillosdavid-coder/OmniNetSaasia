package shield

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func TestSignedSnapshotChainRunmarkAndTriggers(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Crash recovery detection via DIRTY runmark left on disk
	MarkRunmark(dir, "run-old", "DIRTY", "mid-flight", 1)
	crashed, prevRM := MarkRunmark(dir, "run-new", "CLEAN", "boot", 1)
	if !crashed || prevRM.RunID != "run-old" {
		t.Fatalf("expected crashDetected=true from prior DIRTY runmark, got crashed=%v prev=%+v", crashed, prevRM)
	}

	// 2. Capture & sign chained SHA-256 + Ed25519 snapshots
	base := SnapshotStatePayload{
		WiFiSSID:         "HomeNet-5G",
		GatewayIP:        "192.168.1.1",
		GatewayMAC:       "74-24-9f-36-d4-77",
		GatewayPinStatus: "MATCH",
		NeighborMACs:     map[string]string{"192.168.1.1": "74-24-9f-36-d4-77"},
		AVHealthy:        true,
		DarkNodeEnabled:  true,
		TunnelBlocks:     0,
		BeaconAlerts:     0,
	}
	s1, err := CaptureAndSignSnapshot(dir, priv, "ipvn7:self", "rm-1", "boot_baseline", base)
	if err != nil || s1.Seq != 1 || s1.PrevHash != "GENESIS" {
		t.Fatalf("failed s1 capture: err=%v s1=%+v", err, s1)
	}
	cur := base
	cur.NeighborMACs["192.168.1.99"] = "aa-bb-cc-dd-ee-01"
	s2, err := CaptureAndSignSnapshot(dir, priv, "ipvn7:self", "rm-2", "neighbor_update", cur)
	if err != nil || s2.Seq != 2 || s2.PrevHash != s1.StateHash {
		t.Fatalf("failed chained s2 capture: err=%v s2=%+v", err, s2)
	}

	chain, err := LoadSnapshotChain(dir)
	if err != nil || len(chain) != 2 {
		t.Fatalf("expected 2 chained snapshots, got len=%d err=%v", len(chain), err)
	}
	if ok, idx, reason := VerifySnapshotChain(pub, chain); !ok {
		t.Fatalf("expected valid signed chain, failed at %d: %s", idx, reason)
	}

	// Tamper detection on payload & signature
	tampered := append([]SignedIntegritySnapshot(nil), chain...)
	tampered[1].Payload.AVHealthy = false
	if ok, idx, _ := VerifySnapshotChain(pub, tampered); ok || idx != 1 {
		t.Fatalf("expected payload tampering rejected at index 1, got ok=%v idx=%d", ok, idx)
	}

	// 3. Autonomous trigger evaluator covering all 7 trigger families
	attackCur := TelemetryCheckInput{
		NowUnix: 5000,
		Payload: SnapshotStatePayload{
			WiFiSSID:              "EvilTwin-FreeWiFi",
			GatewayIP:             "192.168.1.1",
			GatewayMAC:            "de-ad-be-ef-00-01",
			GatewayPinStatus:      "MISMATCH",
			NeighborMACs:          map[string]string{"192.168.1.1": "74-24-9f-36-d4-77", "192.168.1.77": "aa-11-22-33-44-55"},
			HostsSuspicious:       1,
			AVHealthy:             false,
			PersistenceSuspicious: 1,
			TunnelBlocks:          5,
			BeaconAlerts:          2,
		},
		ActiveSockets: []SocketEntry{{Process: "dropper.exe", PID: 999, RemoteIP: "198.51.100.4", RemotePort: 443, IsTempExe: true, SignedStatus: "UNSIGNED"}},
		SelfTampered:  true,
	}
	events := EvaluateIntegrityTriggers(&base, attackCur)
	gotCodes := map[string]bool{}
	for _, ev := range events {
		gotCodes[ev.Code] = true
	}
	for _, want := range []string{
		"SSID_CHANGED", "ARP_GATEWAY_MISMATCH", "NEW_LAN_NEIGHBOR",
		"UNSIGNED_TEMP_BINARY", "AV_OR_HOSTS_TAMPERED", "PERSISTENCE_REGRESSION", "DNS_TUNNEL_OR_BEACON_SPIKE",
	} {
		if !gotCodes[want] {
			t.Fatalf("missing trigger %s in evaluated events: %+v", want, events)
		}
	}

	// 4. Zero NetLoss rollback rejects forged snapshots & executes containment with verified snapshot
	if resBad := ExecuteAntiAttackRollback(NewEndpointShield(dir), events, &tampered[1], pub, true); !resBad.Protected || resBad.Success {
		t.Fatalf("expected tampered snapshot rollback rejected, got: %+v", resBad)
	}
	sh := &EndpointShield{
		StateDir: dir, OSName: "windows", Bridge: newMemBridge(),
		ProbeConnectivity: func() bool { return true },
		Runner: func(ctx context.Context, name string, args ...string) CmdResult {
			return CmdResult{Code: 0}
		},
	}
	sim := ExecuteAntiAttackRollback(sh, events, &chain[0], pub, false)
	if !sim.Simulated || !sim.Success || len(sim.Commands) < 2 {
		t.Fatalf("expected simulated anti-attack rollback plan, got: %+v", sim)
	}
	execRes := ExecuteAntiAttackRollback(sh, events, &chain[0], pub, true)
	if !execRes.Success || !execRes.Enabled || !strings.Contains(strings.Join(execRes.Commands, ","), "NetPulse_DarkNode_In_445") {
		t.Fatalf("expected anti-attack containment rollback execution, got: %+v", execRes)
	}
}

func TestDeterministicFuzzInvariants(t *testing.T) {
	for i := 0; i < 60; i++ {
		_ = ParseARPOutput("192.168.1.1 74-24-9f-36-d4-77 dynamic\n224.0.0.22 01-00-5e-00-00-16 static")
		_ = ParseDefaultGatewayOutput("darwin", "gateway: 192.168.1.1")
		_ = ParseHostsIntegrity("hosts", "127.0.0.1 virustotal.com\n127.0.0.1 localhost")
		_ = EvaluateIntegrityTriggers(&SnapshotStatePayload{WiFiSSID: "A", AVHealthy: true}, TelemetryCheckInput{
			NowUnix: int64(1000 + i),
			Payload: SnapshotStatePayload{WiFiSSID: "B", TunnelBlocks: int64(i % 8), HostsSuspicious: i % 2},
		})
	}
}

func TestSnapshotChainCanarySchemaBackcompat(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := CaptureAndSignSnapshot(dir, priv, "id-backcompat", "rm-1", "base", SnapshotStatePayload{WiFiSSID: "Casa", AVHealthy: true})
	if err != nil {
		t.Fatal(err)
	}
	if ComputeSnapshotPayloadHash(s1.Payload) != s1.StateHash {
		t.Fatalf("unexpected hash mismatch on zero CanaryHits payload")
	}
	_, err = CaptureAndSignSnapshot(dir, priv, "id-backcompat", "rm-2", "canary", SnapshotStatePayload{WiFiSSID: "Casa", AVHealthy: true, CanaryHits: 2})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := LoadSnapshotChain(dir)
	if err != nil || len(chain) != 2 {
		t.Fatalf("expected 2 chained snapshots, err=%v len=%d", err, len(chain))
	}
	if ok, idx, reason := VerifySnapshotChain(pub, chain); !ok {
		t.Fatalf("expected valid backward-compatible chain, failed at %d: %s", idx, reason)
	}
}
