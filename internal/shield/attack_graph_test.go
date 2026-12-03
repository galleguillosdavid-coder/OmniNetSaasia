package shield

import (
	"testing"
)

func TestAttackGraphCorrelationAndAntiPoisoningPersistence(t *testing.T) {
	inSingle := AttackGraphInput{
		NowUnix: 1796260000,
		Audit: AuditReport{
			RiskScore: 10,
			ActiveSockets: []SocketEntry{
				{PID: 4242, Process: "beacon.exe", ExePath: `C:\Temp\beacon.exe`, RemoteIP: "198.51.100.55", RemotePort: 443, IsTempExe: true, SignedStatus: "UNSIGNED"},
			},
			TempProcesses: []SocketEntry{
				{PID: 4242, Process: "beacon.exe", ExePath: `C:\Temp\beacon.exe`, RemoteIP: "198.51.100.55", RemotePort: 443, IsTempExe: true, SignedStatus: "UNSIGNED"},
			},
		},
		DNSBeacons: []string{"c2.evil-tunnel.top"},
		JA4Samples: []JA4Sample{{Host: "198.51.100.55", Port: 443, SNI: "c2.evil-tunnel.top", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", TLS: "1.3"}},
		CanaryHits: []CanaryHit{{RemoteIP: "198.51.100.55", TargetPort: 2222, DecoyKind: "ssh-decoy", Reason: "deception_canary_hit"}},
		MicrosegRules: []MicrosegRule{{
			RuleName: "NetPulse_Quar_abcd1234", Kind: "program_egress", ExePath: `C:\Temp\beacon.exe`, RemoteIP: "198.51.100.55",
		}},
		LatestSnapID: "snap-0170",
		SignalHistory: map[string]int{
			"C2_DNS_BEACON": 1, // First volatile observation must stay unconfirmed until >=2
		},
	}

	g1 := BuildAttackGraph(inSingle)
	if g1.Verdict != "CRITICAL" || g1.RiskScore < 80 || len(g1.Nodes) < 5 || len(g1.Edges) < 4 {
		t.Fatalf("expected CRITICAL correlated AttackGraph with >=5 nodes and >=4 edges, got %+v", g1)
	}
	var beaconConfirmed bool
	for _, s := range g1.L1Signals {
		if s.Code == "C2_DNS_BEACON" {
			beaconConfirmed = s.Confirmed
		}
	}
	if beaconConfirmed {
		t.Fatalf("expected single volatile C2_DNS_BEACON occurrence to remain unconfirmed anti-poisoning")
	}

	inSingle.SignalHistory["C2_DNS_BEACON"] = 2
	g2 := BuildAttackGraph(inSingle)
	for _, s := range g2.L1Signals {
		if s.Code == "C2_DNS_BEACON" && (!s.Confirmed || s.Occurrences != 2) {
			t.Fatalf("expected 2nd observation to confirm C2_DNS_BEACON, got %+v", s)
		}
	}
}
