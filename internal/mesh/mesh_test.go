package mesh

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"netpulse/internal/core"
	"netpulse/internal/dns"
)

func TestIdentityPQCv2RoundtripAndIntegrity(t *testing.T) {
	dir := t.TempDir()
	id1, err := LoadOrCreateIdentity(dir, "test-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	if ok, msg := id1.VerifyIntegrity(); !ok {
		t.Fatalf("VerifyIntegrity failed: %s", msg)
	}
	id2, err := LoadOrCreateIdentity(dir, "test-pass-1")
	if err != nil || id1.NodeID != id2.NodeID || id1.IPv6Addr != id2.IPv6Addr {
		t.Fatalf("persisted identity mismatch: id1=%v id2=%v err=%v", id1.NodeID, id2, err)
	}
	card := id1.ExportCard("node-a", "127.0.0.1:51877")
	sealed, err := HybridSealV2("sender-1", card, []byte("secret-pqc-payload"))
	if err != nil {
		t.Fatal(err)
	}
	sender, plain, err := HybridOpenV2(id2, sealed)
	if err != nil || sender != "sender-1" || string(plain) != "secret-pqc-payload" {
		t.Fatalf("HybridOpenV2 failed: sender=%s plain=%q err=%v", sender, plain, err)
	}
	if res := PQCSelfTest(); res["ok"] != true {
		t.Fatalf("PQCSelfTest failed: %+v", res)
	}
	sealedSecret, err := SealSecret([]byte("sk-test-dpapi-roundtrip-9876"), "")
	if err != nil {
		t.Fatalf("SealSecret failed: %v", err)
	}
	openedSecret, err := OpenSecret(sealedSecret, "")
	if err != nil || string(openedSecret) != "sk-test-dpapi-roundtrip-9876" {
		t.Fatalf("OpenSecret mismatch: plain=%q err=%v", openedSecret, err)
	}
}

func TestMeshPingImmunityQuorumAndAntiPoisoning(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	idA, _ := LoadOrCreateIdentity(dirA, "passA")
	idB, _ := LoadOrCreateIdentity(dirB, "passB")
	peersA, peersB := NewPeerRegistry(dirA), NewPeerRegistry(dirB)

	feedsB := dns.NewThreatFeedManager(dirB)
	guardB := dns.NewDNSGuardServer(feedsB, false)
	immB := NewCollectiveImmunityEngine(dirB, idB, peersB, feedsB, guardB, 1)

	nodeA := NewMeshNode(idA, peersA, nil)
	nodeB := NewMeshNode(idB, peersB, immB)
	addrA, _, err := nodeA.Start("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Stop()
	addrB, _, err := nodeB.Start("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Stop()

	cardA := idA.ExportCard("A", addrA)
	cardB := idB.ExportCard("B", addrB)
	if err := peersA.Add(cardB); err != nil {
		t.Fatal(err)
	}
	if err := peersB.Add(cardA); err != nil {
		t.Fatal(err)
	}
	if SASFingerprint(cardA, cardB) != SASFingerprint(cardB, cardA) {
		t.Fatalf("SASFingerprint must be symmetric")
	}

	rtt, err := nodeA.PingPeer(idB.NodeID, "", 2*time.Second)
	if err != nil || rtt < 0 {
		t.Fatalf("Mesh PingPeer failed: rtt=%v err=%v", rtt, err)
	}

	// Sign & ingest threat alert, and ensure anti-poisoning blocks google.com / 127.0.0.1
	alert, err := SignThreatAlert(idA, "domain", "phish-mesh.example", "smoke")
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := immB.IngestAlert(alert); !ok {
		t.Fatalf("IngestAlert failed: %s", reason)
	}
	if blk, _ := feedsB.IsBlocked("phish-mesh.example"); !blk {
		t.Fatalf("expected quorum domain blocked in feeds")
	}
	if _, err := SignThreatAlert(idA, "domain", "google.com", "poison"); err == nil {
		t.Fatalf("protected domain alert signing should fail")
	}
}

func TestSTUNOverlayBCP38AndWintunGate(t *testing.T) {
	// Mock STUN responder returning XOR-MAPPED 203.0.113.5:51877
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 20 {
			return
		}
		resp := make([]byte, 32)
		binary.BigEndian.PutUint16(resp[0:2], 0x0101)
		binary.BigEndian.PutUint16(resp[2:4], 12)
		copy(resp[4:20], buf[4:20])
		binary.BigEndian.PutUint16(resp[20:22], 0x0020)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[25] = 0x01
		binary.BigEndian.PutUint16(resp[26:28], 51877^0x2112)
		resp[28], resp[29], resp[30], resp[31] = 203^0x21, 0^0x12, 113^0xa4, 5^0x42
		_, _ = pc.WriteTo(resp, addr)
	}()
	ep, err := DiscoverPublicEndpointSTUN(pc.LocalAddr().String(), time.Second)
	if err != nil || ep != "203.0.113.5:51877" {
		t.Fatalf("DiscoverPublicEndpointSTUN = (%q, %v)", ep, err)
	}

	// L3 BCP38 valid vs self-loop IPv6 packet
	src := netip.MustParseAddr("fd77::1").As16()
	dst := netip.MustParseAddr("fd77::2").As16()
	pkt := make([]byte, 48)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 8)
	pkt[6], pkt[7] = 17, 64
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	if !ValidateOverlayPacket(pkt, 1420, core.IsOverlayIP) {
		t.Fatalf("expected valid fd77::/16 L3 packet")
	}
	copy(pkt[24:40], src[:])
	if ValidateOverlayPacket(pkt, 1420, core.IsOverlayIP) {
		t.Fatalf("expected self-loop packet rejected")
	}

	wRes := StartWintunGate(false, false)
	if wRes["simulated"] != true || wRes["success"] != false {
		t.Fatalf("expected simulated Zero NetLoss refusal: %+v", wRes)
	}

	// Verify bounded anti-replay pruning retains fresh MsgIDs instead of full map wipe
	mn := NewMeshNode(nil, nil, nil)
	now := 1000.0
	for i := 0; i < 2040; i++ {
		mn.seenIDs["exp-"+strconv.Itoa(i)] = now - 200.0
	}
	for i := 0; i < 10; i++ {
		mn.seenIDs["fresh-"+strconv.Itoa(i)] = now - 5.0
	}
	mn.pruneSeenIDsLocked(now)
	if len(mn.seenIDs) != 10 {
		t.Fatalf("expected only 10 fresh seenIDs retained after pruning expired, got %d", len(mn.seenIDs))
	}
}

func TestSASOOBAndAppleMobileConfigBundle(t *testing.T) {
	sas1 := ComputeSASOOB("ipvn7:abc123", "deadbeef", "nonce-1")
	sas2 := ComputeSASOOB("ipvn7:abc123", "deadbeef", "nonce-1")
	sas3 := ComputeSASOOB("ipvn7:abc123", "deadbeef", "nonce-2")
	if sas1.NumericCode != sas2.NumericCode || sas1.EmojiString != sas2.EmojiString || len(sas1.Emojis) != 4 || len(sas1.NumericCode) != 7 {
		t.Fatalf("expected deterministic 6-digit + 4-emoji SAS, got %+v vs %+v", sas1, sas2)
	}
	if sas1.NumericCode == sas3.NumericCode && sas1.EmojiString == sas3.EmojiString {
		t.Fatalf("expected different SAS for distinct nonce")
	}

	xmlCfg := BuildAppleMobileConfig("NetPulse & Safe", "https://dns.example/dns-query", []string{"1.1.1.1"})
	for _, want := range []string{"com.apple.dnsSettings.managed", "<string>HTTPS</string>", "https://dns.example/dns-query", "NetPulse &amp; Safe"} {
		if !strings.Contains(xmlCfg, want) {
			t.Fatalf("missing %q in Apple mobileconfig:\n%s", want, xmlCfg)
		}
	}

	id, err := LoadOrCreateIdentity(t.TempDir(), "pass")
	if err != nil {
		t.Fatal(err)
	}
	bundle := BuildMobileOnboardingBundle(id, "", "", "[Interface]", "pair-42")
	if bundle.NodeID != id.NodeID || bundle.WireGuardPQCConf != "[Interface]" || bundle.AndroidGuide["private_dns_hostname"] == "" {
		t.Fatalf("unexpected mobile onboarding bundle: %+v", bundle)
	}
}

func TestMeshDeltaFECPrePQCRekeyHolePunchAndTCPFallback(t *testing.T) {
	// 1. Delta 10B -> 6B compression & exact roundtrip
	h0 := WireHeader{Seq: 100, TSDelta: 500, Flags: 0x0102, FlowTag: 0x4242}
	if len(EncodeHeader10B(h0)) != 10 {
		t.Fatalf("expected 10B base header")
	}
	h1 := WireHeader{Seq: 103, TSDelta: 512, Flags: 0x0104, FlowTag: 0x4242}
	deltaPkt, isDelta := CompressHeaderDelta(h0, h1)
	if !isDelta || len(deltaPkt) != 6 {
		t.Fatalf("expected 6B delta packet, got isDelta=%v len=%d", isDelta, len(deltaPkt))
	}
	recH1, err := DecompressHeaderDelta(h0, deltaPkt)
	if err != nil || recH1 != h1 {
		t.Fatalf("delta roundtrip mismatch: got %+v err=%v", recH1, err)
	}
	hJump := WireHeader{Seq: 900, TSDelta: 512, Flags: 0x0104, FlowTag: 0x4242}
	fullPkt, isDelta2 := CompressHeaderDelta(h0, hJump)
	if isDelta2 || len(fullPkt) != 11 {
		t.Fatalf("expected 11B full fallback frame, got isDelta=%v len=%d", isDelta2, len(fullPkt))
	}
	if decJump, err := DecompressHeaderDelta(h0, fullPkt); err != nil || decJump != hJump {
		t.Fatalf("full frame fallback failed: %+v err=%v", decJump, err)
	}

	// 2. FEC GF(2^8) dual-erasure recovery
	shards := [][]byte{[]byte("alpha-01"), []byte("bravo-02"), []byte("charl-03"), []byte("delta-04")}
	p, q, sLen := EncodeFECShards(shards)
	loss1 := [][]byte{shards[0], nil, shards[2], shards[3]}
	rec1, err := RecoverFECShards(loss1, p, q, sLen)
	if err != nil || string(rec1[1]) != "bravo-02" {
		t.Fatalf("single erasure FEC recovery failed: err=%v rec=%q", err, rec1)
	}
	loss2 := [][]byte{nil, shards[1], shards[2], nil}
	rec2, err := RecoverFECShards(loss2, p, q, sLen)
	if err != nil || string(rec2[0]) != "alpha-01" || string(rec2[3]) != "delta-04" {
		t.Fatalf("dual erasure GF(2^8) recovery failed: err=%v rec=%q", err, rec2)
	}

	// 3. Session Key Rotation (1 GiB / 600s)
	trk := NewSessionRekeyTracker("peer-x", []byte("shared-hybrid-secret"), 1000)
	if rot, _, _ := trk.Advance([]byte("shared-hybrid-secret"), 1024, 1100); rot {
		t.Fatalf("did not expect rotation before 1GB / 600s")
	}
	k1 := trk.SessionKey
	if rot, ep, rsn := trk.Advance([]byte("shared-hybrid-secret"), SessionRotateBytes, 1105); !rot || ep != 2 || rsn != "bytes_1gb_limit" || trk.SessionKey == k1 {
		t.Fatalf("expected 1GB key rotation: rot=%v ep=%d rsn=%s", rot, ep, rsn)
	}
	if rot, ep, rsn := trk.Advance([]byte("shared-hybrid-secret"), 64, 1710); !rot || ep != 3 || rsn != "time_600s_limit" {
		t.Fatalf("expected 600s key rotation: rot=%v ep=%d rsn=%s", rot, ep, rsn)
	}

	// 4. Pre-PQC Flood Limiter Strike Cooldown
	gate := NewPrePQCGate(50, 10)
	for i := 0; i < 8; i++ {
		if ok, _ := gate.Allow("198.51.100.7:9000", []byte("junk"), 2000); ok {
			t.Fatalf("malformed junk packet should be dropped pre-PQC")
		}
	}
	if ok, rsn := gate.Allow("198.51.100.7:9000", []byte(`{"v":2,"sender":"flood-attempt-valid-json-len"}`), 2001); ok || rsn != "pre_pqc_cooldown" {
		t.Fatalf("expected pre_pqc_cooldown after 8 strikes, got ok=%v reason=%s", ok, rsn)
	}

	// 5. Live UDP Hole-Punching & TCP Fallback Mesh
	dirA, dirB := t.TempDir(), t.TempDir()
	idA, _ := LoadOrCreateIdentity(dirA, "passA")
	idB, _ := LoadOrCreateIdentity(dirB, "passB")
	peersA, peersB := NewPeerRegistry(dirA), NewPeerRegistry(dirB)
	nodeA, nodeB := NewMeshNode(idA, peersA, nil), NewMeshNode(idB, peersB, nil)
	addrA, _, err := nodeA.Start("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Stop()
	addrB, _, err := nodeB.Start("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Stop()
	tcpAddrB, _, err := nodeB.StartTCPFallback("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = peersA.Add(idB.ExportCard("B", addrB))
	_ = peersB.Add(idA.ExportCard("A", addrA))

	punched, err := nodeA.PunchUDPHole(addrB, 2, 5*time.Millisecond)
	if err != nil || punched != 2 {
		t.Fatalf("PunchUDPHole failed: punched=%d err=%v", punched, err)
	}
	rttTCP, err := nodeA.PingPeer(idB.NodeID, "tcp://"+tcpAddrB, 2*time.Second)
	if err != nil || rttTCP < 0 {
		t.Fatalf("TCP fallback PingPeer failed: rtt=%v err=%v", rttTCP, err)
	}
	time.Sleep(30 * time.Millisecond)
	if nodeA.Status()["tcp_fallbacks"].(int64) < 1 || nodeB.Status()["hole_punches"].(int64) < 1 {
		t.Fatalf("expected mesh telemetry counters >=1: A=%+v B=%+v", nodeA.Status(), nodeB.Status())
	}
}

func TestDeterministicFuzzInvariants(t *testing.T) {
	for i := 0; i < 60; i++ {
		prev := WireHeader{Seq: uint32(i * 10), TSDelta: uint16(i * 5), Flags: 0x0100, FlowTag: 0x1234}
		cur := WireHeader{Seq: prev.Seq + uint32(i%300), TSDelta: prev.TSDelta + uint16(i%20), Flags: 0x0100 | uint16(i%16), FlowTag: 0x1234}
		pkt, _ := CompressHeaderDelta(prev, cur)
		dec, err := DecompressHeaderDelta(prev, pkt)
		if err != nil || dec != cur {
			t.Fatalf("seed %d delta roundtrip mismatch: got %+v err=%v", i, dec, err)
		}
		d := [][]byte{[]byte{byte(i), 1, 2, 3}, []byte{4, byte(i + 1), 6, 7}, []byte{8, 9, byte(i + 2), 11}}
		p, q, sl := EncodeFECShards(d)
		rec, err := RecoverFECShards([][]byte{nil, d[1], nil}, p, q, sl)
		if err != nil || string(rec[0]) != string(d[0]) || string(rec[2]) != string(d[2]) {
			t.Fatalf("seed %d FEC GF(2^8) roundtrip failed: err=%v", i, err)
		}
	}
}

func TestInspectKeystorePosture(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateIdentity(dir, ""); err != nil {
		t.Fatalf("LoadOrCreateIdentity failed: %v", err)
	}
	sealedAI, err := SealSecret([]byte("sk-test-secret"), "")
	if err != nil {
		t.Fatalf("SealSecret failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "deepseek_key.enc.json"), sealedAI, 0600); err != nil {
		t.Fatal(err)
	}
	posture := InspectKeystorePosture(dir)
	if len(posture.SealedArtifacts) != 2 || !posture.SealedArtifacts[0].Present || !posture.SealedArtifacts[0].ValidEnvelope {
		t.Fatalf("expected valid identity keystore envelope, got %+v", posture)
	}
	if !posture.SealedArtifacts[1].Present || !posture.SealedArtifacts[1].ValidEnvelope {
		t.Fatalf("expected valid deepseek keystore envelope, got %+v", posture)
	}
	if runtime.GOOS == "windows" && !posture.DPAPIHardwareBound {
		t.Fatalf("expected Windows DPAPI hardware binding active, got %+v", posture)
	}
}
