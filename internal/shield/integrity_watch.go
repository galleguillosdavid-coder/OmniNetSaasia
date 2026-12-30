package shield

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"netpulse/internal/core"
)

const maxSnapshotChainLen = 24

// RunmarkState records unclean/clean execution state to detect crash or mid-operation tampering.
type RunmarkState struct {
	RunID     string `json:"run_id"`
	Seq       uint64 `json:"seq"`
	State     string `json:"state"` // "CLEAN" or "DIRTY"
	Reason    string `json:"reason,omitempty"`
	UpdatedAt int64  `json:"updated_at"`
}

// SnapshotStatePayload holds normalized host, network, and defense state sealed in a signed checkpoint.
type SnapshotStatePayload struct {
	WiFiSSID              string            `json:"wifi_ssid,omitempty"`
	GatewayIP             string            `json:"gateway_ip,omitempty"`
	GatewayMAC            string            `json:"gateway_mac,omitempty"`
	GatewayPinStatus      string            `json:"gateway_pin_status,omitempty"`
	NeighborMACs          map[string]string `json:"neighbor_macs,omitempty"`
	PACState              bool              `json:"pac_state"`
	DarkNodeEnabled       bool              `json:"darknode_enabled"`
	HostsSuspicious       int               `json:"hosts_suspicious"`
	RootCASuspicious      int               `json:"root_ca_suspicious"`
	PersistenceSuspicious int               `json:"persistence_suspicious"`
	PersistenceNames      []string          `json:"persistence_names,omitempty"`
	AVHealthy             bool              `json:"av_healthy"`
	AVIssues              []string          `json:"av_issues,omitempty"`
	SelfBinarySHA         string            `json:"self_binary_sha,omitempty"`
	TunnelBlocks          int64             `json:"tunnel_blocks"`
	BeaconAlerts          int               `json:"beacon_alerts"`
	CanaryHits            int               `json:"canary_hits,omitempty"`
	NonSysWildcards       int               `json:"non_sys_wildcards,omitempty"`
	BlockedIPs            []string          `json:"blocked_ips,omitempty"`
}

// SignedIntegritySnapshot represents one hash-chained, Ed25519-signed recovery checkpoint.
type SignedIntegritySnapshot struct {
	Seq           uint64               `json:"seq"`
	SnapshotID    string               `json:"snapshot_id"`
	RunmarkID     string               `json:"runmark_id"`
	Timestamp     int64                `json:"timestamp"`
	TriggerReason string               `json:"trigger_reason"`
	StateHash     string               `json:"state_hash"`
	PrevHash      string               `json:"prev_hash"`
	SignerID      string               `json:"signer_id"`
	SignerPubHex  string               `json:"signer_pub_hex"`
	SignatureHex  string               `json:"signature_hex"`
	Payload       SnapshotStatePayload `json:"payload"`
}

// IntegrityTriggerEvent describes one autonomous trigger fired on host/network regression.
type IntegrityTriggerEvent struct {
	ID                string `json:"id"`
	Timestamp         int64  `json:"timestamp"`
	Code              string `json:"code"`
	Severity          string `json:"severity"` // INFO, WARN, HIGH, CRITICAL
	Detail            string `json:"detail"`
	AutoAction        string `json:"auto_action,omitempty"`
	RollbackCandidate bool   `json:"rollback_candidate"`
}

// TelemetryCheckInput feeds live state into EvaluateIntegrityTriggers deterministically.
type TelemetryCheckInput struct {
	NowUnix       int64
	Payload       SnapshotStatePayload
	ActiveSockets []SocketEntry
	SelfTampered  bool
}

func snapshotsDir(stateDir string) string { return filepath.Join(stateDir, "snapshots") }
func runmarkPath(stateDir string) string {
	return filepath.Join(snapshotsDir(stateDir), "runmark.json")
}
func chainPath(stateDir string) string {
	return filepath.Join(snapshotsDir(stateDir), "snapshots_chain.json")
}

// MarkRunmark updates atomic runmark.json and reports whether the previous marker left a DIRTY state.
func MarkRunmark(stateDir, runID, state, reason string, seq uint64) (bool, RunmarkState) {
	p := runmarkPath(stateDir)
	var prev RunmarkState
	crashDetected := false
	if raw, err := os.ReadFile(p); err == nil && json.Unmarshal(raw, &prev) == nil {
		if prev.State == "DIRTY" && state == "CLEAN" && prev.RunID != runID {
			crashDetected = true
		}
		if seq == 0 {
			seq = prev.Seq
		}
	}
	cur := RunmarkState{
		RunID:     runID,
		Seq:       seq,
		State:     state,
		Reason:    reason,
		UpdatedAt: time.Now().Unix(),
	}
	rawOut, _ := json.MarshalIndent(cur, "", "  ")
	_ = core.AtomicWriteFile(p, rawOut)
	return crashDetected, prev
}

func normalizeSnapshotPayload(p SnapshotStatePayload) SnapshotStatePayload {
	if len(p.NeighborMACs) > 0 {
		m := make(map[string]string, len(p.NeighborMACs))
		for k, v := range p.NeighborMACs {
			m[k] = v
		}
		p.NeighborMACs = m
	}
	if len(p.PersistenceNames) > 0 {
		cp := append([]string(nil), p.PersistenceNames...)
		sort.Strings(cp)
		p.PersistenceNames = cp
	}
	if len(p.AVIssues) > 0 {
		cp := append([]string(nil), p.AVIssues...)
		sort.Strings(cp)
		p.AVIssues = cp
	}
	if len(p.BlockedIPs) > 0 {
		cp := append([]string(nil), p.BlockedIPs...)
		sort.Strings(cp)
		p.BlockedIPs = cp
	}
	return p
}

// ComputeSnapshotPayloadHash calculates a canonical SHA-256 hex digest over SnapshotStatePayload.
func ComputeSnapshotPayloadHash(p SnapshotStatePayload) string {
	norm := normalizeSnapshotPayload(p)
	raw, _ := json.Marshal(norm)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func snapshotCanonicalBytes(s SignedIntegritySnapshot) []byte {
	return []byte(fmt.Sprintf(
		"netpulse-snap-v1|%d|%s|%s|%d|%s|%s|%s|%s",
		s.Seq, s.SnapshotID, s.RunmarkID, s.Timestamp, s.TriggerReason, s.StateHash, s.PrevHash, s.SignerID,
	))
}

// LoadSnapshotChain reads signed integrity checkpoints from StateDir/snapshots/snapshots_chain.json.
func LoadSnapshotChain(stateDir string) ([]SignedIntegritySnapshot, error) {
	raw, err := os.ReadFile(chainPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return []SignedIntegritySnapshot{}, nil
		}
		return nil, err
	}
	var out []SignedIntegritySnapshot
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func buildSignedSnapshot(seq uint64, priv ed25519.PrivateKey, signerID, runmarkID, triggerReason, prevHash string, payload SnapshotStatePayload) SignedIntegritySnapshot {
	norm := normalizeSnapshotPayload(payload)
	snap := SignedIntegritySnapshot{
		Seq: seq, SnapshotID: fmt.Sprintf("snap-%04d", seq), RunmarkID: runmarkID,
		Timestamp: time.Now().Unix(), TriggerReason: strings.TrimSpace(triggerReason),
		StateHash: ComputeSnapshotPayloadHash(norm), PrevHash: prevHash,
		SignerID: signerID, SignerPubHex: hex.EncodeToString(priv.Public().(ed25519.PublicKey)), Payload: norm,
	}
	if snap.TriggerReason == "" {
		snap.TriggerReason = "periodic_checkpoint"
	}
	snap.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, snapshotCanonicalBytes(snap)))
	return snap
}

// CaptureAndSignSnapshot creates a tamper-evident hash-chained Ed25519 checkpoint with runmark transitions.
func CaptureAndSignSnapshot(stateDir string, priv ed25519.PrivateKey, signerID, runmarkID, triggerReason string, payload SnapshotStatePayload) (SignedIntegritySnapshot, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedIntegritySnapshot{}, fmt.Errorf("invalid ed25519 private key")
	}
	if strings.TrimSpace(runmarkID) == "" {
		runmarkID = fmt.Sprintf("rm-%d", time.Now().UnixNano())
	}
	chain, err := LoadSnapshotChain(stateDir)
	if err != nil {
		chain = []SignedIntegritySnapshot{}
	}
	var seq uint64 = 1
	prevHash := "GENESIS"
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		seq, prevHash = last.Seq+1, last.StateHash
	}
	MarkRunmark(stateDir, runmarkID, "DIRTY", triggerReason, seq)
	snap := buildSignedSnapshot(seq, priv, signerID, runmarkID, triggerReason, prevHash, payload)
	chain = append(chain, snap)
	if len(chain) > maxSnapshotChainLen {
		chain = chain[len(chain)-maxSnapshotChainLen:]
	}
	raw, _ := json.MarshalIndent(chain, "", "  ")
	if err := core.AtomicWriteFile(chainPath(stateDir), raw); err != nil {
		return SignedIntegritySnapshot{}, err
	}
	MarkRunmark(stateDir, runmarkID, "CLEAN", "checkpoint_sealed", seq)
	return snap, nil
}

// VerifySnapshotChain validates payload SHA-256, PrevHash links, and Ed25519 signatures across chain.
func VerifySnapshotChain(expectedPub ed25519.PublicKey, chain []SignedIntegritySnapshot) (bool, int, string) {
	for i, s := range chain {
		if ComputeSnapshotPayloadHash(s.Payload) != s.StateHash {
			return false, i, fmt.Sprintf("payload_sha256_mismatch at seq %d", s.Seq)
		}
		if i > 0 && s.PrevHash != chain[i-1].StateHash {
			return false, i, fmt.Sprintf("broken_prev_hash at seq %d", s.Seq)
		}
		pub := expectedPub
		if len(pub) == 0 {
			decPub, err := hex.DecodeString(s.SignerPubHex)
			if err == nil && len(decPub) == ed25519.PublicKeySize {
				pub = ed25519.PublicKey(decPub)
			}
		}
		sig, err := hex.DecodeString(s.SignatureHex)
		if len(pub) != ed25519.PublicKeySize || err != nil || len(sig) != ed25519.SignatureSize {
			return false, i, fmt.Sprintf("invalid_key_or_sig at seq %d", s.Seq)
		}
		if !ed25519.Verify(pub, snapshotCanonicalBytes(s), sig) {
			return false, i, fmt.Sprintf("ed25519_signature_invalid at seq %d", s.Seq)
		}
	}
	return true, -1, "ok"
}

func makeTrigger(now int64, code, sev, detail, action string, rollback bool) IntegrityTriggerEvent {
	return IntegrityTriggerEvent{
		ID:                fmt.Sprintf("%s-%d", code, now),
		Timestamp:         now,
		Code:              code,
		Severity:          sev,
		Detail:            detail,
		AutoAction:        action,
		RollbackCandidate: rollback,
	}
}

func appendEndpointIntegrityTriggers(out []IntegrityTriggerEvent, now int64, prev *SnapshotStatePayload, cur TelemetryCheckInput) []IntegrityTriggerEvent {
	p := cur.Payload
	for _, sk := range cur.ActiveSockets {
		if sk.IsTempExe && sk.SignedStatus != "SIGNED" {
			out = append(out, makeTrigger(now, "UNSIGNED_TEMP_BINARY", "CRITICAL",
				fmt.Sprintf("Binario sin firma en ruta temporal saliendo a %s:%d (%s PID %d)", sk.RemoteIP, sk.RemotePort, sk.Process, sk.PID),
				"Bloquear IP remota o contener DarkNode", true))
			break
		}
	}
	if cur.SelfTampered || p.HostsSuspicious > 0 || (prev != nil && prev.AVHealthy && !p.AVHealthy) {
		out = append(out, makeTrigger(now, "AV_OR_HOSTS_TAMPERED", "CRITICAL",
			fmt.Sprintf("Alteración de defensas detectada (AV=%v hosts=%d self_tampered=%v)", p.AVHealthy, p.HostsSuspicious, cur.SelfTampered),
			"Re-optimizar AV Zero NetLoss y verificar rollback", true))
	}
	if p.PersistenceSuspicious > 0 && (prev == nil || p.PersistenceSuspicious > prev.PersistenceSuspicious) {
		out = append(out, makeTrigger(now, "PERSISTENCE_REGRESSION", "HIGH",
			fmt.Sprintf("Nueva persistencia sospechosa/LOLBin (%d entradas)", p.PersistenceSuspicious),
			"Inspeccionar shield.persistence y firmar checkpoint", true))
	}
	return out
}

// EvaluateIntegrityTriggers compares current telemetry vs baseline snapshot and fires autonomous alerts.
func EvaluateIntegrityTriggers(prev *SnapshotStatePayload, cur TelemetryCheckInput) []IntegrityTriggerEvent {
	now := cur.NowUnix
	if now <= 0 {
		now = time.Now().Unix()
	}
	p := cur.Payload
	var out []IntegrityTriggerEvent
	if prev != nil && prev.WiFiSSID != "" && p.WiFiSSID != "" && prev.WiFiSSID != p.WiFiSSID {
		out = append(out, makeTrigger(now, "SSID_CHANGED", "WARN",
			fmt.Sprintf("Cambio de red Wi-Fi detectado: %q -> %q", prev.WiFiSSID, p.WiFiSSID),
			"Verificar Gateway ARP Pin y perfil Firewall", false))
	}
	if strings.EqualFold(p.GatewayPinStatus, "MISMATCH") {
		out = append(out, makeTrigger(now, "ARP_GATEWAY_MISMATCH", "CRITICAL",
			fmt.Sprintf("MAC de router %s modificada (%s): posible ARP spoofing", p.GatewayIP, p.GatewayMAC),
			"Activar DarkNode y re-evaluar gateway", true))
	}
	if prev != nil && len(prev.NeighborMACs) > 0 {
		for ip, mac := range p.NeighborMACs {
			if _, seen := prev.NeighborMACs[ip]; !seen {
				out = append(out, makeTrigger(now, "NEW_LAN_NEIGHBOR", "WARN",
					fmt.Sprintf("Vecino LAN nuevo detectado: %s (%s)", ip, mac),
					"Clasificar con shield.lan_iot y aislar si es IoT", false))
				break
			}
		}
	}
	out = appendEndpointIntegrityTriggers(out, now, prev, cur)
	return appendNetworkIntegrityTriggers(out, now, prev, p)
}

func appendNetworkIntegrityTriggers(out []IntegrityTriggerEvent, now int64, prev *SnapshotStatePayload, p SnapshotStatePayload) []IntegrityTriggerEvent {
	if p.TunnelBlocks >= 5 || p.BeaconAlerts >= 2 || (prev != nil && (p.TunnelBlocks-prev.TunnelBlocks >= 3 || p.BeaconAlerts > prev.BeaconAlerts)) {
		out = append(out, makeTrigger(now, "DNS_TUNNEL_OR_BEACON_SPIKE", "HIGH",
			fmt.Sprintf("Pico de tunneling DNS (%d bloqueos) o beaconing C2 (%d alertas)", p.TunnelBlocks, p.BeaconAlerts),
			"Auditar sockets y contener puertos laterales", true))
	}
	if p.CanaryHits > 0 && (prev == nil || p.CanaryHits > prev.CanaryHits) {
		out = append(out, makeTrigger(now, "DECEPTION_CANARY_HIT", "CRITICAL",
			fmt.Sprintf("Señuelo CanaryShield activado (%d impactos): posible reconocimiento lateral", p.CanaryHits),
			"Inspeccionar shield.canary.status y contener origen Zero NetLoss", true))
	}
	if p.NonSysWildcards > 0 && (prev == nil || p.NonSysWildcards > prev.NonSysWildcards) {
		out = append(out, makeTrigger(now, "NEW_WILDCARD_EXPOSURE", "HIGH",
			fmt.Sprintf("Nuevo(s) listener(s) wildcard no-sistema expuestos (%d)", p.NonSysWildcards),
			"Evaluar parche virtual reversible con shield.microseg.status", true))
	}
	return out
}

func planAntiAttackActions(events []IntegrityTriggerEvent, target *SignedIntegritySnapshot) (bool, bool, bool, []string) {
	needAV, needDarkNode, needRollback := false, false, false
	for _, ev := range events {
		switch ev.Code {
		case "AV_OR_HOSTS_TAMPERED":
			needAV, needRollback = true, true
		case "ARP_GATEWAY_MISMATCH", "UNSIGNED_TEMP_BINARY", "DNS_TUNNEL_OR_BEACON_SPIKE", "PERSISTENCE_REGRESSION", "DECEPTION_CANARY_HIT":
			needDarkNode = true
		}
	}
	if target != nil && target.Payload.DarkNodeEnabled {
		needDarkNode = true
	}
	if target != nil && !target.Payload.PACState {
		needRollback = true
	}
	var planned []string
	if needRollback {
		planned = append(planned, "rollback_all_net_snapshots")
	}
	if needDarkNode {
		planned = append(planned, "darknode_egress_only_445_3389_135")
	}
	if needAV {
		planned = append(planned, "optimize_av_posture")
	}
	if len(planned) == 0 {
		planned = append(planned, "verified_clean_noop")
	}
	return needAV, needDarkNode, needRollback, planned
}

func appendRollbackResult(res ActionResult, cmds, errs *[]string) {
	*cmds = append(*cmds, res.Commands...)
	if !res.Success && res.Error != "" {
		*errs = append(*errs, res.Error)
	}
}

// ExecuteAntiAttackRollback enforces Zero NetLoss defensive remediation verified against signed snapshots.
func ExecuteAntiAttackRollback(s *EndpointShield, events []IntegrityTriggerEvent, target *SignedIntegritySnapshot, expectedPub ed25519.PublicKey, execute bool) ActionResult {
	if target != nil {
		if ok, _, reason := VerifySnapshotChain(expectedPub, []SignedIntegritySnapshot{*target}); !ok {
			return ActionResult{Success: false, Protected: true, Error: "unverified_snapshot_rejected: " + reason}
		}
	}
	needAV, needDarkNode, needRollback, planned := planAntiAttackActions(events, target)
	if !execute {
		return ActionResult{Success: true, Simulated: true, Commands: planned}
	}
	var cmds, errs []string
	if needRollback {
		appendRollbackResult(s.RollbackAll(true), &cmds, &errs)
	}
	if needDarkNode {
		appendRollbackResult(s.DarkNodeEgressOnly([]int{445, 3389, 135}, true, true), &cmds, &errs)
	}
	if needAV {
		appendRollbackResult(s.OptimizeAVPosture(true), &cmds, &errs)
	}
	if !s.ProbeConnectivity() {
		return ActionResult{Success: false, RolledBack: true, Commands: cmds, Error: "connectivity probe failed during anti-attack containment"}
	}
	return ActionResult{Success: len(errs) == 0, RolledBack: needRollback, Enabled: needDarkNode, Commands: cmds, Error: strings.Join(errs, "; ")}
}
