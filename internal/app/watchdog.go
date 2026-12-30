package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"netpulse/internal/core"
	"netpulse/internal/shield"
)

// IntegrityWatchdog runs autonomous event/interval integrity triggers and frequent signed snapshots.
type IntegrityWatchdog struct {
	rt       *Runtime
	mu       sync.Mutex
	running  bool
	stopCh   chan struct{}
	wg       sync.WaitGroup
	interval time.Duration

	runID          string
	crashRecovered bool
	checksTotal    int64
	triggersTotal  int64
	snapshotsCount int
	chainVerified  bool
	chainReason    string
	lastCheckUnix  int64
	lastSnap       *shield.SignedIntegritySnapshot
	recentTriggers []shield.IntegrityTriggerEvent
	activeAlerts   map[string]shield.IntegrityTriggerEvent
	dedupUntil     map[string]int64
	avHealthyKnown bool
	autoContain    bool
}

// NewIntegrityWatchdog initializes runmark crash recovery checks and loads signed snapshot chain state.
func NewIntegrityWatchdog(rt *Runtime) *IntegrityWatchdog {
	runID := fmt.Sprintf("np-%d", time.Now().UnixNano())
	crashed, _ := shield.MarkRunmark(rt.Config.StateDir, runID, "CLEAN", "boot", 0)
	chain, err := shield.LoadSnapshotChain(rt.Config.StateDir)
	ok, _, reason := false, -1, "empty"
	var latest *shield.SignedIntegritySnapshot
	if err == nil && len(chain) > 0 {
		ok, _, reason = shield.VerifySnapshotChain(rt.Identity.EdPub, chain)
		cp := chain[len(chain)-1]
		latest = &cp
	} else if err != nil {
		reason = err.Error()
	} else {
		ok = true
	}
	return &IntegrityWatchdog{
		rt:             rt,
		interval:       45 * time.Second,
		runID:          runID,
		crashRecovered: crashed,
		snapshotsCount: len(chain),
		chainVerified:  ok,
		chainReason:    reason,
		lastSnap:       latest,
		activeAlerts:   map[string]shield.IntegrityTriggerEvent{},
		dedupUntil:     map[string]int64{},
		avHealthyKnown: true,
	}
}

// Start launches the autonomous resident watchdog loop cleanly.
func (w *IntegrityWatchdog) Start(interval time.Duration) {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return
	}
	if interval > 0 {
		w.interval = interval
	}
	w.stopCh = make(chan struct{})
	stopCh := w.stopCh
	iv := w.interval
	w.running = true
	w.wg.Add(1)
	w.mu.Unlock()

	go func() {
		defer w.wg.Done()
		select {
		case <-stopCh:
			return
		case <-time.After(1500 * time.Millisecond):
			_ = w.RunCheck(context.Background(), "boot_baseline", true, false)
		}
		tk := time.NewTicker(iv)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-tk.C:
				_ = w.RunCheck(context.Background(), "interval_tick", false, false)
			}
		}
	}()
}

// Stop terminates the resident watchdog loop gracefully.
func (w *IntegrityWatchdog) Stop() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	w.running = false
	ch := w.stopCh
	w.stopCh = nil
	w.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	w.wg.Wait()
}

func (w *IntegrityWatchdog) gatherDefenseScan(fullScan bool) (bool, []string, int, []string) {
	w.mu.Lock()
	avOK := w.avHealthyKnown
	w.mu.Unlock()
	if !fullScan {
		return avOK, nil, 0, nil
	}
	def := w.rt.Shield.RunDefenseAudit()
	avOK = !def.AV.Available || (def.AV.AntivirusEnabled && def.AV.RealtimeEnabled)
	w.mu.Lock()
	w.avHealthyKnown = avOK
	w.mu.Unlock()
	pers := w.rt.Shield.InspectPersistence()
	persistNames := make([]string, 0, len(pers.Suspicious))
	for _, p := range pers.Suspicious {
		persistNames = append(persistNames, p.Name)
	}
	return avOK, def.AV.Issues, pers.SuspiciousCount, persistNames
}

func (w *IntegrityWatchdog) collectDNSSecuritySignals() (int64, int64, int) {
	dnsSt := w.rt.DNS.Status()
	tunnelBlocks, _ := dnsSt["tunnel_blocks"].(int64)
	canaryHits, _ := dnsSt["canary_hits"].(int64)
	if w.rt.Canary != nil {
		canaryHits += w.rt.Canary.Status().HitsTotal
	}
	var beaconCount int
	if beacons, ok := dnsSt["beacon_alerts"].([]core.BeaconAlert); ok {
		beaconCount = len(beacons)
	} else if beaconsAny, ok := dnsSt["beacon_alerts"].([]any); ok {
		beaconCount = len(beaconsAny)
	}
	return tunnelBlocks, canaryHits, beaconCount
}

func (w *IntegrityWatchdog) collectTelemetry(fullScan bool) shield.TelemetryCheckInput {
	r := w.rt
	badIPMap := r.Feeds.CollectiveBlockedIPs()
	audit := r.Shield.RunAudit(badIPMap)
	blockedList := make([]string, 0, len(badIPMap))
	for ip := range badIPMap {
		blockedList = append(blockedList, ip)
	}
	pacOn, _ := r.Shield.GetSystemPACState()
	hosts := r.Shield.InspectHostsFile()
	selfInt := shield.VerifySelfBinaryIntegrity(r.Config.StateDir, r.Config.SelfBinaryPath)
	ssid := ""
	if audit.WiFi.Primary != nil {
		ssid = audit.WiFi.Primary.SSID
	}
	neighbors := make(map[string]string, len(audit.ARP.Neighbors))
	for _, n := range audit.ARP.Neighbors {
		neighbors[n.IP] = n.MAC
	}
	tunnelBlocks, canaryHits, beaconCount := w.collectDNSSecuritySignals()
	_, nonSysWC, _ := shield.SummarizeWildcardListeners(audit.WildcardSample, 0)
	_, dnSnapErr := os.Stat(filepath.Join(r.Config.StateDir, "darknode_snapshot.json"))
	avOK, avIssues, persistSusp, persistNames := w.gatherDefenseScan(fullScan)
	return shield.TelemetryCheckInput{
		NowUnix: time.Now().Unix(), ActiveSockets: audit.ActiveSockets, SelfTampered: selfInt.Tampered,
		Payload: shield.SnapshotStatePayload{
			WiFiSSID: ssid, GatewayIP: audit.ARP.GatewayIP, GatewayMAC: audit.ARP.GatewayMAC,
			GatewayPinStatus: audit.ARP.GatewayPinStatus, NeighborMACs: neighbors, PACState: pacOn,
			DarkNodeEnabled: dnSnapErr == nil, HostsSuspicious: hosts.SuspiciousCount,
			PersistenceSuspicious: persistSusp, PersistenceNames: persistNames, AVHealthy: avOK,
			AVIssues: avIssues, SelfBinarySHA: selfInt.SHA256, TunnelBlocks: tunnelBlocks,
			BeaconAlerts: beaconCount, CanaryHits: int(canaryHits), NonSysWildcards: nonSysWC, BlockedIPs: blockedList,
		},
	}
}

func (w *IntegrityWatchdog) appendEventsLocked(events []shield.IntegrityTriggerEvent, now int64) []shield.IntegrityTriggerEvent {
	var fresh []shield.IntegrityTriggerEvent
	if len(w.dedupUntil) > 256 {
		w.dedupUntil = map[string]int64{}
	}
	for _, ev := range events {
		k := ev.Code + "|" + ev.Detail
		if until, ok := w.dedupUntil[k]; ok && now < until {
			continue
		}
		w.dedupUntil[k] = now + 60
		w.triggersTotal++
		fresh = append(fresh, ev)
		w.recentTriggers = append([]shield.IntegrityTriggerEvent{ev}, w.recentTriggers...)
	}
	if len(w.recentTriggers) > 40 {
		w.recentTriggers = w.recentTriggers[:40]
	}
	return fresh
}

func (w *IntegrityWatchdog) syncActiveAlertsLocked(events []shield.IntegrityTriggerEvent, cur shield.TelemetryCheckInput, fullScan bool) {
	if w.activeAlerts == nil {
		w.activeAlerts = map[string]shield.IntegrityTriggerEvent{}
	}
	curCodes := make(map[string]bool, len(events))
	for _, ev := range events {
		curCodes[ev.Code] = true
		w.activeAlerts[ev.Code] = ev
	}
	for _, stateless := range []string{"AV_OR_HOSTS_TAMPERED", "ARP_GATEWAY_MISMATCH", "UNSIGNED_TEMP_BINARY"} {
		if !curCodes[stateless] {
			delete(w.activeAlerts, stateless)
		}
	}
	if !curCodes["DNS_TUNNEL_OR_BEACON_SPIKE"] && cur.Payload.BeaconAlerts == 0 && cur.Payload.TunnelBlocks < 5 {
		delete(w.activeAlerts, "DNS_TUNNEL_OR_BEACON_SPIKE")
	}
	if !curCodes["NEW_WILDCARD_EXPOSURE"] && cur.Payload.NonSysWildcards == 0 {
		delete(w.activeAlerts, "NEW_WILDCARD_EXPOSURE")
	}
	if fullScan {
		for _, fullOnly := range []string{"PERSISTENCE_REGRESSION", "SSID_CHANGED", "NEW_LAN_NEIGHBOR"} {
			if !curCodes[fullOnly] {
				delete(w.activeAlerts, fullOnly)
			}
		}
	}
}

// RunCheck evaluates all integrity autodisparadores and captures a signed checkpoint when warranted.
func (w *IntegrityWatchdog) RunCheck(ctx context.Context, reason string, forceCapture, fullScan bool) map[string]any {
	cur := w.collectTelemetry(fullScan)
	now := cur.NowUnix

	w.mu.Lock()
	var prevPayload *shield.SnapshotStatePayload
	var lastSnapTS int64
	if w.lastSnap != nil {
		cp := w.lastSnap.Payload
		prevPayload = &cp
		lastSnapTS = w.lastSnap.Timestamp
	}
	events := shield.EvaluateIntegrityTriggers(prevPayload, cur)
	w.checksTotal++
	w.lastCheckUnix = now
	fresh := w.appendEventsLocked(events, now)
	w.syncActiveAlertsLocked(events, cur, fullScan)
	needSnap := forceCapture || w.lastSnap == nil || len(fresh) > 0 || (now-lastSnapTS >= 300)
	runID, autoContain := w.runID, w.autoContain
	w.mu.Unlock()

	if autoContain && len(fresh) > 0 {
		w.tryAutoContainLockedFree(cur.ActiveSockets)
	}
	if needSnap {
		snapReason := strings.TrimSpace(reason)
		if len(fresh) > 0 {
			snapReason = "trigger:" + fresh[0].Code
		}
		if snap, err := shield.CaptureAndSignSnapshot(w.rt.Config.StateDir, w.rt.Identity.EdPriv, w.rt.Identity.NodeID, runID, snapReason, cur.Payload); err == nil {
			chain, _ := shield.LoadSnapshotChain(w.rt.Config.StateDir)
			ok, _, verifyMsg := shield.VerifySnapshotChain(w.rt.Identity.EdPub, chain)
			w.mu.Lock()
			w.lastSnap = &snap
			w.snapshotsCount = len(chain)
			w.chainVerified = ok
			w.chainReason = verifyMsg
			w.mu.Unlock()
		}
	}
	st := w.Status()
	st["events_fired"] = events
	st["new_events"] = fresh
	return st
}

// ResealSelfBaseline atomically updates self_integrity.json when execute=true and captures a clean checkpoint.
func (w *IntegrityWatchdog) ResealSelfBaseline(ctx context.Context, execute bool) map[string]any {
	res := shield.ResealSelfBinaryIntegrity(w.rt.Config.StateDir, w.rt.Config.SelfBinaryPath, execute)
	if !execute || !res.OK {
		return map[string]any{"simulated": res.Simulated, "resealed": false, "self_integrity": res, "watchdog": w.Status()}
	}
	w.mu.Lock()
	delete(w.activeAlerts, "AV_OR_HOSTS_TAMPERED")
	for k := range w.dedupUntil {
		if strings.HasPrefix(k, "AV_OR_HOSTS_TAMPERED|") {
			delete(w.dedupUntil, k)
		}
	}
	w.mu.Unlock()
	st := w.RunCheck(ctx, "manual:self_baseline_resealed", true, true)
	return map[string]any{"simulated": false, "resealed": true, "self_integrity": res, "watchdog": st}
}

// NotifyCanaryHit records a DECEPTION_CANARY_HIT CRITICAL alert and triggers an immediate signed checkpoint.
func (w *IntegrityWatchdog) NotifyCanaryHit(sourceIP, proto, target, detail string) {
	now := time.Now().Unix()
	ev := shield.IntegrityTriggerEvent{
		ID: fmt.Sprintf("DECEPTION_CANARY_HIT-%d", now), Timestamp: now,
		Code: "DECEPTION_CANARY_HIT", Severity: "CRITICAL",
		Detail:            fmt.Sprintf("Señuelo Canary activado (%s -> %s desde %s): %s", proto, target, sourceIP, detail),
		AutoAction:        "Bloquear IP origen o activar cuarentena Zero NetLoss",
		RollbackCandidate: true,
	}
	var stopCh chan struct{}
	w.mu.Lock()
	if w.activeAlerts == nil {
		w.activeAlerts = map[string]shield.IntegrityTriggerEvent{}
	}
	w.activeAlerts[ev.Code] = ev
	if w.dedupUntil == nil {
		w.dedupUntil = map[string]int64{}
	}
	k := ev.Code + "|" + target
	if until, seen := w.dedupUntil[k]; !seen || now >= until {
		w.dedupUntil[k] = now + 15
		w.triggersTotal++
		w.recentTriggers = append([]shield.IntegrityTriggerEvent{ev}, w.recentTriggers...)
		if len(w.recentTriggers) > 40 {
			w.recentTriggers = w.recentTriggers[:40]
		}
	}
	running := w.running
	if running {
		stopCh = w.stopCh
		w.wg.Add(1)
	}
	w.mu.Unlock()
	if running {
		go func() {
			defer w.wg.Done()
			select {
			case <-stopCh:
				return
			default:
				_ = w.RunCheck(context.Background(), "trigger:DECEPTION_CANARY_HIT", true, false)
			}
		}()
	}
}

// ActiveAlertCodes returns sorted currently active watchdog alert codes.
func (w *IntegrityWatchdog) ActiveAlertCodes() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, 0, len(w.activeAlerts))
	for c := range w.activeAlerts {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// SetAutoContain enables or disables optional autonomous Zero NetLoss P3 convergence containment.
func (w *IntegrityWatchdog) SetAutoContain(enabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.autoContain = enabled
}

func (w *IntegrityWatchdog) tryAutoContainLockedFree(sockets []shield.SocketEntry) {
	conv := shield.EvaluateMicrosegConvergence(w.rt.Shield.OSName, shield.AuditReport{ActiveSockets: sockets}, w.ActiveAlertCodes(), w.rt.Shield.LoadMicrosegRules())
	if conv.ShouldIsolate && strings.TrimSpace(conv.TargetExePath) != "" {
		_ = w.rt.Shield.QuarantineProcessEgress(conv.TargetExePath, conv.TargetRemoteIP, "auto_contain:"+strings.Join(conv.Signals, "+"), true)
	}
}

// RollbackFromLatestSnapshot executes Zero NetLoss anti-attack containment verified against the latest checkpoint.
func (w *IntegrityWatchdog) RollbackFromLatestSnapshot(execute bool) shield.ActionResult {
	w.mu.Lock()
	snap := w.lastSnap
	events := append([]shield.IntegrityTriggerEvent(nil), w.recentTriggers...)
	w.mu.Unlock()
	return shield.ExecuteAntiAttackRollback(w.rt.Shield, events, snap, w.rt.Identity.EdPub, execute)
}

// Status returns live watchdog telemetry, runmark recovery flag, recent triggers, and latest signed snapshot.
func (w *IntegrityWatchdog) Status() map[string]any {
	w.mu.Lock()
	defer w.mu.Unlock()
	var latestID, latestHash string
	var latestSeq uint64
	var latestTS int64
	if w.lastSnap != nil {
		latestID = w.lastSnap.SnapshotID
		latestHash = w.lastSnap.StateHash
		latestSeq = w.lastSnap.Seq
		latestTS = w.lastSnap.Timestamp
	}
	rec := make([]shield.IntegrityTriggerEvent, len(w.recentTriggers))
	copy(rec, w.recentTriggers)
	act := make([]shield.IntegrityTriggerEvent, 0, len(w.activeAlerts))
	for _, ev := range w.activeAlerts {
		act = append(act, ev)
	}
	sort.Slice(act, func(i, j int) bool { return act[i].Code < act[j].Code })
	return map[string]any{
		"running":                 w.running,
		"run_id":                  w.runID,
		"crash_recovery_detected": w.crashRecovered,
		"auto_contain":            w.autoContain,
		"checks_total":            w.checksTotal,
		"triggers_total":          w.triggersTotal,
		"active_alerts_count":     len(act),
		"active_alerts":           act,
		"last_check_unix":         w.lastCheckUnix,
		"snapshots_count":         w.snapshotsCount,
		"chain_verified":          w.chainVerified,
		"chain_reason":            w.chainReason,
		"latest_snapshot_id":      latestID,
		"latest_snapshot_seq":     latestSeq,
		"latest_snapshot_hash":    latestHash,
		"latest_snapshot_ts":      latestTS,
		"recent_triggers":         rec,
	}
}
