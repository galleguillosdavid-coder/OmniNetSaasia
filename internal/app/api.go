package app

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"netpulse/internal/core"
	"netpulse/internal/dns"
	"netpulse/internal/mesh"
	"netpulse/internal/probe"
	"netpulse/internal/proxy"
	"netpulse/internal/shield"
)

//go:embed web/*
var embeddedWebFS embed.FS

// Config configures ports, paths, and policy flags for NetPulse Runtime.
type Config struct {
	StateDir       string
	APIHost        string
	APIPort        int
	DNSHost        string
	DNSPort        int
	SOCKS5Host     string
	SOCKS5Port     int
	MeshHost       string
	MeshPort       int
	DNSSECEnforced bool
	AuthToken      string
	AgentIsolated  bool
	SelfBinaryPath string
}

// DefaultConfig returns sensible defaults rooted under ~/.netpulse_state.
func DefaultConfig() Config {
	home, _ := os.UserHomeDir()
	sd := os.Getenv("IPVN7_STATE_DIR")
	if strings.TrimSpace(sd) == "" {
		sd = filepath.Join(home, ".netpulse_state")
	}
	return Config{
		StateDir: sd, APIHost: "127.0.0.1", APIPort: 8770,
		DNSHost: "127.0.0.1", DNSPort: 53553,
		SOCKS5Host: "127.0.0.1", SOCKS5Port: 1080,
		MeshHost: "0.0.0.0", MeshPort: 51877,
		AuthToken: strings.TrimSpace(os.Getenv("IPVN7_API_TOKEN")),
	}
}

// Runtime owns all unified NetPulse subsystems cleanly.
type Runtime struct {
	Config   Config
	Identity *mesh.NodeIdentity
	Peers    *mesh.PeerRegistry
	Feeds    *dns.ThreatFeedManager
	DNS      *dns.DNSGuardServer
	Proxy    *proxy.Socks5GatewayServer
	Shield   *shield.EndpointShield
	Immunity *mesh.CollectiveImmunityEngine
	Mesh     *mesh.MeshNode
	AI       *AIAssistant
	Watchdog *IntegrityWatchdog
	Canary   *shield.CanaryShield

	mu          sync.RWMutex
	lastProbe   map[string]any
	lastAudit   *shield.AuditReport
	lastAuditAt time.Time
	signalHits  map[string]int
}

func (r *Runtime) cachedAuditReport(ttl time.Duration) shield.AuditReport {
	r.mu.RLock()
	if r.lastAudit != nil && time.Since(r.lastAuditAt) < ttl {
		rep := *r.lastAudit
		r.mu.RUnlock()
		return rep
	}
	r.mu.RUnlock()
	rep := r.Shield.RunAudit(r.Feeds.CollectiveBlockedIPs())
	r.mu.Lock()
	copyRep := rep
	r.lastAudit = &copyRep
	r.lastAuditAt = time.Now()
	r.mu.Unlock()
	return rep
}

// NewRuntime instantiates all NetPulse modules sharing one StateDir.
func NewRuntime(cfg Config) (*Runtime, error) {
	if cfg.StateDir == "" {
		cfg = DefaultConfig()
	}
	if cfg.AgentIsolated && strings.TrimSpace(cfg.AuthToken) == "" {
		cfg.AuthToken = RandomBoundaryNonce(16)
	}
	id, err := mesh.LoadOrCreateIdentity(cfg.StateDir, "")
	if err != nil {
		return nil, err
	}
	peers := mesh.NewPeerRegistry(cfg.StateDir)
	feeds := dns.NewThreatFeedManager(cfg.StateDir)
	guard := dns.NewDNSGuardServer(feeds, cfg.DNSSECEnforced)
	syncOverlayDNS(guard, id, peers)
	socks := proxy.NewSocks5GatewayServer(guard, false)
	sh := shield.NewEndpointShield(cfg.StateDir)
	imm := mesh.NewCollectiveImmunityEngine(cfg.StateDir, id, peers, feeds, guard, 1)
	mn := mesh.NewMeshNode(id, peers, imm)
	ai := NewAIAssistant(cfg.StateDir)
	rt := &Runtime{
		Config: cfg, Identity: id, Peers: peers, Feeds: feeds,
		DNS: guard, Proxy: socks, Shield: sh, Immunity: imm, Mesh: mn, AI: ai,
	}
	rt.Watchdog = NewIntegrityWatchdog(rt)
	rt.Canary = shield.NewCanaryShield(func(h shield.CanaryHit) {
		if rt.Watchdog != nil {
			rt.Watchdog.NotifyCanaryHit(h.RemoteIP, h.Protocol, fmt.Sprintf(":%d (%s)", h.TargetPort, h.DecoyKind), h.Reason)
		}
	})
	guard.OnCanaryHit = func(dom, clientIP, qtype string) {
		if rt.Watchdog != nil {
			rt.Watchdog.NotifyCanaryHit(clientIP, qtype, dom, "DNS .canary.ipv7")
		}
	}
	return rt, nil
}

// StartServices boots DNS Guard, SOCKS5 Gateway, optional P2P Mesh, integrity watchdog, and async threat feeds.
func (r *Runtime) StartServices(refreshFeeds, enableMesh bool) map[string]any {
	errs := map[string]string{}
	if _, _, err := r.DNS.Start(r.Config.DNSHost, r.Config.DNSPort, true); err != nil {
		errs["dns"] = err.Error()
	}
	if _, _, err := r.Proxy.Start(r.Config.SOCKS5Host, r.Config.SOCKS5Port, true); err != nil {
		errs["socks5"] = err.Error()
	}
	if enableMesh {
		if _, _, err := r.Mesh.Start(r.Config.MeshHost, r.Config.MeshPort); err != nil {
			errs["mesh"] = err.Error()
		}
	}
	if r.Watchdog != nil {
		r.Watchdog.Start(45 * time.Second)
	}
	if refreshFeeds {
		go r.Feeds.Refresh(context.Background(), nil)
	}
	return map[string]any{"errors": errs, "dns": r.DNS.Status(), "socks5": r.Proxy.Status(), "mesh": r.Mesh.Status()}
}

// StopServices gracefully stops background listeners and the autonomous watchdog.
func (r *Runtime) StopServices() {
	if r.Watchdog != nil {
		r.Watchdog.Stop()
	}
	if r.Canary != nil {
		_ = r.Canary.Stop()
	}
	r.Proxy.Stop()
	r.DNS.Stop()
	r.Mesh.Stop()
}

// ComputeCyberScore calculates a unified 0..100 Cibersegurito score across host, network, and PQC defenses.
func (r *Runtime) ComputeCyberScore(dnsSt, sxSt, wdSt map[string]any, pacOn bool, lp map[string]any) map[string]any {
	score := 100
	if run, _ := dnsSt["running"].(bool); !run {
		score -= 15
	}
	if tb, _ := dnsSt["tunnel_blocks"].(int64); tb > 0 {
		score -= min(10, int(tb)*2)
	}
	if beacons, ok := dnsSt["beacon_alerts"].([]core.BeaconAlert); ok && len(beacons) > 0 {
		score -= min(15, len(beacons)*5)
	}
	if run, _ := sxSt["running"].(bool); !run {
		score -= 10
	}
	if !pacOn {
		score -= 3
	}
	score -= scoreWatchdogAndHost(r, wdSt, lp)
	score = max(0, min(100, score))
	grade, label := gradeCyberScore(score)
	return map[string]any{"score": score, "grade": grade, "label": label}
}

func scoreWatchdogAndHost(r *Runtime, wdSt, lp map[string]any) int {
	pen := 0
	if wdSt != nil {
		if chOK, _ := wdSt["chain_verified"].(bool); !chOK {
			pen += 15
		}
		if actCnt, hasAct := wdSt["active_alerts_count"].(int); hasAct && actCnt > 0 {
			pen += min(15, actCnt*8)
		} else if trigs, _ := wdSt["triggers_total"].(int64); trigs > 0 {
			pen += min(15, int(trigs)*3)
		}
	}
	if r.Watchdog != nil {
		r.Watchdog.mu.Lock()
		snap := r.Watchdog.lastSnap
		r.Watchdog.mu.Unlock()
		if snap != nil {
			if strings.EqualFold(snap.Payload.GatewayPinStatus, "MISMATCH") {
				pen += 20
			}
			if !snap.Payload.AVHealthy || snap.Payload.HostsSuspicious > 0 {
				pen += 10
			}
		}
	}
	if lp != nil {
		if diag, ok := lp["diagnosis"].(core.CausalDiagnosis); ok && diag.HealthScore > 0 && diag.HealthScore < 85 {
			pen += min(10, (85-diag.HealthScore)/3)
		}
	}
	return pen
}

func gradeCyberScore(score int) (string, string) {
	switch {
	case score < 60:
		return "D", "RIESGO"
	case score < 75:
		return "C", "ATENCION"
	case score < 90:
		return "B", "PROTEGIDO"
	case score < 96:
		return "A", "SEGURO"
	default:
		return "A+", "BLINDADO"
	}
}

// StatusPayload builds the unified JSON telemetry snapshot for UI, CLI, and SSE.
func (r *Runtime) StatusPayload() map[string]any {
	pacOn, _ := r.Shield.GetSystemPACState()
	r.mu.RLock()
	lp := r.lastProbe
	r.mu.RUnlock()
	dnsSt, sxSt := r.DNS.Status(), r.Proxy.Status()
	var wdSt map[string]any
	if r.Watchdog != nil {
		wdSt = r.Watchdog.Status()
	}
	return map[string]any{
		"node_id":              r.Identity.NodeID,
		"ipv6_addr":            r.Identity.IPv6Addr,
		"ipv4_hint":            r.Identity.IPv4Hint,
		"pqc_algorithm":        "X25519+ML-KEM-768+Ed25519",
		"pac_enabled":          pacOn,
		"dns":                  dnsSt,
		"socks5":               sxSt,
		"socks5_recent_blocks": r.Proxy.RecentBlocks(20),
		"feeds":                r.Feeds.Stats(),
		"mesh":                 r.Mesh.Status(),
		"watchdog":             wdSt,
		"canary":               r.canaryStatusSafe(),
		"microseg_rules_count": len(r.Shield.LoadMicrosegRules()),
		"oob_isolated":         r.Config.AgentIsolated,
		"auth_enforced":        r.Config.AuthToken != "",
		"cyber_score":          r.ComputeCyberScore(dnsSt, sxSt, wdSt, pacOn, lp),
		"last_probe":           lp,
	}
}

// InspectKernelAndKeystoreReport builds the unified P5 Kernel observability, Hardware Keystore, and OOB isolation posture.
func (r *Runtime) InspectKernelAndKeystoreReport(burstInterval time.Duration) map[string]any {
	kern := r.Shield.InspectKernelTelemetry(3, burstInterval)
	ks := mesh.InspectKeystorePosture(r.Config.StateDir)
	return map[string]any{
		"kernel":   kern,
		"keystore": ks,
		"oob_isolation": map[string]any{
			"enabled":       r.Config.AgentIsolated,
			"auth_enforced": r.Config.AuthToken != "",
			"ui_disabled":   r.Config.AgentIsolated,
			"plane":         map[bool]string{true: "oob-isolated", false: "local-control"}[r.Config.AgentIsolated],
		},
	}
}

// RunCausalProbe measures real RTT, Bufferbloat, QUIC/DoQ, DNS, MTU & Wi-Fi and classifies root cause.
func (r *Runtime) RunCausalProbe(ctx context.Context) map[string]any {
	rep := probe.RunQuickDiagnostic(ctx, "")
	audit := r.Shield.RunAudit(r.Feeds.CollectiveBlockedIPs())
	var wifiPct int
	var wifiBand string
	if audit.WiFi.Primary != nil {
		wifiPct = audit.WiFi.Primary.SignalPct
		wifiBand = audit.WiFi.Primary.Band
	}
	diag := core.DiagnoseCausalBottleneck(core.TelemetrySnapshot{
		IdlePingMs:        rep.Bufferbloat.IdleAvgMs,
		LoadedPingMs:      rep.Bufferbloat.LoadedAvgMs,
		JitterMs:          rep.Bufferbloat.JitterMs,
		PacketLossPct:     rep.Bufferbloat.PacketLossPct,
		DNSLatencyMs:      rep.FastestDNSMs,
		QUICReachable:     rep.HTTP3QUIC.Reachable,
		PathMTUBytes:      rep.PathMTU,
		WiFiConnected:     audit.WiFi.Connected,
		WiFiSignalPct:     wifiPct,
		WiFiBand:          wifiBand,
		WiFiWeak:          audit.WiFi.WeakDetected,
		SuspiciousTempPID: len(audit.TempProcesses),
		WildcardListeners: audit.WildcardListeners,
		ARPAnomalies:      len(audit.ARP.Anomalies),
	})
	res := map[string]any{"report": rep, "diagnosis": diag}
	r.mu.Lock()
	r.lastProbe = res
	r.mu.Unlock()
	return res
}

func writeJSON(w http.ResponseWriter, code int, val any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(val)
}

func drainBody(r *http.Request) {
	if r != nil && r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 16*1024))
		_ = r.Body.Close()
	}
}

func decodeBody(r *http.Request, dst any) error {
	defer drainBody(r)
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 256*1024))
	return dec.Decode(dst)
}

func isLoopbackHostHeader(hostPort string) bool {
	h := strings.TrimSpace(hostPort)
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	low := strings.ToLower(strings.TrimRight(h, "."))
	if low == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(low)
	return err == nil && addr.IsLoopback()
}

func isAllowedBrowserRequest(req *http.Request) (int, string) {
	if !isLoopbackHostHeader(req.Host) {
		return http.StatusForbidden, "forbidden_host"
	}
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		return 0, ""
	}
	if sfs := strings.ToLower(strings.TrimSpace(req.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return http.StatusForbidden, "csrf_blocked"
	}
	if orig := strings.TrimSpace(req.Header.Get("Origin")); orig != "" {
		u, err := url.Parse(orig)
		if err != nil || !isLoopbackHostHeader(u.Host) {
			return http.StatusForbidden, "csrf_blocked"
		}
	} else if ref := strings.TrimSpace(req.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || !isLoopbackHostHeader(u.Host) {
			return http.StatusForbidden, "csrf_blocked"
		}
	}
	return 0, ""
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

func (r *Runtime) authWrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		setSecurityHeaders(w)
		if r.Config.AgentIsolated {
			w.Header().Set("X-NetPulse-Plane", "oob-isolated")
		}
		if code, errCode := isAllowedBrowserRequest(req); code != 0 {
			writeJSON(w, code, map[string]string{"error": errCode})
			return
		}
		if r.Config.AuthToken != "" {
			got := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(r.Config.AuthToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, req)
		// Drain tiny unread POST bodies (e.g. "{}" on /api/probe/run) so Connection:close never triggers WinSock RST 10054.
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, 64*1024))
		}
	}
}

// Handler exposes the complete HTTP/SSE API, embedded Dashboard UI, and /proxy.pac.
func (r *Runtime) Handler() http.Handler {
	mux := http.NewServeMux()
	webSub, _ := fs.Sub(embeddedWebFS, "web")
	fileSrv := http.FileServer(http.FS(webSub))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, req *http.Request) {
		setSecurityHeaders(w)
		if r.Config.AgentIsolated {
			w.Header().Set("X-NetPulse-Plane", "oob-isolated")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "ui_disabled_in_oob_isolated_mode"})
			return
		}
		if !isLoopbackHostHeader(req.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_host"})
			return
		}
		if req.URL.Path != "/" && req.URL.Path != "/app.js" && req.URL.Path != "/manifest.webmanifest" {
			http.NotFound(w, req)
			return
		}
		if req.URL.Path == "/manifest.webmanifest" {
			w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
		}
		fileSrv.ServeHTTP(w, req)
	})
	mux.HandleFunc("GET /proxy.pac", func(w http.ResponseWriter, req *http.Request) {
		setSecurityHeaders(w)
		if r.Config.AgentIsolated {
			w.Header().Set("X-NetPulse-Plane", "oob-isolated")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "ui_disabled_in_oob_isolated_mode"})
			return
		}
		if !isLoopbackHostHeader(req.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_host"})
			return
		}
		st := r.Proxy.Status()
		port, _ := st["port"].(int)
		if port <= 0 {
			port = r.Config.SOCKS5Port
		}
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		_, _ = w.Write([]byte(proxy.BuildPACScript(r.Config.SOCKS5Host, port)))
	})
	r.registerAPIRoutes(mux)
	return mux
}

type apiRouteSpec struct {
	pattern string
	handler http.HandlerFunc
}

func (r *Runtime) mountAuthRoutes(mux *http.ServeMux, routes []apiRouteSpec) {
	for _, rt := range routes {
		mux.HandleFunc(rt.pattern, r.authWrap(rt.handler))
	}
}

func (r *Runtime) registerAPIRoutes(mux *http.ServeMux) {
	r.mountAuthRoutes(mux, r.coreTelemetryRoutes())
	r.mountAuthRoutes(mux, r.adminControlRoutes())
}

func (r *Runtime) coreTelemetryRoutes() []apiRouteSpec {
	return []apiRouteSpec{
		{"GET /api/status", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, r.StatusPayload()) }},
		{"GET /api/events", r.handleSSE},
		{"GET /api/probe/last", func(w http.ResponseWriter, _ *http.Request) {
			r.mu.RLock()
			lp := r.lastProbe
			r.mu.RUnlock()
			writeJSON(w, http.StatusOK, lp)
		}},
		{"POST /api/probe/run", func(w http.ResponseWriter, req *http.Request) {
			drainBody(req)
			writeJSON(w, http.StatusOK, r.RunCausalProbe(req.Context()))
		}},
		{"GET /api/shield/audit", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, r.Shield.RunAudit(r.Feeds.CollectiveBlockedIPs()))
		}},
		{"GET /api/shield/persistence", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, r.Shield.InspectPersistence())
		}},
		{"GET /api/shield/defense", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, r.Shield.RunDefenseAudit()) }},
		{"GET /api/shield/lan-iot", func(w http.ResponseWriter, req *http.Request) {
			writeJSON(w, http.StatusOK, r.Shield.ScanLANAndIoT(req.Context(), req.URL.Query().Get("prewarm") != "0", req.URL.Query().Get("ssdp") != "0"))
		}},
		{"GET /api/mobile/profile", r.handleMobileProfile},
		{"GET /api/router/wizard", r.handleRouterWizard},
		{"POST /api/router/wizard", r.handleRouterWizard},
		{"GET /api/proxy/ja4", r.handleProxyJA4},
		{"POST /api/proxy/ja4", r.handleProxyJA4},
		{"GET /api/snapshot", r.handleSnapshot},
		{"POST /api/snapshot", r.handleSnapshot},
		{"GET /api/shield/canary", r.handleCanary},
		{"GET /api/shield/microseg", r.handleMicroseg},
		{"GET /api/shield/attack-graph", r.handleAttackGraph},
		{"GET /api/shield/kernel-oob", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, r.InspectKernelAndKeystoreReport(60*time.Millisecond))
		}},
		{"GET /api/dns/health", r.handleDNSHealth},
		{"GET /api/mesh/info", r.handleMeshInfo},
		{"GET /api/ai/config", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, r.AI.ConfigSummary()) }},
	}
}

func (r *Runtime) adminControlRoutes() []apiRouteSpec {
	return []apiRouteSpec{
		{"POST /api/shield/av", r.handleAVOptimize},
		{"POST /api/shield/canary", r.handleCanary},
		{"POST /api/shield/microseg", r.handleMicroseg},
		{"POST /api/shield/attack-graph", r.handleAttackGraph},
		{"POST /api/shield/darknode", r.handleDarkNode},
		{"POST /api/shield/self-baseline", r.handleSelfBaseline},
		{"POST /api/shield/optimize", r.handleOptimize},
		{"POST /api/shield/pac", r.handlePAC},
		{"POST /api/shield/dns", r.handleSysDNS},
		{"POST /api/shield/block-ip", r.handleBlockIP},
		{"POST /api/shield/gateway-pin", r.handleGatewayPin},
		{"POST /api/dns/cache/clear", func(w http.ResponseWriter, req *http.Request) {
			drainBody(req)
			r.DNS.ClearCache(true)
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "dns": r.DNS.Status()})
		}},
		{"POST /api/dns/check", r.handleDNSCheck},
		{"POST /api/dns/rules", r.handleDNSRules},
		{"POST /api/dns/refresh", func(w http.ResponseWriter, req *http.Request) {
			drainBody(req)
			res := r.Feeds.Refresh(req.Context(), nil)
			r.DNS.ClearCache(true)
			writeJSON(w, http.StatusOK, res)
		}},
		{"POST /api/socks5/evaluate", r.handleSocksEval},
		{"POST /api/mesh/peers", r.handleMeshPeers},
		{"POST /api/ai/config", r.handleAIConfig},
		{"POST /api/ai/chat", r.handleAIChat},
		{"POST /api/ai/execute", r.handleAIExecute},
	}
}

func (r *Runtime) handleDNSHealth(w http.ResponseWriter, req *http.Request) {
	offline := req.URL.Query().Get("offline") == "1"
	ups := r.DNS.ProbeEncryptedUpstreams(offline)
	if ddrIP := strings.TrimSpace(req.URL.Query().Get("ddr_ip")); !offline && ddrIP != "" {
		ups["ddr_probe"] = r.DNS.VerifyResolverDDR(ddrIP, nil)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"upstreams":    ups,
		"os_readiness": r.Shield.InspectEncryptedDNSReadiness(),
	})
}

func (r *Runtime) handleSSE(w http.ResponseWriter, req *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	t := time.NewTicker(2500 * time.Millisecond)
	defer t.Stop()
	send := func() {
		b, _ := json.Marshal(r.StatusPayload())
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		fl.Flush()
	}
	send()
	for {
		select {
		case <-req.Context().Done():
			return
		case <-t.C:
			send()
		}
	}
}

func (r *Runtime) handleOptimize(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Action  string `json:"action"`
		Execute bool   `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Action == "rollback" {
		writeJSON(w, http.StatusOK, r.Shield.RollbackNetworkOptimizations(body.Execute))
		return
	}
	writeJSON(w, http.StatusOK, r.Shield.ApplyNetworkOptimizations(body.Execute))
}

func (r *Runtime) handlePAC(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
		Execute bool `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Enabled {
		pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", r.Config.APIPort)
		writeJSON(w, http.StatusOK, r.Shield.EnableSystemPACProxy(pacURL, body.Execute))
		return
	}
	writeJSON(w, http.StatusOK, r.Shield.RestoreSystemPACProxy(body.Execute))
}

func (r *Runtime) handleSysDNS(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Enabled bool   `json:"enabled"`
		Execute bool   `json:"execute"`
		Iface   string `json:"iface"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Enabled {
		port, _ := r.DNS.Status()["port"].(int)
		writeJSON(w, http.StatusOK, r.Shield.EnableSystemDNSGuard(body.Iface, "127.0.0.1", port, body.Execute))
		return
	}
	writeJSON(w, http.StatusOK, r.Shield.RestoreSystemDNS(body.Execute))
}

func (r *Runtime) handleBlockIP(w http.ResponseWriter, req *http.Request) {
	var body struct {
		IP      string `json:"ip"`
		Reason  string `json:"reason"`
		Execute bool   `json:"execute"`
		Unblock bool   `json:"unblock"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Unblock {
		writeJSON(w, http.StatusOK, r.Shield.UnblockIP(body.IP, body.Execute))
		return
	}
	writeJSON(w, http.StatusOK, r.Shield.BlockIP(body.IP, body.Reason, body.Execute))
}

func (r *Runtime) handleGatewayPin(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Execute bool `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, r.Shield.ResetGatewayPin(body.Execute))
}

func (r *Runtime) handleAVOptimize(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Execute bool `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, r.Shield.OptimizeAVPosture(body.Execute))
}

func (r *Runtime) handleDarkNode(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Enable  bool  `json:"enable"`
		Ports   []int `json:"ports"`
		Execute bool  `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, r.Shield.DarkNodeEgressOnly(body.Ports, body.Enable, body.Execute))
}

func (r *Runtime) handleSelfBaseline(w http.ResponseWriter, req *http.Request) {
	if r.Watchdog == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "watchdog unavailable"})
		return
	}
	var body struct {
		Execute bool `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, r.Watchdog.ResealSelfBaseline(req.Context(), body.Execute))
}

func (r *Runtime) handleDNSCheck(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Target string `json:"target"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, r.DNS.CheckDomain(body.Target))
}

func (r *Runtime) handleDNSRules(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Action string `json:"action"`
		Domain string `json:"domain"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var err error
	switch body.Action {
	case "allow":
		err = r.Feeds.AddCustomAllow(body.Domain)
	case "block":
		err = r.Feeds.AddCustomBlock(body.Domain)
	case "remove":
		err = r.Feeds.RemoveCustomRule(body.Domain)
	default:
		err = fmt.Errorf("unknown action: %s", body.Action)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	r.DNS.ClearCache(true)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "domain": body.Domain, "action": body.Action})
}

func (r *Runtime) handleSocksEval(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Target string `json:"target"`
		Port   int    `json:"port"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Port == 0 {
		body.Port = 443
	}
	ok, reason, cands := r.Proxy.Policy.EvaluateCandidates(body.Target, body.Port)
	pinned := ""
	if len(cands) > 0 {
		pinned = cands[0].IP
	}
	writeJSON(w, http.StatusOK, map[string]any{"allowed": ok, "reason": reason, "pinned_ip": pinned, "candidates": cands})
}

func (r *Runtime) handleMeshInfo(w http.ResponseWriter, req *http.Request) {
	out := map[string]any{
		"card":    r.Identity.ExportCard("", fmt.Sprintf("127.0.0.1:%d", r.Config.MeshPort)),
		"peers":   r.Peers.List(),
		"mesh":    r.Mesh.Status(),
		"wintun":  mesh.DetectWintun(r.Shield.Bridge.IsAdmin()),
		"wg_conf": mesh.GenerateWireGuardConfig(r.Identity, r.Config.MeshPort, r.Peers.List()),
	}
	if req.URL.Query().Get("pqc") == "1" {
		out["pqc_self_test"] = mesh.PQCSelfTest()
	}
	writeJSON(w, http.StatusOK, out)
}

func (r *Runtime) handleMeshPeers(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Action string        `json:"action"`
		NodeID string        `json:"node_id"`
		Card   mesh.PeerCard `json:"card"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Action == "remove" {
		removed := r.Peers.Remove(body.NodeID)
		syncOverlayDNS(r.DNS, r.Identity, r.Peers)
		writeJSON(w, http.StatusOK, map[string]any{"removed": removed})
		return
	}
	if err := r.Peers.Add(body.Card); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	syncOverlayDNS(r.DNS, r.Identity, r.Peers)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "peers": r.Peers.List()})
}

func syncOverlayDNS(guard *dns.DNSGuardServer, id *mesh.NodeIdentity, peers *mesh.PeerRegistry) {
	if selfAddrs := parseOverlayAddrs(id.IPv4Hint, id.IPv6Addr); len(selfAddrs) > 0 {
		guard.RegisterOverlayHost("self.ipv7", selfAddrs)
	}
	for _, p := range peers.List() {
		name := strings.TrimSpace(strings.ToLower(p.Name))
		if paddrs := parseOverlayAddrs(p.IPv4Hint, p.IPv6Addr); name != "" && len(paddrs) > 0 {
			guard.RegisterOverlayHost(name+".ipv7", paddrs)
		}
	}
}

func parseOverlayAddrs(vals ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range vals {
		if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func (r *Runtime) handleAIConfig(w http.ResponseWriter, req *http.Request) {
	var body struct {
		APIKey         string `json:"api_key"`
		Model          string `json:"model"`
		Endpoint       string `json:"endpoint"`
		ClearKey       bool   `json:"clear_key"`
		OllamaEnabled  *bool  `json:"ollama_enabled"`
		OllamaEndpoint string `json:"ollama_endpoint"`
		OllamaModel    string `json:"ollama_model"`
		StrictNonce    *bool  `json:"strict_nonce"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := r.AI.UpdateConfig(body.APIKey, body.Model, body.Endpoint, body.ClearKey); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.OllamaEnabled != nil || strings.TrimSpace(body.OllamaEndpoint) != "" || strings.TrimSpace(body.OllamaModel) != "" {
		if err := r.AI.UpdateOllamaConfig(body.OllamaEnabled, body.OllamaEndpoint, body.OllamaModel); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if body.StrictNonce != nil {
		if err := r.AI.SetStrictNonce(*body.StrictNonce); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, r.AI.ConfigSummary())
}

func (r *Runtime) handleRouterWizard(w http.ResponseWriter, req *http.Request) {
	need := strings.TrimSpace(req.URL.Query().Get("need"))
	verify := req.URL.Query().Get("verify") == "1"
	if req.Method == http.MethodPost && req.Body != nil {
		var body struct {
			Need        string `json:"need"`
			VerifyProbe bool   `json:"verify_probe"`
		}
		if decodeBody(req, &body) == nil {
			if strings.TrimSpace(body.Need) != "" {
				need = body.Need
			}
			verify = verify || body.VerifyProbe
		}
	}
	writeJSON(w, http.StatusOK, r.BuildRouterWizard(req.Context(), need, verify))
}

func (r *Runtime) handleProxyJA4(w http.ResponseWriter, req *http.Request) {
	hexIn := req.URL.Query().Get("hex")
	host := req.URL.Query().Get("host")
	port := 443
	if req.Method == http.MethodPost && req.Body != nil {
		var body struct {
			Hex  string `json:"hex"`
			Host string `json:"host"`
			Port int    `json:"port"`
		}
		if decodeBody(req, &body) == nil {
			if body.Hex != "" {
				hexIn = body.Hex
			}
			if body.Host != "" {
				host = body.Host
			}
			if body.Port > 0 {
				port = body.Port
			}
		}
	}
	writeJSON(w, http.StatusOK, r.InspectJA4Telemetry(hexIn, host, port))
}

func (r *Runtime) handleAIChat(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Prompt   string      `json:"prompt"`
		History  []aiChatMsg `json:"history"`
		AutoRead *bool       `json:"auto_read"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(body.Prompt) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "prompt required"})
		return
	}
	autoRead := true
	if body.AutoRead != nil {
		autoRead = *body.AutoRead
	}
	writeJSON(w, http.StatusOK, r.ChatWithAI(req.Context(), body.Prompt, body.History, autoRead))
}

func (r *Runtime) handleAIExecute(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Actions          []AIAction `json:"actions"`
		ExecuteMutations bool       `json:"execute_mutations"`
		ConfirmNonce     string     `json:"confirm_nonce"`
		StrictNonce      bool       `json:"strict_nonce"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if len(body.Actions) > 5 {
		body.Actions = body.Actions[:5]
	}
	safeActs, blockedActs := filterInjectedActions(body.Actions)
	if len(blockedActs) > 0 {
		r.AI.recordGuardEvent(0, len(blockedActs), blockedActs)
		writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "error": "agent_guard_prompt_injection_blocked", "blocked": blockedActs})
		return
	}
	if body.ExecuteMutations && (strings.TrimSpace(body.ConfirmNonce) != "" || body.StrictNonce || r.AI.IsStrictNonce()) {
		if err := r.AI.ValidateAndConsumeConfirmNonce(body.ConfirmNonce, safeActs); err != nil {
			r.AI.recordGuardEvent(0, 1, []string{err.Error()})
			writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "error": err.Error()})
			return
		}
	}
	results := make([]AIExecResult, 0, len(safeActs))
	allOK := len(safeActs) > 0
	for _, act := range safeActs {
		res := r.dispatchAICommand(req.Context(), act, body.ExecuteMutations)
		results = append(results, res)
		if !res.OK {
			allOK = false
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": allOK, "results": results, "status": r.StatusPayload(), "agent_guard": r.AI.GuardSummary()})
}

func (r *Runtime) handleMobileProfile(w http.ResponseWriter, req *http.Request) {
	wgConf := mesh.GenerateWireGuardConfig(r.Identity, r.Config.MeshPort, r.Peers.List())
	nonce := strings.TrimSpace(req.URL.Query().Get("nonce"))
	bundle := mesh.BuildMobileOnboardingBundle(r.Identity, "https://cloudflare-dns.com/dns-query", "one.one.one.one", wgConf, nonce)
	if strings.EqualFold(req.URL.Query().Get("format"), "mobileconfig") {
		w.Header().Set("Content-Type", "application/x-apple-aspen-config; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="NetPulse-DoH.mobileconfig"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(bundle.AppleMobileCfg))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"platform": shield.InspectHostPlatform(),
		"mobile":   bundle,
	})
}

func (r *Runtime) handleSnapshot(w http.ResponseWriter, req *http.Request) {
	if r.Watchdog == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "watchdog unavailable"})
		return
	}
	if req.Method == http.MethodGet {
		if req.URL.Query().Get("verify") == "1" {
			st := r.Watchdog.RunCheck(req.Context(), "api_verify", true, true)
			chain, _ := shield.LoadSnapshotChain(r.Config.StateDir)
			st["chain"] = chain
			writeJSON(w, http.StatusOK, st)
			return
		}
		st := r.Watchdog.Status()
		chain, _ := shield.LoadSnapshotChain(r.Config.StateDir)
		st["chain"] = chain
		writeJSON(w, http.StatusOK, st)
		return
	}
	var body struct {
		Action  string `json:"action"` // "capture", "check", "rollback"
		Reason  string `json:"reason"`
		Execute bool   `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	switch strings.ToLower(strings.TrimSpace(body.Action)) {
	case "", "capture":
		writeJSON(w, http.StatusOK, r.Watchdog.RunCheck(req.Context(), body.Reason, true, true))
	case "check":
		writeJSON(w, http.StatusOK, r.Watchdog.RunCheck(req.Context(), body.Reason, false, true))
	case "rollback":
		writeJSON(w, http.StatusOK, r.Watchdog.RollbackFromLatestSnapshot(body.Execute))
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown snapshot action: " + body.Action})
	}
}

func (r *Runtime) canaryStatusSafe() shield.CanaryStatus {
	if r.Canary == nil {
		return shield.CanaryStatus{}
	}
	return r.Canary.Status()
}

func (r *Runtime) handleCanary(w http.ResponseWriter, req *http.Request) {
	if r.Canary == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "canary unavailable"})
		return
	}
	if req.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, r.Canary.Status())
		return
	}
	var body struct {
		Action  string `json:"action"`
		Ports   []int  `json:"ports"`
		Execute bool   `json:"execute"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	act := strings.ToLower(strings.TrimSpace(body.Action))
	if act == "" || act == "status" {
		writeJSON(w, http.StatusOK, r.Canary.Status())
		return
	}
	if !body.Execute {
		writeJSON(w, http.StatusOK, map[string]any{"simulated": true, "action": act, "ports": body.Ports, "status": r.Canary.Status()})
		return
	}
	if act == "stop" {
		writeJSON(w, http.StatusOK, r.Canary.Stop())
		return
	}
	writeJSON(w, http.StatusOK, r.Canary.Start("127.0.0.1", body.Ports))
}

func (r *Runtime) handleMicroseg(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodGet {
		audit := r.cachedAuditReport(10 * time.Second)
		writeJSON(w, http.StatusOK, r.Shield.InspectMicrosegState(audit, r.Watchdog.ActiveAlertCodes()))
		return
	}
	var body struct {
		Action   string `json:"action"` // "status", "quarantine", "vpatch", "release", "auto_contain"
		ExePath  string `json:"exe_path"`
		RemoteIP string `json:"remote_ip"`
		Port     int    `json:"port"`
		ID       string `json:"id"`
		Reason   string `json:"reason"`
		Execute  bool   `json:"execute"`
		Enabled  bool   `json:"enabled"`
	}
	if err := decodeBody(req, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	switch strings.ToLower(strings.TrimSpace(body.Action)) {
	case "", "status":
		audit := r.cachedAuditReport(10 * time.Second)
		writeJSON(w, http.StatusOK, r.Shield.InspectMicrosegState(audit, r.Watchdog.ActiveAlertCodes()))
	case "quarantine":
		writeJSON(w, http.StatusOK, r.Shield.QuarantineProcessEgress(body.ExePath, body.RemoteIP, body.Reason, body.Execute))
	case "vpatch":
		writeJSON(w, http.StatusOK, r.Shield.VirtualPatchPort(body.Port, body.Reason, body.Execute))
	case "release":
		writeJSON(w, http.StatusOK, r.Shield.ReleaseMicrosegRule(body.ID, body.Execute))
	case "auto_contain":
		if body.Execute {
			r.Watchdog.SetAutoContain(body.Enabled)
		}
		writeJSON(w, http.StatusOK, map[string]any{"simulated": !body.Execute, "watchdog": r.Watchdog.Status()})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown microseg action: " + body.Action})
	}
}

func (r *Runtime) handleAttackGraph(w http.ResponseWriter, req *http.Request) {
	l2 := req.URL.Query().Get("l2") == "1"
	l3 := req.URL.Query().Get("l3") == "1"
	if req.Method == http.MethodPost && req.Body != nil {
		var body struct {
			L2Edge     bool `json:"l2_edge"`
			L3Forensic bool `json:"l3_forensic"`
		}
		if decodeBody(req, &body) == nil {
			l2 = l2 || body.L2Edge
			l3 = l3 || body.L3Forensic
		}
	}
	writeJSON(w, http.StatusOK, r.BuildLiveAttackGraph(req.Context(), l2, l3))
}
