package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"netpulse/internal/core"
	"netpulse/internal/shield"
)

// requireLiveHost reports whether live host/network steps must run: they are skipped in -short
// mode so the fast suite stays deterministic (no WMI/AV, registry scan, registry probes or real ping).
func requireLiveHost(t *testing.T, step string) bool {
	t.Helper()
	if testing.Short() {
		t.Logf("netpulse: paso live %q omitido en modo -short", step)
		return false
	}
	return true
}

func newTestRuntime(t *testing.T, authToken string) *Runtime {
	t.Helper()
	stateDir := t.TempDir()
	// Binario falso diminuto: evita hashear el binario de test completo en cada chequeo de auto-integridad.
	fakeBin := filepath.Join(stateDir, "netpulse_test_bin.exe")
	if err := os.WriteFile(fakeBin, []byte("netpulse-test-binary"), 0o600); err != nil {
		t.Fatalf("write fake self binary: %v", err)
	}
	cfg := Config{
		StateDir:       stateDir,
		SelfBinaryPath: fakeBin,
		APIHost:        "127.0.0.1",
		APIPort:        0,
		DNSHost:        "127.0.0.1",
		DNSPort:        0,
		SOCKS5Host:     "127.0.0.1",
		SOCKS5Port:     0,
		MeshHost:       "127.0.0.1",
		MeshPort:       0,
		DNSSECEnforced: false,
		AuthToken:      authToken,
	}
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatalf("NewRuntime failed: %v", err)
	}
	started := rt.StartServices(false, true)
	if errs, _ := started["errors"].(map[string]string); len(errs) > 0 {
		rt.StopServices()
		t.Fatalf("StartServices had errors: %+v", errs)
	}
	t.Cleanup(rt.StopServices)
	return rt
}

func doJSONReq(t *testing.T, client *http.Client, method, url, token string, body any) (int, map[string]any, string) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	var rawBuf bytes.Buffer
	_, _ = rawBuf.ReadFrom(resp.Body)
	raw := rawBuf.String()
	var parsed map[string]any
	_ = json.Unmarshal([]byte(raw), &parsed)
	return resp.StatusCode, parsed, raw
}

func TestRuntimeHTTPAndSecurityRoutes(t *testing.T) {
	const tok = "secret-tok-netpulse"
	rt := newTestRuntime(t, tok)
	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()
	client := srv.Client()

	code, _, htmlBody := doJSONReq(t, client, http.MethodGet, srv.URL+"/", "", nil)
	if code != http.StatusOK || !strings.Contains(htmlBody, "NetPulse") {
		t.Fatalf("expected dashboard HTML on GET /, got %d", code)
	}
	code, _, jsBody := doJSONReq(t, client, http.MethodGet, srv.URL+"/app.js", "", nil)
	if code != http.StatusOK || !strings.Contains(jsBody, "byId(") {
		t.Fatalf("expected app.js bundle, got %d", code)
	}
	code, _, pacBody := doJSONReq(t, client, http.MethodGet, srv.URL+"/proxy.pac", "", nil)
	if code != http.StatusOK || !strings.Contains(pacBody, "FindProxyForURL") || !strings.Contains(pacBody, ".ipv7") {
		t.Fatalf("unexpected PAC output (%d): %s", code, pacBody)
	}

	code, _, _ = doJSONReq(t, client, http.MethodGet, srv.URL+"/api/status", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", code)
	}
	code, _, _ = doJSONReq(t, client, http.MethodGet, srv.URL+"/api/status", "wrong-token", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong bearer token, got %d", code)
	}

	code, st, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/status", tok, nil)
	dnsMap, _ := st["dns"].(map[string]any)
	sxMap, _ := st["socks5"].(map[string]any)
	if code != http.StatusOK || st["node_id"] == "" || dnsMap == nil || dnsMap["cache_entries"] == nil || dnsMap["stale_hits"] == nil || sxMap == nil || sxMap["happy_eyeballs"] != "RFC 8305" {
		t.Fatalf("unexpected /api/status response (%d): %+v", code, st)
	}

	code, dnsRes, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/dns/check", tok, map[string]any{"target": "paypa1-secure.top"})
	if code != http.StatusOK || dnsRes["blocked"] != true {
		t.Fatalf("expected blocked verdict for spoof domain, got (%d): %+v", code, dnsRes)
	}

	code, _, _ = doJSONReq(t, client, http.MethodPost, srv.URL+"/api/dns/rules", tok, map[string]any{"action": "allow", "domain": "custom.example.org"})
	if code != http.StatusOK {
		t.Fatalf("expected 200 adding allow rule, got %d", code)
	}
	_, dnsAllow, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/dns/check", tok, map[string]any{"target": "custom.example.org"})
	if dnsAllow["blocked"] != false || dnsAllow["verdict"] != "ALLOWLISTED" {
		t.Fatalf("expected ALLOWLISTED after allow rule, got %+v", dnsAllow)
	}
	code, _, _ = doJSONReq(t, client, http.MethodPost, srv.URL+"/api/dns/rules", tok, map[string]any{"action": "remove", "domain": "custom.example.org"})
	if code != http.StatusOK {
		t.Fatalf("expected 200 removing custom rule, got %d", code)
	}

	code, ssrfRes, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/socks5/evaluate", tok, map[string]any{"target": "169.254.169.254", "port": 80})
	if code != http.StatusOK || ssrfRes["allowed"] != false {
		t.Fatalf("expected SSRF block for metadata IP, got (%d): %+v", code, ssrfRes)
	}

	code, optSim, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/shield/optimize", tok, map[string]any{"action": "apply", "execute": false})
	if code != http.StatusOK || optSim["simulated"] != true {
		t.Fatalf("expected Zero NetLoss simulated optimization, got (%d): %+v", code, optSim)
	}

	code, pacSim, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/shield/pac", tok, map[string]any{"enabled": true, "execute": false})
	if code != http.StatusOK || pacSim["simulated"] != true {
		t.Fatalf("expected simulated PAC toggle, got (%d): %+v", code, pacSim)
	}

	code, meshInfo, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/mesh/info?pqc=1", tok, nil)
	if code != http.StatusOK || meshInfo["card"] == nil || meshInfo["pqc_self_test"] == nil || meshInfo["wg_conf"] == nil {
		t.Fatalf("expected complete PQC mesh payload, got (%d): %+v", code, meshInfo)
	}

	if requireLiveHost(t, "GET /api/shield/audit (sockets/ARP del host)") {
		code, auditRes, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/shield/audit", tok, nil)
		if code != http.StatusOK || auditRes["threat_level"] == nil {
			t.Fatalf("expected valid Shield audit payload, got (%d): %+v", code, auditRes)
		}
	}

	if requireLiveHost(t, "POST /api/probe/run (ping/DoH/bufferbloat reales)") {
		for i := 0; i < 2; i++ {
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/probe/run", strings.NewReader("{}"))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Close = true
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("Connection:close POST /api/probe/run iter=%d failed: %v", i, err)
			}
			var probeRes map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&probeRes)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || probeRes["diagnosis"] == nil || probeRes["report"] == nil {
				t.Fatalf("expected valid causal probe payload, got (%d): %+v", resp.StatusCode, probeRes)
			}
		}
	}

	pinned, pinErr := rt.DNS.ResolveHostIPsChecked("self.ipv7")
	if pinErr != "" || len(pinned) < 2 {
		t.Fatalf("expected self.ipv7 overlay A+AAAA resolution, got err=%q pinned=%+v", pinErr, pinned)
	}
	okEval, reasonEval, _ := rt.Proxy.Policy.EvaluateCandidates("self.ipv7", 80)
	if !okEval || reasonEval != "OK_IPV7_OVERLAY" {
		t.Fatalf("expected OK_IPV7_OVERLAY from proxy policy, got ok=%v reason=%s", okEval, reasonEval)
	}

	// Verify /api/dns/health?offline=1 and /api/dns/cache/clear
	code, dnsHealth, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/dns/health?offline=1", tok, nil)
	upsMap, _ := dnsHealth["upstreams"].(map[string]any)
	osRead, _ := dnsHealth["os_readiness"].(map[string]any)
	if code != http.StatusOK || upsMap == nil || upsMap["ech_probe"] == nil || upsMap["ddr_probe"] == nil || osRead == nil || osRead["dnr_status"] == "" {
		t.Fatalf("unexpected /api/dns/health response (%d): %+v", code, dnsHealth)
	}
	code, clrRes, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/dns/cache/clear", tok, map[string]any{})
	if code != http.StatusOK || clrRes["success"] != true {
		t.Fatalf("unexpected /api/dns/cache/clear response (%d): %+v", code, clrRes)
	}
	code, gwPinSim, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/shield/gateway-pin", tok, map[string]any{"execute": false})
	if code != http.StatusOK || gwPinSim["simulated"] != true || gwPinSim["success"] != true {
		t.Fatalf("unexpected /api/shield/gateway-pin response (%d): %+v", code, gwPinSim)
	}
	if requireLiveHost(t, "GET /api/shield/persistence+defense (registro/WMI AV del host)") {
		code, persRes, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/shield/persistence", tok, nil)
		if code != http.StatusOK || persRes["entries"] == nil || persRes["suspicious"] == nil {
			t.Fatalf("unexpected /api/shield/persistence response (%d): %+v", code, persRes)
		}
		code, defRes, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/shield/defense", tok, nil)
		if code != http.StatusOK || defRes["av"] == nil || defRes["hosts"] == nil || defRes["root_ca"] == nil || defRes["self_integrity"] == nil {
			t.Fatalf("unexpected /api/shield/defense response (%d): %+v", code, defRes)
		}
	}
	code, avSim, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/shield/av", tok, map[string]any{"execute": false})
	if code != http.StatusOK || avSim["simulated"] != true || avSim["success"] != true {
		t.Fatalf("unexpected /api/shield/av simulation response (%d): %+v", code, avSim)
	}
	code, dnGuard, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/shield/darknode", tok, map[string]any{"enable": true, "ports": []int{443}, "execute": true})
	if code != http.StatusOK || dnGuard["protected"] != true || dnGuard["success"] != false {
		t.Fatalf("expected BlastRadiusGuard to protect 443 on /api/shield/darknode (%d): %+v", code, dnGuard)
	}
	code, manBody, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/manifest.webmanifest", "", nil)
	if code != http.StatusOK || manBody["short_name"] != "NetPulse" {
		t.Fatalf("unexpected /manifest.webmanifest (%d): %+v", code, manBody)
	}
	code, lanIoT, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/shield/lan-iot?prewarm=0&ssdp=0", tok, nil)
	if code != http.StatusOK || lanIoT["devices"] == nil || lanIoT["adb"] == nil {
		t.Fatalf("unexpected /api/shield/lan-iot (%d): %+v", code, lanIoT)
	}
	code, mobRes, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/mobile/profile?nonce=t1", tok, nil)
	if code != http.StatusOK || mobRes["platform"] == nil || mobRes["mobile"] == nil {
		t.Fatalf("unexpected /api/mobile/profile (%d): %+v", code, mobRes)
	}
	reqMob, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/mobile/profile?format=mobileconfig", nil)
	reqMob.Header.Set("Authorization", "Bearer "+tok)
	respMob, err := client.Do(reqMob)
	if err != nil {
		t.Fatal(err)
	}
	defer respMob.Body.Close()
	if respMob.StatusCode != http.StatusOK || !strings.Contains(respMob.Header.Get("Content-Type"), "aspen-config") {
		t.Fatalf("unexpected mobileconfig download response: status=%d ct=%s", respMob.StatusCode, respMob.Header.Get("Content-Type"))
	}
	code, wizRes, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/router/wizard?need=hogar_iot", tok, nil)
	if code != http.StatusOK || wizRes["need"] != "hogar_iot" || wizRes["zero_netloss"] != true {
		t.Fatalf("unexpected /api/router/wizard (%d): %+v", code, wizRes)
	}
	code, ja4Res, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/proxy/ja4", tok, nil)
	if code != http.StatusOK || ja4Res["runtime_pqc_ja4"] == nil {
		t.Fatalf("unexpected /api/proxy/ja4 (%d): %+v", code, ja4Res)
	}
	if requireLiveHost(t, "/api/snapshot capture+rollback (dispara escaneo completo del host)") {
		code, snapCap, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/snapshot", tok, map[string]any{"action": "capture", "reason": "http_test"})
		if code != http.StatusOK || snapCap["chain_verified"] != true || snapCap["latest_snapshot_id"] == "" {
			t.Fatalf("unexpected POST /api/snapshot capture (%d): %+v", code, snapCap)
		}
		code, snapGet, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/snapshot", tok, nil)
		if code != http.StatusOK || snapGet["chain_verified"] != true || snapGet["chain"] == nil {
			t.Fatalf("unexpected GET /api/snapshot (%d): %+v", code, snapGet)
		}
		code, snapSim, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/snapshot", tok, map[string]any{"action": "rollback", "execute": false})
		if code != http.StatusOK || snapSim["simulated"] != true || snapSim["success"] != true {
			t.Fatalf("expected simulated Zero NetLoss snapshot rollback (%d): %+v", code, snapSim)
		}
	}
	code, sbSim, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/shield/self-baseline", tok, map[string]any{"execute": false})
	if code != http.StatusOK || sbSim["simulated"] != true || sbSim["resealed"] != false {
		t.Fatalf("unexpected dry-run POST /api/shield/self-baseline (%d): %+v", code, sbSim)
	}
	if requireLiveHost(t, "POST /api/shield/self-baseline execute=true (escaneo completo del host)") {
		code, sbExec, _ := doJSONReq(t, client, http.MethodPost, srv.URL+"/api/shield/self-baseline", tok, map[string]any{"execute": true})
		if code != http.StatusOK || sbExec["resealed"] != true {
			t.Fatalf("unexpected execute=true POST /api/shield/self-baseline (%d): %+v", code, sbExec)
		}
	}
	code, stBody, _ := doJSONReq(t, client, http.MethodGet, srv.URL+"/api/status", tok, nil)
	if code != http.StatusOK || stBody["cyber_score"] == nil || stBody["watchdog"] == nil {
		t.Fatalf("expected cyber_score and watchdog in /api/status (%d): %+v", code, stBody)
	}
}

func TestHTTPRebindingAndCSRFGuards(t *testing.T) {
	rt := newTestRuntime(t, "")
	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()
	client := srv.Client()

	// 1. Foreign Host header (DNS rebinding) must be rejected with 403
	reqHost, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/status", nil)
	reqHost.Host = "evil-rebind.example:8770"
	respHost, err := client.Do(reqHost)
	if err != nil {
		t.Fatal(err)
	}
	_ = respHost.Body.Close()
	if respHost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host header, got %d", respHost.StatusCode)
	}

	// 2. Cross-origin POST CSRF must be rejected with 403 even when AuthToken == ""
	reqOrigin, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/dns/rules", strings.NewReader(`{"action":"block","domain":"evil.example"}`))
	reqOrigin.Header.Set("Origin", "https://evil.example")
	reqOrigin.Header.Set("Sec-Fetch-Site", "cross-site")
	respOrigin, err := client.Do(reqOrigin)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOrigin.Body.Close()
	if respOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Origin POST, got %d", respOrigin.StatusCode)
	}

	// 3. Same-origin loopback POST must pass cleanly
	reqSame, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/dns/cache/clear", strings.NewReader(`{}`))
	reqSame.Header.Set("Origin", srv.URL)
	reqSame.Header.Set("Sec-Fetch-Site", "same-origin")
	respSame, err := client.Do(reqSame)
	if err != nil {
		t.Fatal(err)
	}
	_ = respSame.Body.Close()
	if respSame.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for same-origin loopback POST, got %d", respSame.StatusCode)
	}
}

func TestWebDOMIDsMatchJS(t *testing.T) {
	htmlBytes, err := embeddedWebFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read web/index.html: %v", err)
	}
	jsBytes, err := embeddedWebFS.ReadFile("web/app.js")
	if err != nil {
		t.Fatalf("read web/app.js: %v", err)
	}
	htmlStr := string(htmlBytes)
	re := regexp.MustCompile(`byId\("([A-Za-z0-9_-]+)"\)`)
	matches := re.FindAllStringSubmatch(string(jsBytes), -1)
	if len(matches) == 0 {
		t.Fatal("expected byId references in web/app.js")
	}
	for _, m := range matches {
		idAttr := `id="` + m[1] + `"`
		if !strings.Contains(htmlStr, idAttr) {
			t.Fatalf("app.js references missing HTML element %s", idAttr)
		}
	}
}

func TestStartHTTPServerAndBrowserURLGuard(t *testing.T) {
	rt := newTestRuntime(t, "")
	srv, ln, err := StartHTTPServer(rt)
	if err != nil {
		t.Fatalf("StartHTTPServer failed: %v", err)
	}
	defer ShutdownHTTPServer(srv, rt)
	if rt.Config.APIPort <= 0 || ln.Addr().String() == "" {
		t.Fatalf("expected allocated ephemeral API port, got %d", rt.Config.APIPort)
	}
	if err := OpenLocalBrowser("https://evil.example/phish"); err == nil {
		t.Fatal("expected OpenLocalBrowser to reject non-localhost URL")
	}

	// Verify Connection: close POST requests with unused JSON body drain cleanly without RST/EOF
	closeClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for i := 0; i < 10; i++ {
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/dns/cache/clear", rt.Config.APIPort), strings.NewReader(`{"unused":true}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := closeClient.Do(req)
		if err != nil {
			t.Fatalf("Connection: close POST #%d failed: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Connection: close POST #%d status=%d", i, resp.StatusCode)
		}
	}
}

func TestWatchdogActiveAlertsClearAndCyberScore(t *testing.T) {
	rt := newTestRuntime(t, "")
	rt.Watchdog.Stop()
	rt.Shield.ListSockets = func() ([]shield.SocketEntry, error) { return nil, nil }
	// Seed fullScan baseline twice so host persistence count & ARP match before synthetic tamper test
	if requireLiveHost(t, "watchdog fullScan seed (persistencia/AV del host)") {
		_ = rt.Watchdog.RunCheck(t.Context(), "test:seed1", true, true)
		_ = rt.Watchdog.RunCheck(t.Context(), "test:seed2", true, true)
	}
	rt.Watchdog.mu.Lock()
	rt.Watchdog.triggersTotal = 0
	rt.Watchdog.activeAlerts = map[string]shield.IntegrityTriggerEvent{}
	rt.Watchdog.recentTriggers = nil
	rt.Watchdog.mu.Unlock()
	rt.DNS.Start(rt.Config.DNSHost, rt.Config.DNSPort, false)
	defer rt.DNS.Stop()
	rt.Proxy.Start(rt.Config.SOCKS5Host, rt.Config.SOCKS5Port, false)
	defer rt.Proxy.Stop()

	badCur := shield.TelemetryCheckInput{
		NowUnix:      1000,
		Payload:      shield.SnapshotStatePayload{AVHealthy: true, HostsSuspicious: 0},
		SelfTampered: true,
	}
	events := shield.EvaluateIntegrityTriggers(nil, badCur)
	rt.Watchdog.mu.Lock()
	_ = rt.Watchdog.appendEventsLocked(events, badCur.NowUnix)
	rt.Watchdog.syncActiveAlertsLocked(events, badCur, false)
	rt.Watchdog.mu.Unlock()

	wdBad := rt.Watchdog.Status()
	scoreBad := rt.ComputeCyberScore(rt.DNS.Status(), rt.Proxy.Status(), wdBad, true, nil)
	if wdBad["active_alerts_count"] != 1 || scoreBad["score"].(int) >= 96 {
		t.Fatalf("expected active tamper alert to reduce CyberScore, wd=%+v score=%+v", wdBad, scoreBad)
	}

	sim := rt.Watchdog.ResealSelfBaseline(t.Context(), false)
	if sim["simulated"] != true || sim["resealed"] != false {
		t.Fatalf("expected dry-run ResealSelfBaseline to stay simulated, got %+v", sim)
	}
	wdSim := rt.Watchdog.Status()
	if actList, _ := wdSim["active_alerts"].([]shield.IntegrityTriggerEvent); len(actList) != 1 || actList[0].Code != "AV_OR_HOSTS_TAMPERED" {
		t.Fatalf("expected AV_OR_HOSTS_TAMPERED retained after dry-run reseal, got %+v", wdSim)
	}

	if requireLiveHost(t, "ResealSelfBaseline execute=true (escaneo completo del host)") {
		exec := rt.Watchdog.ResealSelfBaseline(t.Context(), true)
		if exec["resealed"] != true {
			t.Fatalf("expected execute=true ResealSelfBaseline to succeed, got %+v", exec)
		}
		if rt.Shield.InspectHostsFile().SuspiciousCount == 0 {
			wdAfter := rt.Watchdog.Status()
			for _, ev := range wdAfter["active_alerts"].([]shield.IntegrityTriggerEvent) {
				if ev.Code == "AV_OR_HOSTS_TAMPERED" {
					t.Fatalf("expected AV_OR_HOSTS_TAMPERED cleared after authorized reseal, got %+v", wdAfter)
				}
			}
		} else {
			t.Logf("hosts del host con entradas sospechosas (p.ej. Tailscale MagicDNS): la alerta AV_OR_HOSTS_TAMPERED permanece por diseño")
		}
	}

	cleanCur := shield.TelemetryCheckInput{
		NowUnix: 1050,
		Payload: shield.SnapshotStatePayload{AVHealthy: true, HostsSuspicious: 0, GatewayPinStatus: "MATCH"},
	}
	rt.Watchdog.mu.Lock()
	rt.Watchdog.syncActiveAlertsLocked(nil, cleanCur, true)
	rt.Watchdog.mu.Unlock()

	wdClean := rt.Watchdog.Status()
	scoreClean := rt.ComputeCyberScore(rt.DNS.Status(), rt.Proxy.Status(), wdClean, true, nil)
	if wdClean["active_alerts_count"] != 0 || wdClean["triggers_total"].(int64) < 1 {
		t.Fatalf("expected active alerts cleared keeping triggers_total history, wd=%+v score=%+v", wdClean, scoreClean)
	}
	// El umbral de CyberScore depende de la persistencia y hosts reales del host: solo se exige con escaneo live limpio.
	if !testing.Short() && rt.Shield.InspectHostsFile().SuspiciousCount == 0 && scoreClean["score"].(int) < 97 {
		t.Fatalf("expected CyberScore restored after authorized reseal, score=%+v", scoreClean)
	}
}

func TestCanaryShieldDeceptionTCPAndDNSIntegration(t *testing.T) {
	rt := newTestRuntime(t, "canary-tok")
	srv, _, err := StartHTTPServer(rt)
	if err != nil {
		t.Fatalf("StartHTTPServer failed: %v", err)
	}
	defer ShutdownHTTPServer(srv, rt)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", rt.Config.APIPort)
	client := &http.Client{Timeout: 8 * time.Second}
	tok := "canary-tok"

	// Guarded without execute=true returns simulated preview safely (Zero NetLoss)
	codeSim, simRes, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/shield/canary", tok, map[string]any{
		"action": "start", "ports": []int{0}, "execute": false,
	})
	if codeSim != http.StatusOK || simRes["simulated"] != true {
		t.Fatalf("expected simulated canary start without execute=true, got (%d) %+v", codeSim, simRes)
	}

	// Start ephemeral TCP canary listener (+ verify BlastRadiusGuard blocks 8770)
	codeStart, startRes, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/shield/canary", tok, map[string]any{
		"action": "start", "ports": []int{8770, 0}, "execute": true,
	})
	portsAny, _ := startRes["ports"].([]any)
	blockedAny, _ := startRes["blocked_ports"].([]any)
	if codeStart != http.StatusOK || startRes["running"] != true || len(portsAny) != 1 || len(blockedAny) != 1 {
		t.Fatalf("expected ephemeral port active and 8770 blocked, got (%d) %+v", codeStart, startRes)
	}
	cPort := int(portsAny[0].(float64))

	// Connect to decoy TCP socket -> triggers DECEPTION_CANARY_HIT alert in Watchdog
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial ephemeral canary failed: %v", err)
	}
	_, _ = c.Write([]byte("GET /admin HTTP/1.1\r\n\r\n"))
	_ = c.Close()

	// Trigger .canary.ipv7 DNS query through DNSGuard -> also records DECEPTION_CANARY_HIT
	q := core.BuildDNSQuery(0xDEAD, "secrets.canary.ipv7", core.DNSTypeA)
	_ = rt.DNS.HandleWireQuery(q, "192.168.1.88", 512)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		wdSt := rt.Watchdog.Status()
		if cnt, _ := wdSt["active_alerts_count"].(int); cnt >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	wdAfter := rt.Watchdog.Status()
	alerts, _ := wdAfter["active_alerts"].([]shield.IntegrityTriggerEvent)
	foundCanary := false
	for _, al := range alerts {
		if al.Code == "DECEPTION_CANARY_HIT" {
			foundCanary = true
			break
		}
	}
	if !foundCanary {
		t.Fatalf("expected DECEPTION_CANARY_HIT in watchdog active alerts, got %+v", wdAfter)
	}

	codeStop, stopRes, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/shield/canary", tok, map[string]any{
		"action": "stop", "execute": true,
	})
	if codeStop != http.StatusOK || stopRes["running"] != false {
		t.Fatalf("expected clean canary stop, got (%d) %+v", codeStop, stopRes)
	}
}

func TestMicrosegVirtualPatchAndQuarantineHTTPEndpoints(t *testing.T) {
	rt := newTestRuntime(t, "microseg-tok")
	srv, _, err := StartHTTPServer(rt)
	if err != nil {
		t.Fatalf("StartHTTPServer failed: %v", err)
	}
	defer ShutdownHTTPServer(srv, rt)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", rt.Config.APIPort)
	client := &http.Client{Timeout: 8 * time.Second}
	tok := "microseg-tok"

	c1, r1, _ := doJSONReq(t, client, http.MethodGet, baseURL+"/api/shield/microseg", tok, nil)
	if c1 != http.StatusOK || r1["convergence"] == nil {
		t.Fatalf("expected GET /api/shield/microseg OK, got (%d) %+v", c1, r1)
	}
	c2, r2, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/shield/microseg", tok, map[string]any{
		"action": "vpatch", "port": 4444, "reason": "test_preview", "execute": false,
	})
	if c2 != http.StatusOK || r2["simulated"] != true || r2["success"] != true {
		t.Fatalf("expected simulated Zero NetLoss virtual patch preview, got (%d) %+v", c2, r2)
	}
	c3, r3, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/shield/microseg", tok, map[string]any{
		"action": "vpatch", "port": 8770, "reason": "blast_test", "execute": true,
	})
	if c3 != http.StatusOK || r3["protected"] != true || r3["success"] != false {
		t.Fatalf("expected BlastRadiusGuard to protect port 8770, got (%d) %+v", c3, r3)
	}
}

func TestAttackGraphP4HTTPL1AndOllamaL2Triage(t *testing.T) {
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []aiChatMsg `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Messages) < 2 || !strings.Contains(req.Messages[1].Content, "<UNTRUSTED_TELEMETRY id=\"") {
			http.Error(w, "missing untrusted telemetry boundary", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"explanation":"## 🧠 Triaje L2 Edge\n- 🟢 **Grafo P4 validado**","actions":[{"cmd":"shield.audit"}]}`,
			},
		})
	}))
	defer ollamaSrv.Close()

	rt := newTestRuntime(t, "ag-tok")
	on := true
	if err := rt.AI.UpdateOllamaConfig(&on, ollamaSrv.URL, "llama3.2"); err != nil {
		t.Fatal(err)
	}
	rt.DNS.BeaconTracker.RecordQuery("c2-beaconing-test.top", 100)
	rt.Canary.RecordHit(shield.CanaryHit{RemoteIP: "198.51.100.77", TargetPort: 2222, Protocol: "tcp", DecoyKind: "ssh-decoy", Reason: "deception_canary_hit"})

	srv, _, err := StartHTTPServer(rt)
	if err != nil {
		t.Fatalf("StartHTTPServer failed: %v", err)
	}
	defer ShutdownHTTPServer(srv, rt)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", rt.Config.APIPort)
	client := &http.Client{Timeout: 8 * time.Second}

	c1, r1, _ := doJSONReq(t, client, http.MethodGet, baseURL+"/api/shield/attack-graph", "ag-tok", nil)
	ag, _ := r1["attack_graph"].(map[string]any)
	if c1 != http.StatusOK || ag["verdict"] != "CRITICAL" || r1["l1_triage_ms"] == nil {
		t.Fatalf("expected GET /api/shield/attack-graph CRITICAL verdict on canary hit, got (%d) %+v", c1, r1)
	}
	c2, r2, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/shield/attack-graph", "ag-tok", map[string]any{"l2_edge": true})
	l2, _ := r2["l2_edge"].(map[string]any)
	if c2 != http.StatusOK || l2["ok"] != true || !strings.Contains(fmt.Sprint(l2["summary"]), "Triaje L2 Edge") {
		t.Fatalf("expected L2 Ollama Edge sanitized triage OK, got (%d) %+v", c2, r2)
	}
}

func TestOOBIsolatedModeAndKernelOOBEndpoint(t *testing.T) {
	cfg := Config{
		StateDir: t.TempDir(), APIHost: "127.0.0.1", APIPort: 0,
		DNSHost: "127.0.0.1", DNSPort: 0, SOCKS5Host: "127.0.0.1", SOCKS5Port: 0,
		MeshHost: "127.0.0.1", MeshPort: 0, AgentIsolated: true,
	}
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatalf("NewRuntime AgentIsolated failed: %v", err)
	}
	if strings.TrimSpace(rt.Config.AuthToken) == "" {
		t.Fatalf("expected ephemeral Bearer AuthToken auto-generated in AgentIsolated mode")
	}
	started := rt.StartServices(false, true)
	if errs, _ := started["errors"].(map[string]string); len(errs) > 0 {
		rt.StopServices()
		t.Fatalf("StartServices errors: %+v", errs)
	}
	t.Cleanup(rt.StopServices)

	srv, _, err := StartHTTPServer(rt)
	if err != nil {
		t.Fatalf("StartHTTPServer failed: %v", err)
	}
	defer ShutdownHTTPServer(srv, rt)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", rt.Config.APIPort)
	client := &http.Client{Timeout: 8 * time.Second}

	// Web UI and /proxy.pac must be disabled with X-NetPulse-Plane: oob-isolated
	codeUI, uiRes, _ := doJSONReq(t, client, http.MethodGet, baseURL+"/", "", nil)
	if codeUI != http.StatusForbidden || uiRes["error"] != "ui_disabled_in_oob_isolated_mode" {
		t.Fatalf("expected web UI 403 disabled in OOB isolated mode, got (%d) %+v", codeUI, uiRes)
	}
	codePac, pacRes, _ := doJSONReq(t, client, http.MethodGet, baseURL+"/proxy.pac", "", nil)
	if codePac != http.StatusForbidden || pacRes["error"] != "ui_disabled_in_oob_isolated_mode" {
		t.Fatalf("expected /proxy.pac 403 disabled in OOB isolated mode, got (%d) %+v", codePac, pacRes)
	}

	// Unauthenticated API call must fail 401; authenticated call passes with oob_isolated=true
	codeNoAuth, _, _ := doJSONReq(t, client, http.MethodGet, baseURL+"/api/status", "", nil)
	if codeNoAuth != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token in AgentIsolated mode, got %d", codeNoAuth)
	}
	tok := rt.Config.AuthToken
	codeSt, stRes, _ := doJSONReq(t, client, http.MethodGet, baseURL+"/api/status", tok, nil)
	if codeSt != http.StatusOK || stRes["oob_isolated"] != true || stRes["auth_enforced"] != true {
		t.Fatalf("expected authenticated OOB status OK, got (%d) %+v", codeSt, stRes)
	}
	codeKO, koRes, _ := doJSONReq(t, client, http.MethodGet, baseURL+"/api/shield/kernel-oob", tok, nil)
	if codeKO != http.StatusOK || koRes["kernel"] == nil || koRes["keystore"] == nil || koRes["oob_isolation"] == nil {
		t.Fatalf("expected GET /api/shield/kernel-oob OK, got (%d) %+v", codeKO, koRes)
	}
	if _, ok := aiCommandIndex["shield.kernel_oob"]; !ok || len(aiCommandCatalog) < 42 {
		t.Fatalf("expected shield.kernel_oob in AI catalog (len=%d)", len(aiCommandCatalog))
	}
}
