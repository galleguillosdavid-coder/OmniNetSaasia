package dns

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netpulse/internal/core"
)

type rewriteHostRT struct {
	target *url.URL
	base   http.RoundTripper
}

func (rt rewriteHostRT) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = rt.target.Scheme
	cloned.URL.Host = rt.target.Host
	return rt.base.RoundTrip(cloned)
}

func TestFeedsPrioritySSRFAndPartialRefresh(t *testing.T) {
	if _, reason := ValidateFeedURL("http://127.0.0.1/f.txt", nil); reason == "" {
		t.Fatalf("expected SSRF block on 127.0.0.1 feed URL")
	}
	if _, reason := ValidateFeedURL("https://93.184.216.34:99999/feed.txt", nil); reason == "" {
		t.Fatalf("expected invalid port block on feed URL")
	}

	mgr := NewThreatFeedManager(t.TempDir())
	if blk, _ := mgr.IsBlocked("eicar-test.ipvn7.invalid"); !blk {
		t.Fatalf("expected seed blocked domain active out of the box")
	}
	if err := mgr.AddCustomAllow("sub.evil-test.example"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddCustomBlock("evil-test.example"); err != nil {
		t.Fatal(err)
	}
	if blk, _ := mgr.IsBlocked("sub.evil-test.example"); blk {
		t.Fatalf("allowlist must take priority over parent blocklist")
	}
	if blk, _ := mgr.IsBlocked("other.evil-test.example"); !blk {
		t.Fatalf("parent domain block must apply to subdomains")
	}
	if err := mgr.AddCustomBlock("cloudflare.com"); err == nil {
		t.Fatalf("protected domain cloudflare.com must not be blockable")
	}

	// Simulate feed refresh & ensure failure retains existing cache
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 malware-from-feed.example\n0.0.0.0 google.com\n"))
	}))
	defer srv.Close()
	mgr.LookupFn = func(string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil }
	tgt, _ := url.Parse(srv.URL)
	mgr.HTTPClient = &http.Client{Transport: rewriteHostRT{target: tgt, base: srv.Client().Transport}}

	resOK := mgr.Refresh(t.Context(), []FeedSpec{{Name: "test_hosts", URL: "http://feed.example.org/hosts.txt", Format: "hosts"}})
	if !resOK.Success || resOK.FeedCounts["test_hosts"] != 1 {
		t.Fatalf("Refresh failed: %+v", resOK)
	}
	if blk, _ := mgr.IsBlocked("malware-from-feed.example"); !blk {
		t.Fatalf("expected refreshed feed domain to block")
	}
	if blk, _ := mgr.IsBlocked("google.com"); blk {
		t.Fatalf("google.com must never be blocked by feeds")
	}
	failRes := mgr.Refresh(t.Context(), []FeedSpec{{Name: "test_hosts", URL: "http://2130706433/f.txt", Format: "domains"}})
	if failRes.Success {
		t.Fatalf("expected failure on obfuscated IP SSRF feed")
	}
	if blk, _ := mgr.IsBlocked("malware-from-feed.example"); !blk {
		t.Fatalf("failed refresh must preserve previous cached feed domains")
	}

	// Verify DefaultFeeds avoids retired 410 urlhaus text_online URL and persists feed_meta.json
	for _, f := range DefaultFeeds() {
		if strings.Contains(f.URL, "urlhaus.abuse.ch/downloads/text_online") {
			t.Fatalf("DefaultFeeds still contains retired 410 URL: %s", f.URL)
		}
	}
	stateDir := mgr.StateDir
	mgr2 := NewThreatFeedManager(stateDir)
	mgr2.LookupFn = mgr.LookupFn
	mgr2.HTTPClient = mgr.HTTPClient
	st2 := mgr2.Stats()
	if st2.Success || len(st2.FeedsFailed) != 1 || st2.FeedsOK == nil {
		t.Fatalf("expected persisted feed_meta.json stats after failed refresh, got %+v", st2)
	}
	resOK2 := mgr2.Refresh(t.Context(), []FeedSpec{{Name: "test_hosts", URL: "http://feed.example.org/hosts.txt", Format: "hosts"}})
	if !resOK2.Success || len(resOK2.FeedsOK) != 1 || len(resOK2.FeedsFailed) != 0 {
		t.Fatalf("expected clean refresh summary, got %+v", resOK2)
	}
	mgr3 := NewThreatFeedManager(stateDir)
	if st3 := mgr3.Stats(); !st3.Success || len(st3.FeedsOK) != 1 || st3.LastRefresh == 0 {
		t.Fatalf("expected persisted success=true on reload, got %+v", st3)
	}
}

func TestDNSGuardUDPTCPRebindingDDRAndOverlay(t *testing.T) {
	feeds := NewThreatFeedManager(t.TempDir())
	rebindMode := false
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ip := netip.MustParseAddr("93.184.216.34")
		if rebindMode {
			ip = netip.MustParseAddr("192.168.1.10")
		}
		reply, _ := core.BuildDNSResponse(raw, core.RCodeNoError, []netip.Addr{ip}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	defer dohSrv.Close()

	guard := NewDNSGuardServer(feeds, false)
	guard.Upstreams = []UpstreamEndpoint{{Name: "MockDoH", Protocol: "doh", Address: dohSrv.URL}}
	guard.HTTPClient = dohSrv.Client()
	guard.RegisterOverlayHost("alice.ipv7", []netip.Addr{netip.MustParseAddr("10.77.0.9"), netip.MustParseAddr("fd77::9")})

	_, port, err := guard.Start("127.0.0.1", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Stop()

	// 1. Seed malware blocked on UDP
	udpConn, err := net.DialTimeout("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	_, _ = udpConn.Write(core.BuildDNSQuery(10, "eicar-test.ipvn7.invalid", core.DNSTypeA))
	buf := make([]byte, 1500)
	n, _ := udpConn.Read(buf)
	m1, _ := core.ParseDNSMessage(buf[:n])
	if m1.RCode() != core.RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN for blocked seed domain, got %d", m1.RCode())
	}

	// 2. DDR bypass blocked locally
	_, _ = udpConn.Write(core.BuildDNSQuery(11, "_dns.resolver.arpa", core.DNSTypeA))
	n, _ = udpConn.Read(buf)
	mDDR, _ := core.ParseDNSMessage(buf[:n])
	if mDDR.RCode() != core.RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN for DDR query")
	}

	// 3. Overlay .ipv7 resolved locally over RFC 7766 TCP
	tcpConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	qOverlay := core.BuildDNSQuery(12, "alice.ipv7", core.DNSTypeAAAA)
	framed := make([]byte, 2+len(qOverlay))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(qOverlay)))
	copy(framed[2:], qOverlay)
	_, _ = tcpConn.Write(framed)
	var lenB [2]byte
	_, _ = io.ReadFull(tcpConn, lenB[:])
	rTCP := make([]byte, binary.BigEndian.Uint16(lenB[:]))
	_, _ = io.ReadFull(tcpConn, rTCP)
	mTCP, _ := core.ParseDNSMessage(rTCP)
	if len(core.ExtractReplyIPs(mTCP)) != 1 || core.ExtractReplyIPs(mTCP)[0] != netip.MustParseAddr("fd77::9") {
		t.Fatalf("TCP .ipv7 lookup failed: %+v", core.ExtractReplyIPs(mTCP))
	}

	// 4. Clean DoH resolve caches hit + Rebinding protection refuses private answer
	_, _ = udpConn.Write(core.BuildDNSQuery(13, "clean-site.example", core.DNSTypeA))
	n, _ = udpConn.Read(buf)
	mPub, _ := core.ParseDNSMessage(buf[:n])
	if mPub.RCode() != core.RCodeNoError || len(core.ExtractReplyIPs(mPub)) != 1 {
		t.Fatalf("expected clean DoH answer")
	}

	rebindMode = true
	_, _ = udpConn.Write(core.BuildDNSQuery(14, "rebind-attack.example", core.DNSTypeA))
	n, _ = udpConn.Read(buf)
	mRebind, _ := core.ParseDNSMessage(buf[:n])
	if mRebind.RCode() != core.RCodeRefused || guard.RebindingBlocks.Load() < 1 {
		t.Fatalf("expected REFUSED on DNS rebinding reply, got rcode=%d", mRebind.RCode())
	}

	// 5. Verify guard.HTTPClient uses ForceAttemptHTTP2 for H2-only DoH servers (like Quad9)
	h2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "HTTP/2 required", http.StatusHTTPVersionNotSupported)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		reply, _ := core.BuildDNSResponse(raw, core.RCodeNoError, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	defer h2Srv.Close()
	h2Guard := NewDNSGuardServer(feeds, false)
	tr := h2Guard.HTTPClient.Transport.(*http.Transport).Clone()
	pool := x509.NewCertPool()
	pool.AddCert(h2Srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	h2Guard.HTTPClient = &http.Client{Timeout: time.Second, Transport: tr}
	h2Guard.Upstreams = []UpstreamEndpoint{{Name: "H2DoH", Protocol: "doh", Address: h2Srv.URL}}
	h2Reply := h2Guard.HandleWireQuery(core.BuildDNSQuery(15, "h2-only.example", core.DNSTypeA), "", 0)
	h2Msg, err := core.ParseDNSMessage(h2Reply)
	if err != nil || h2Msg.RCode() != core.RCodeNoError || len(core.ExtractReplyIPs(h2Msg)) != 1 {
		t.Fatalf("expected H2-only DoH query to succeed via ForceAttemptHTTP2, err=%v msg=%+v", err, h2Msg)
	}
	probeH2 := h2Guard.ProbeEncryptedUpstreams(false)
	ups, _ := probeH2["upstreams"].([]map[string]any)
	if len(ups) != 1 || ups[0]["ok"] != true || ups[0]["tls_curve"] == "" || ups[0]["alpn"] != "h2" {
		t.Fatalf("expected ProbeEncryptedUpstreams TLS/ALPN metadata, got %+v", probeH2)
	}

	// 6. Verify captive-portal HTML (HTTP 200 without application/dns-message) is rejected
	portalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>Captive Portal Login</html>"))
	}))
	defer portalSrv.Close()
	portalGuard := NewDNSGuardServer(feeds, false)
	portalGuard.Upstreams = []UpstreamEndpoint{{Name: "Portal", Protocol: "doh", Address: portalSrv.URL}}
	portalGuard.HTTPClient = portalSrv.Client()
	portalReply := portalGuard.HandleWireQuery(core.BuildDNSQuery(16, "captive-check.example", core.DNSTypeA), "", 0)
	portalMsg, _ := core.ParseDNSMessage(portalReply)
	if portalMsg == nil || portalMsg.RCode() != core.RCodeServFail {
		t.Fatalf("expected SERVFAIL on text/html captive portal DoH response, got %+v", portalMsg)
	}

	// 7. End-to-end offline RFC 9848/9849 ECH over DNS HTTPS RR + TLS 1.3 handshake
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	echSingle, echList := buildTestECHConfig("example.com", priv.PublicKey().Bytes())
	echSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	echSrv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config: echSingle, PrivateKey: priv.Bytes(), SendAsRetry: true,
		}},
	}
	echSrv.StartTLS()
	defer echSrv.Close()

	dohECH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestHTTPSWireReply(raw, "example.com", echList))
	}))
	defer dohECH.Close()

	echGuard := NewDNSGuardServer(feeds, false)
	echGuard.Upstreams = []UpstreamEndpoint{{Name: "ECHDoH", Protocol: "doh", Address: dohECH.URL}}
	echGuard.HTTPClient = dohECH.Client()
	poolECH := x509.NewCertPool()
	poolECH.AddCert(echSrv.Certificate())
	echRes := echGuard.probeECHTarget("example.com", echSrv.Listener.Addr().String(), poolECH)
	if echRes["https_rr_ech"] != true || echRes["ech_accepted"] != true || echRes["pqc_negotiated"] != true || echRes["ech_public_name"] != "example.com" || echRes["ech_kem"] != "DHKEM(X25519,HKDF-SHA256)" {
		t.Fatalf("expected offline RFC 9849 ECH + PQC handshake + metadata accepted, got %+v", echRes)
	}
}

func buildTestECHConfig(pubName string, pubKey []byte) ([]byte, []byte) {
	var body []byte
	body = append(body, 1)                             // config_id
	body = binary.BigEndian.AppendUint16(body, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pubKey)))
	body = append(body, pubKey...)
	body = binary.BigEndian.AppendUint16(body, 4)      // cipher_suites length
	body = binary.BigEndian.AppendUint16(body, 0x0001) // HKDF-SHA256
	body = binary.BigEndian.AppendUint16(body, 0x0001) // AES-128-GCM
	body = append(body, 32, byte(len(pubName)))        // max_name_length, public_name_len
	body = append(body, pubName...)
	body = binary.BigEndian.AppendUint16(body, 0) // extensions len = 0

	single := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	single = binary.BigEndian.AppendUint16(single, uint16(len(body)))
	single = append(single, body...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(single)))
	list = append(list, single...)
	return single, list
}

func buildTestHTTPSWireReply(req []byte, qname string, echList []byte) []byte {
	var qn []byte
	for _, lbl := range strings.Split(qname, ".") {
		qn = append(qn, byte(len(lbl)))
		qn = append(qn, lbl...)
	}
	qn = append(qn, 0)
	var rdata []byte
	rdata = binary.BigEndian.AppendUint16(rdata, 1) // SvcPriority=1
	rdata = append(rdata, 0)                        // TargetName="."
	rdata = binary.BigEndian.AppendUint16(rdata, 5) // SvcParamKey=5 (ech)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(echList)))
	rdata = append(rdata, echList...)

	var hdr [12]byte
	copy(hdr[:], req[:2])
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	var out []byte
	out = append(out, hdr[:]...)
	out = append(out, qn...)
	out = binary.BigEndian.AppendUint16(out, core.DNSTypeHTTPS)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = append(out, qn...)
	out = binary.BigEndian.AppendUint16(out, core.DNSTypeHTTPS)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint32(out, 60)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	out = append(out, rdata...)
	return out
}

func TestDNSCacheTTLDecrementStaleAndConcurrency(t *testing.T) {
	feeds := NewThreatFeedManager(t.TempDir())
	failUpstream := false
	respTTL := uint32(120)
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream {
			http.Error(w, "upstream down", http.StatusServiceUnavailable)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		reply, _ := core.BuildDNSResponse(raw, core.RCodeNoError, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, respTTL)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	defer dohSrv.Close()

	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	guard := NewDNSGuardServer(feeds, false)
	guard.Upstreams = []UpstreamEndpoint{{Name: "TTLDoH", Protocol: "doh", Address: dohSrv.URL}}
	guard.HTTPClient = dohSrv.Client()
	guard.MaxCacheEntries = 4
	guard.StaleWindow = 10 * time.Minute
	guard.nowFn = func() time.Time { return now }

	// 1. Fresh lookup caches real 120s TTL; T+25s decrements TTL to 95s without hitting upstream.
	r1 := guard.HandleWireQuery(core.BuildDNSQuery(0x1001, "ttl-test.example", core.DNSTypeA), "", 0)
	m1, _ := core.ParseDNSMessage(r1)
	if m1 == nil || m1.Answers[0].TTL != 120 {
		t.Fatalf("expected initial TTL=120, got %+v", m1)
	}
	failUpstream = true
	now = now.Add(25 * time.Second)
	r2 := guard.HandleWireQuery(core.BuildDNSQuery(0x1002, "ttl-test.example", core.DNSTypeA), "", 0)
	m2, _ := core.ParseDNSMessage(r2)
	if m2 == nil || m2.ID != 0x1002 || m2.Answers[0].TTL != 95 || guard.CacheHits.Load() != 1 {
		t.Fatalf("expected fresh cache hit TTL=95, hits=%d msg=%+v", guard.CacheHits.Load(), m2)
	}

	// 2. Expired TTL (T+130s) with dead upstream triggers RFC 8767 serve-stale (clamped TTL=30s).
	now = now.Add(105 * time.Second)
	r3 := guard.HandleWireQuery(core.BuildDNSQuery(0x1003, "ttl-test.example", core.DNSTypeA), "", 0)
	m3, _ := core.ParseDNSMessage(r3)
	if m3 == nil || m3.RCode() != core.RCodeNoError || m3.Answers[0].TTL != 30 || guard.StaleHits.Load() != 1 {
		t.Fatalf("expected RFC 8767 stale TTL=30 fallback, staleHits=%d msg=%+v", guard.StaleHits.Load(), m3)
	}

	// 3. DNSSECEnforced refuses stale answers (safety over availability on signed zones).
	guard.DNSSECEnforced = true
	r4 := guard.HandleWireQuery(core.BuildDNSQuery(0x1004, "ttl-test.example", core.DNSTypeA), "", 0)
	m4, _ := core.ParseDNSMessage(r4)
	if m4 == nil || m4.RCode() != core.RCodeServFail {
		t.Fatalf("expected SERVFAIL under DNSSECEnforced when stale, got %+v", m4)
	}
	guard.DNSSECEnforced = false

	// 4. TTL=0 skips cache, and MaxCacheEntries=4 bounded eviction preserves hot capacity without wipe.
	failUpstream = false
	respTTL = 0
	_ = guard.HandleWireQuery(core.BuildDNSQuery(0x1005, "nocache.example", core.DNSTypeA), "", 0)
	failUpstream = true
	r5 := guard.HandleWireQuery(core.BuildDNSQuery(0x1006, "nocache.example", core.DNSTypeA), "", 0)
	if m5, _ := core.ParseDNSMessage(r5); m5 == nil || m5.RCode() != core.RCodeServFail {
		t.Fatalf("expected TTL=0 not to be cached, got %+v", m5)
	}
	failUpstream = false
	respTTL = 60
	for i := 0; i < 6; i++ {
		now = now.Add(time.Second)
		_ = guard.HandleWireQuery(core.BuildDNSQuery(uint16(0x2000+i), "bounded-"+strconv.Itoa(i)+".example", core.DNSTypeA), "", 0)
	}
	if ce, _ := guard.Status()["cache_entries"].(int); ce > 4 || ce == 0 {
		t.Fatalf("expected bounded cache_entries in [1..4], got %d", ce)
	}

	// 5. Concurrent cache read/write/eviction/clear stress test (zero map race/panic).
	guard.nowFn = nil
	done := make(chan struct{}, 20)
	for gIdx := 0; gIdx < 20; gIdx++ {
		go func(id int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 25; j++ {
				host := "stress-" + strconv.Itoa((id+j)%8) + ".example"
				_ = guard.HandleWireQuery(core.BuildDNSQuery(uint16(0x3000+j), host, core.DNSTypeA), "", 0)
				_ = guard.Status()
				if j%12 == 0 {
					guard.ClearCache(false)
				}
			}
		}(gIdx)
	}
	for gIdx := 0; gIdx < 20; gIdx++ {
		<-done
	}
}

func TestDNSTunnelingBlockingBeaconingAndExplainableStatus(t *testing.T) {
	feeds := NewThreatFeedManager(t.TempDir())
	guard := NewDNSGuardServer(feeds, false)

	now := time.Unix(1700005000, 0)
	guard.nowFn = func() time.Time { return now }

	var replyCode uint16 = core.RCodeNoError
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var addrs []netip.Addr
		if replyCode == core.RCodeNoError {
			addrs = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
		}
		resp, _ := core.BuildDNSResponse(body, replyCode, addrs, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer up.Close()
	guard.HTTPClient = up.Client()
	guard.Upstreams = []UpstreamEndpoint{{Name: "MockDoH", Protocol: "doh", Address: up.URL}}

	tunWire := core.BuildDNSQuery(0x4101, "4a6f686e446f652d657866696c74726174696f6e.c2.evil.top", core.DNSTypeA)
	tunResp := guard.HandleWireQuery(tunWire, "127.0.0.1", 0)
	parsedTun, err := core.ParseDNSMessage(tunResp)
	if err != nil || parsedTun.RCode() != core.RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN sinkhole for DNS tunnel, got err=%v msg=%+v", err, parsedTun)
	}

	for i := 0; i < 6; i++ {
		now = now.Add(15 * time.Second)
		q := core.BuildDNSQuery(uint16(0x4200+i), "beacon-c2.example", core.DNSTypeA)
		_ = guard.HandleWireQuery(q, "127.0.0.1", 0)
	}

	replyCode = core.RCodeNXDomain
	for i := 0; i < 10; i++ {
		now = now.Add(time.Second)
		q := core.BuildDNSQuery(uint16(0x4300+i), "nx-"+strconv.Itoa(i)+".dga-test.example", core.DNSTypeA)
		_ = guard.HandleWireQuery(q, "127.0.0.1", 0)
	}

	st := guard.Status()
	if tb, _ := st["tunnel_blocks"].(int64); tb != 1 {
		t.Fatalf("expected tunnel_blocks=1, got %v", st["tunnel_blocks"])
	}
	if nxb, _ := st["nxdomain_bursts"].(int64); nxb < 1 {
		t.Fatalf("expected nxdomain_bursts>=1, got %v", st["nxdomain_bursts"])
	}
	alerts, _ := st["beacon_alerts"].([]core.BeaconAlert)
	if len(alerts) < 2 {
		t.Fatalf("expected beacon + burst alerts in Status(), got %+v", alerts)
	}
	if vd := guard.CheckDomain("paypa1-secure.top"); !vd.Blocked || vd.Explanation == "" {
		t.Fatalf("expected blocked verdict with human explanation, got %+v", vd)
	}
}

func makeSelfSignedDDRCert(t *testing.T, dnsName string, ips []net.IP) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9462),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, leaf
}

func startMockDDRTLS(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "dot"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func buildTestDDRWireReply(req []byte, target string, port uint16, ip4 netip.Addr, dohPath string) []byte {
	var rdata []byte
	rdata = binary.BigEndian.AppendUint16(rdata, 1)
	for _, lbl := range strings.Split(target, ".") {
		rdata = append(rdata, byte(len(lbl)))
		rdata = append(rdata, lbl...)
	}
	rdata = append(rdata, 0)
	alpn := []byte{2, 'h', '2'}
	rdata = binary.BigEndian.AppendUint16(rdata, 1)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(alpn)))
	rdata = append(rdata, alpn...)
	rdata = binary.BigEndian.AppendUint16(rdata, 3)
	rdata = binary.BigEndian.AppendUint16(rdata, 2)
	rdata = binary.BigEndian.AppendUint16(rdata, port)
	b4 := ip4.As4()
	rdata = binary.BigEndian.AppendUint16(rdata, 4)
	rdata = binary.BigEndian.AppendUint16(rdata, 4)
	rdata = append(rdata, b4[:]...)
	rdata = binary.BigEndian.AppendUint16(rdata, 7)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(dohPath)))
	rdata = append(rdata, dohPath...)

	var qn []byte
	for _, lbl := range strings.Split("_dns.resolver.arpa", ".") {
		qn = append(qn, byte(len(lbl)))
		qn = append(qn, lbl...)
	}
	qn = append(qn, 0)
	var pkt []byte
	pkt = append(pkt, req[:2]...)
	pkt = binary.BigEndian.AppendUint16(pkt, 0x8180)
	pkt = binary.BigEndian.AppendUint16(pkt, 1)
	pkt = binary.BigEndian.AppendUint16(pkt, 1)
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	pkt = binary.BigEndian.AppendUint16(pkt, 0)
	pkt = append(pkt, req[12:]...)
	pkt = append(pkt, qn...)
	pkt = binary.BigEndian.AppendUint16(pkt, core.DNSTypeSVCB)
	pkt = binary.BigEndian.AppendUint16(pkt, 1)
	pkt = binary.BigEndian.AppendUint32(pkt, 120)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(rdata)))
	return append(pkt, rdata...)
}

func TestRFC9462DDRVerificationAndAntiSpoof(t *testing.T) {
	feeds := NewThreatFeedManager(t.TempDir())
	g := NewDNSGuardServer(feeds, false)
	off := g.ProbeEncryptedUpstreams(true)
	if off["ddr_probe"] == nil {
		t.Fatalf("expected offline ddr_probe metadata in ProbeEncryptedUpstreams(true), got %+v", off)
	}

	udpSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, rerr := udpSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			rep := buildTestDDRWireReply(buf[:n], "dns.good.example", 443, netip.MustParseAddr("198.51.100.1"), "/dns-query{?dns}")
			_, _ = udpSrv.WriteTo(rep, addr)
		}
	}()

	validCert, validLeaf := makeSelfSignedDDRCert(t, "dns.good.example", []net.IP{net.ParseIP("198.51.100.1")})
	validAddr := startMockDDRTLS(t, validCert)
	validPool := x509.NewCertPool()
	validPool.AddCert(validLeaf)
	okRes := g.verifyDDRWith("198.51.100.1", udpSrv.LocalAddr().String(), validAddr, validPool)
	if okRes["ddr_supported"] != true || okRes["verified_ip_san"] != true || okRes["spoof_rejected"] != false || okRes["designated_target"] != "dns.good.example" {
		t.Fatalf("expected valid RFC 9462 DDR IP-SAN verification, got %+v", okRes)
	}

	spoofCert, spoofLeaf := makeSelfSignedDDRCert(t, "dns.good.example", []net.IP{net.ParseIP("198.51.100.99")})
	spoofAddr := startMockDDRTLS(t, spoofCert)
	spoofPool := x509.NewCertPool()
	spoofPool.AddCert(spoofLeaf)
	badRes := g.verifyDDRWith("198.51.100.1", udpSrv.LocalAddr().String(), spoofAddr, spoofPool)
	if badRes["ddr_supported"] != true || badRes["verified_ip_san"] != false || badRes["spoof_rejected"] != true || badRes["error"] != "tls_ip_san_mismatch" {
		t.Fatalf("expected RFC 9462 IP-SAN spoof rejection, got %+v", badRes)
	}
}

func TestDNSGuardCanaryDomainDeception(t *testing.T) {
	feeds := NewThreatFeedManager(t.TempDir())
	g := NewDNSGuardServer(feeds, false)
	var hooked atomic.Int32
	g.OnCanaryHit = func(dom, ip, qtype string) {
		if dom == "vault.canary.ipv7" && ip == "192.168.1.99" {
			hooked.Add(1)
		}
	}
	v := g.CheckDomain("vault.canary.ipv7")
	if !v.Blocked || v.Verdict != "DECEPTION_CANARY_HIT" || v.Score != 100 {
		t.Fatalf("expected CheckDomain DECEPTION_CANARY_HIT, got %+v", v)
	}
	q := core.BuildDNSQuery(0xCA7A, "vault.canary.ipv7", core.DNSTypeA)
	resp := g.HandleWireQuery(q, "192.168.1.99", 512)
	msg, err := core.ParseDNSMessage(resp)
	if err != nil || msg.RCode() != core.RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN wire reply for canary trap, got err=%v msg=%+v", err, msg)
	}
	deadline := time.Now().Add(1 * time.Second)
	for hooked.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	st := g.Status()
	if hooked.Load() != 1 || st["canary_hits"].(int64) != 1 || st["blocked_total"].(int64) != 1 {
		t.Fatalf("expected canary hit recorded and hook called, hooked=%d st=%+v", hooked.Load(), st)
	}
}

func TestDNSGuardAdaptivePrefetchAndStaleRefresh(t *testing.T) {
	var upstreamCalls atomic.Int32
	var upstreamDown atomic.Bool
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if upstreamDown.Load() {
			http.Error(w, "upstream down", http.StatusServiceUnavailable)
			return
		}
		upstreamCalls.Add(1)
		rWire, _ := core.BuildDNSResponse(raw, core.RCodeNoError, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, 20)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(rWire)
	}))
	defer dohSrv.Close()

	feeds := NewThreatFeedManager(t.TempDir())
	g := NewDNSGuardServer(feeds, false)
	g.Upstreams = []UpstreamEndpoint{{Name: "MockDoH", Protocol: "doh", Address: dohSrv.URL}}
	g.HTTPClient = dohSrv.Client()

	fakeNow := time.Unix(1700000000, 0)
	g.nowFn = func() time.Time { return fakeNow }

	// 1. Seed cache with 20s TTL (calls=1)
	q1 := core.BuildDNSQuery(0xA101, "prefetch.example", core.DNSTypeA)
	_ = g.HandleWireQuery(q1, "127.0.0.1", 512)
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call on seed, got %d", upstreamCalls.Load())
	}

	// 2. Advance 19s (5% remaining <= 10% threshold): client gets instant hit + background prefetch runs (calls=2)
	fakeNow = fakeNow.Add(19 * time.Second)
	_ = g.HandleWireQuery(q1, "127.0.0.1", 512)
	g.WaitPrefetches()
	if g.PrefetchHits.Load() != 1 || upstreamCalls.Load() != 2 {
		t.Fatalf("expected adaptive prefetch refresh, prefetch=%d calls=%d", g.PrefetchHits.Load(), upstreamCalls.Load())
	}

	// 3. Advance past fresh expiration while upstream is momentarily down -> RFC 8767 serve-stale triggers recheck
	fakeNow = fakeNow.Add(35 * time.Second)
	upstreamDown.Store(true)
	respStale := g.HandleWireQuery(q1, "127.0.0.1", 512)
	g.WaitPrefetches()
	msgStale, err := core.ParseDNSMessage(respStale)
	if err != nil || msgStale.RCode() != core.RCodeNoError || g.StaleHits.Load() != 1 {
		t.Fatalf("expected RFC 8767 stale fallback on upstream outage, err=%v stale=%d", err, g.StaleHits.Load())
	}

	// 4. Advance past 30s recheck timer with upstream back online -> background stale refresh restores fresh record
	fakeNow = fakeNow.Add(35 * time.Second)
	upstreamDown.Store(false)
	_ = g.HandleWireQuery(q1, "127.0.0.1", 512)
	g.WaitPrefetches()
	if g.StaleRefreshHits.Load() != 1 {
		t.Fatalf("expected RFC 8767 async stale refresh hit after 30s recheck, got %d", g.StaleRefreshHits.Load())
	}
}
