package proxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"netpulse/internal/core"
	"netpulse/internal/dns"
)

func TestEgressPolicyAntiSSRFCollectiveAndPAC(t *testing.T) {
	feeds := dns.NewThreatFeedManager(t.TempDir())
	feeds.SetCollectiveState(nil, []string{"185.220.101.55"})
	guard := dns.NewDNSGuardServer(feeds, false)
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		msg, _ := core.ParseDNSMessage(raw)
		ip := netip.MustParseAddr("127.0.0.1")
		if msg != nil && len(msg.Questions) > 0 && msg.Questions[0].Name == "public.example" {
			ip = netip.MustParseAddr("93.184.216.34")
		}
		reply, _ := core.BuildDNSResponse(raw, core.RCodeNoError, []netip.Addr{ip}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	defer dohSrv.Close()
	guard.Upstreams = []dns.UpstreamEndpoint{{Name: "MockDoH", Protocol: "doh", Address: dohSrv.URL}}
	guard.HTTPClient = dohSrv.Client()
	guard.RegisterOverlayHost("bob.ipv7", []netip.Addr{netip.MustParseAddr("fd77::7")})

	pol := EgressPolicy{DNSGuard: guard}
	for _, blocked := range []struct {
		target string
		port   int
		want   string
	}{
		{"169.254.169.254", 80, "BLOCKED_SSRF"},
		{"[64:ff9b::169.254.169.254]", 80, "BLOCKED_SSRF"},
		{"[64:ff9b:1::10.0.0.1]", 80, "BLOCKED_SSRF"},
		{"64:ff9b::185.220.101.55", 443, "BLOCKED_COLLECTIVE_IP"},
		{"93.184.216.34", 22, "BLOCKED_PORT"},
		{"eicar-test.ipvn7.invalid", 443, "BLOCKED"},
		{"rebind-local.example", 443, "BLOCKED_SSRF"},
	} {
		ok, reason, _ := pol.EvaluateCandidates(blocked.target, blocked.port)
		if ok || reason != blocked.want {
			t.Fatalf("EvaluateCandidates(%q,%d) = (%v,%s), want (false,%s)", blocked.target, blocked.port, ok, reason, blocked.want)
		}
	}

	okNat64, reasonPub, cands := pol.EvaluateCandidates("[64:ff9b::1.1.1.1]", 443)
	if !okNat64 || reasonPub != "OK" || len(cands) == 0 {
		t.Fatalf("expected well-known NAT64 64:ff9b::1.1.1.1 allowed, got ok=%v reason=%s", okNat64, reasonPub)
	}
	okV7, reasonV7, candsV7 := pol.EvaluateCandidates("bob.ipv7", 443)
	if !okV7 || reasonV7 != "OK_IPV7_OVERLAY" || len(candsV7) == 0 {
		t.Fatalf("expected bob.ipv7 allowed, got ok=%v reason=%s", okV7, reasonV7)
	}

	pac := BuildPACScript("127.0.0.1", 1080)
	if !strings.Contains(pac, "FindProxyForURL") || !strings.Contains(pac, "SOCKS5 127.0.0.1:1080") {
		t.Fatalf("BuildPACScript missing expected markers")
	}
}

func TestSocks5GatewayRelayAndBlockEndToEnd(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	targetPort := echoLn.Addr().(*net.TCPAddr).Port

	feeds := dns.NewThreatFeedManager(t.TempDir())
	guard := dns.NewDNSGuardServer(feeds, false)
	srv := NewSocks5GatewayServer(guard, true) // Allow loopback echo target for integration relay test
	addr, _, err := srv.Start("127.0.0.1", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{5, 1, 0})
	var auth [2]byte
	_, _ = io.ReadFull(conn, auth[:])
	if auth != [2]byte{5, 0} {
		t.Fatalf("bad socks5 auth reply: %v", auth)
	}
	// Connect to 127.0.0.1:targetPort
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:10], uint16(targetPort))
	_, _ = conn.Write(req)
	var rep [10]byte
	_, _ = io.ReadFull(conn, rep[:])
	if rep[1] != 0 {
		t.Fatalf("expected SOCKS5 CONNECT 0x00 reply, got 0x%02x", rep[1])
	}
	_, _ = conn.Write([]byte("ping-socks5"))
	echo := make([]byte, 11)
	_, _ = io.ReadFull(conn, echo)
	if string(echo) != "ping-socks5" {
		t.Fatalf("unexpected SOCKS5 relay data: %q", string(echo))
	}
	if st := srv.Status(); st["happy_eyeballs"] != "RFC 8305" || srv.DialWinsV4.Load() < 1 {
		t.Fatalf("expected SOCKS5 Happy Eyeballs v4 win telemetry, got status=%+v wins_v4=%d", st, srv.DialWinsV4.Load())
	}
}

func TestSocks5DuplexIdleTimeoutNotPrematureAndCountedOnce(t *testing.T) {
	streamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer streamLn.Close()
	go func() {
		for {
			c, err := streamLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Send 4 chunks spaced 90ms apart (total 360ms > 150ms idle timeout) with zero client writes
				for i := 0; i < 4; i++ {
					time.Sleep(90 * time.Millisecond)
					if _, werr := conn.Write([]byte("tick")); werr != nil {
						return
					}
				}
				time.Sleep(500 * time.Millisecond)
			}(c)
		}
	}()
	targetPort := streamLn.Addr().(*net.TCPAddr).Port

	feeds := dns.NewThreatFeedManager(t.TempDir())
	guard := dns.NewDNSGuardServer(feeds, false)
	srv := NewSocks5GatewayServer(guard, true)
	srv.RelayIdleTimeout = 160 * time.Millisecond
	addr, _, err := srv.Start("127.0.0.1", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{5, 1, 0})
	var auth [2]byte
	_, _ = io.ReadFull(conn, auth[:])
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:10], uint16(targetPort))
	_, _ = conn.Write(req)
	var rep [10]byte
	_, _ = io.ReadFull(conn, rep[:])

	// Client reads 4 ticks over 360ms (> 2x RelayIdleTimeout) without writing: connection must stay open!
	buf := make([]byte, 16)
	_, err = io.ReadFull(conn, buf)
	if err != nil || string(buf) != "ticktickticktick" {
		t.Fatalf("unidirectional active stream prematurely closed: err=%v got=%q", err, string(buf))
	}

	// Now sit idle until timeout fires; tunnel must close and TimedOutTotal must increment exactly by 1 (not 2)
	var tail [1]byte
	_, _ = conn.Read(tail[:])
	time.Sleep(40 * time.Millisecond)
	if got := srv.TimedOutTotal.Load(); got != 1 {
		t.Fatalf("expected TimedOutTotal == 1 per tunnel, got %d", got)
	}
}

func TestSocks5HappyEyeballsInterleavingAndFastFallback(t *testing.T) {
	inter := InterleavePinnedAddrs([]dns.PinnedAddr{
		{IP: "93.184.216.34", Family: 4},
		{IP: "93.184.216.35", Family: 4},
		{IP: "2606:2800:220:1:248:1893:25c8:1946", Family: 6},
	})
	if len(inter) != 3 || inter[0].Family != 6 || inter[1].Family != 4 || inter[2].Family != 4 {
		t.Fatalf("InterleavePinnedAddrs RFC 8305 order mismatch: %+v", inter)
	}

	// Simulate slow/blackholed candidate 192.0.2.1 (TEST-NET-1 drops/timeouts) followed by fast loopback listener
	fastLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fastLn.Close()
	go func() {
		for {
			c, err := fastLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := fastLn.Addr().(*net.TCPAddr).Port

	srv := NewSocks5GatewayServer(nil, true)
	srv.DialAttemptDelay = 25 * time.Millisecond
	t0 := time.Now()
	conn, win := srv.dialHappyEyeballs([]dns.PinnedAddr{
		{IP: "192.0.2.1", Family: 4},
		{IP: "127.0.0.1", Family: 4},
	}, port)
	elapsed := time.Since(t0)
	if conn == nil || win.IP != "127.0.0.1" {
		t.Fatalf("expected Happy Eyeballs fallback win on 127.0.0.1, got conn=%v win=%+v", conn, win)
	}
	_ = conn.Close()
	if elapsed > time.Second {
		t.Fatalf("expected Happy Eyeballs staggered race to beat sequential 4s timeout, took %v", elapsed)
	}
}

func TestJA4ClientHelloAndSQMWizard(t *testing.T) {
	chModern := BuildSyntheticClientHello(
		"cloudflare.com",
		"h2",
		[]uint16{0x0a0a, 0x1301, 0x1302}, // GREASE 0x0a0a must be ignored
		[]uint16{0x1a1a, 0x002b, 0x0005, 0x0017},
		[]uint16{0x0403, 0x0804},
	)
	obs, ok := ClassifyTLSClientHello("cloudflare.com", 443, chModern)
	if !ok || !strings.HasPrefix(obs.JA4A, "t13d02") || !strings.HasSuffix(obs.JA4A, "h2") || obs.Risk != "LOW" {
		t.Fatalf("unexpected modern JA4 observation: ok=%v obs=%+v", ok, obs)
	}

	chSusp := BuildSyntheticClientHello("", "", []uint16{0x002f}, []uint16{0x0017}, nil)
	suspObs, ok := ClassifyTLSClientHello("203.0.113.99", 443, chSusp)
	if !ok || !strings.HasPrefix(suspObs.JA4A, "t12i") || suspObs.Risk != "HIGH" {
		t.Fatalf("expected HIGH risk minimal no-SNI JA4, got ok=%v obs=%+v", ok, suspObs)
	}
	rtJA4, err := InspectRuntimeTLSJA4("cloudflare-dns.com")
	if err != nil || !strings.HasPrefix(rtJA4.JA4A, "t13d") || !strings.HasSuffix(rtJA4.JA4A, "h2") {
		t.Fatalf("InspectRuntimeTLSJA4 failed: err=%v obs=%+v", err, rtJA4)
	}

	// Verify live SOCKS5 passive JA4 inspection when client sends TLS ClientHello
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	srv := NewSocks5GatewayServer(nil, true)
	ep, _, err := srv.Start("127.0.0.1", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	c, err := net.DialTimeout("tcp", ep, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{5, 1, 0})
	var mr [2]byte
	_, _ = io.ReadFull(c, mr[:])
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	_, _ = c.Write(req)
	var rep [10]byte
	_, _ = io.ReadFull(c, rep[:])
	_, _ = c.Write(chModern)
	_ = c.Close()
	time.Sleep(80 * time.Millisecond)

	recent := srv.RecentJA4(5)
	if len(recent) == 0 || recent[0].SNI != "cloudflare.com" || recent[0].JA4 != obs.JA4 {
		t.Fatalf("expected live SOCKS5 JA4 capture matching %s, got %+v", obs.JA4, recent)
	}

	// Verify WDRR PacketPacer & Router Need Wizard
	plan := BuildRouterNeedPlan("gaming", RouterTelemetryInput{
		ProbeMeasured: true, DownloadMbps: 100.0, IdleMs: 12, LoadedMs: 95, BloatGrade: "D", PathMTU: 1450, IoTCount: 2, WiFiRSSIdBm: -74,
	})
	if plan.SQMTargetDownMbps != 88.0 || !plan.ZeroNetLoss || len(plan.Warnings) < 3 || plan.SQMSimulation.GamingFirstRank != 0 {
		t.Fatalf("unexpected router gaming wizard plan: %+v", plan)
	}
	for _, need := range []string{"teletrabajo", "hogar_iot", "privacidad"} {
		p := BuildRouterNeedPlan(need, RouterTelemetryInput{ProbeMeasured: true, DownloadMbps: 80, QUICReachable: true, IoTCount: 1})
		if len(p.Steps) < 3 || len(p.NextActions) == 0 {
			t.Fatalf("missing steps/actions for need %s", need)
		}
	}
}

func TestDeterministicFuzzInvariants(t *testing.T) {
	pol := EgressPolicy{}
	for i := 0; i < 60; i++ {
		raw := []byte{0x16, 0x03, 0x01, byte(i), byte(i * 7), 0x01, 0x00, byte(i), 0x03, 0x03}
		_, _ = ParseTLSClientHello(raw)
		_ = ClassifyJA4OrNil(i, raw)
		_, _, _ = pol.EvaluateCandidates(fmt.Sprintf("127.0.0.%d", (i%5)+1), 443)
		_ = ComputePaceIntervalUs(64+(i*37)%1400, float64(1+(i%200)))
	}
}

func ClassifyJA4OrNil(seed int, raw []byte) bool {
	if seed%2 == 0 {
		ch := BuildSyntheticClientHello(fmt.Sprintf("h%d.example.com", seed), "h2", []uint16{0x1301}, []uint16{0x002b, 0x0017}, []uint16{0x0403})
		_, ok := ClassifyTLSClientHello("example.com", 443, ch)
		return ok
	}
	_, ok := ClassifyTLSClientHello("raw", 443, raw)
	return ok
}

func TestAgentGuardLeastPrivilegeEgress(t *testing.T) {
	pol := NewAgentEgressPolicy(nil, []string{"api.deepseek.com", "github.com"}, nil)
	if ok, reason, _ := pol.EvaluateCandidates("api.deepseek.com", 22); ok || reason != "BLOCKED_PORT_LEAST_PRIVILEGE" {
		t.Fatalf("expected SSH port blocked for agent policy, got (%v, %s)", ok, reason)
	}
	if ok, reason, _ := pol.EvaluateCandidates("api.deepseek.com", 8080); ok || reason != "BLOCKED_PORT_LEAST_PRIVILEGE" {
		t.Fatalf("expected non-allowlisted HTTP alt port blocked for agent policy, got (%v, %s)", ok, reason)
	}
	if ok, reason, _ := pol.EvaluateCandidates("169.254.169.254", 443); ok || reason != "BLOCKED_SSRF" {
		t.Fatalf("expected metadata IP blocked by SSRF check, got (%v, %s)", ok, reason)
	}
	if ok, reason, _ := pol.EvaluateCandidates("1.1.1.1", 443); ok || reason != "BLOCKED_AGENT_RAW_IP" {
		t.Fatalf("expected raw IP literal blocked under AgentMode, got (%v, %s)", ok, reason)
	}
	if ok, reason, _ := pol.EvaluateCandidates("evil.example", 443); ok || reason != "BLOCKED_AGENT_DOMAIN_ALLOWLIST" {
		t.Fatalf("expected unapproved domain blocked by agent allowlist, got (%v, %s)", ok, reason)
	}
}
