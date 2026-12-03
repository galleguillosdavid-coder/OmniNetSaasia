package probe

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netpulse/internal/core"
)

func TestParsePingOutputENAndES(t *testing.T) {
	esOut := `Haciendo ping a 192.168.1.1 con 32 bytes de datos:
Respuesta desde 192.168.1.1: bytes=32 tiempo<1ms TTL=64
Respuesta desde 192.168.1.1: bytes=32 tiempo=14ms TTL=64
Paquetes: enviados = 2, recibidos = 2, perdidos = 0 (0% perdidos)`
	rtts, loss := ParsePingOutput(esOut)
	if len(rtts) != 2 || rtts[0] != 0.5 || rtts[1] != 14 || loss != 0 {
		t.Fatalf("ES ping parse failed: rtts=%v loss=%v", rtts, loss)
	}
	enOut := "64 bytes from 1.1.1.1: time=24.5 ms\n1 packets transmitted, 100% packet loss"
	rtts2, loss2 := ParsePingOutput(enOut)
	if len(rtts2) != 1 || rtts2[0] != 24.5 || loss2 != 100 {
		t.Fatalf("EN ping parse failed: rtts=%v loss=%v", rtts2, loss2)
	}
}

func TestMeasureBufferbloatLocalLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	payload := bytes.Repeat([]byte("A"), 256*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	res := MeasureBufferbloat(context.Background(), ln.Addr().String(), srv.URL, 600*time.Millisecond)
	if res.Grade == "" || res.PacketLossPct != 0 || res.DownloadMbps <= 0 || res.ResponsivenessRPM <= 0 {
		t.Fatalf("unexpected local bufferbloat result: %+v", res)
	}
}

func TestBenchmarkDNSLocalUDPAndDoH(t *testing.T) {
	// Local UDP DNS test server
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reply, _ := core.BuildDNSResponse(buf[:n], core.RCodeNoError, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 60)
			_, _ = pc.WriteTo(reply, addr)
		}
	}()

	// Local HTTP DoH test server (HTTP plain for test speed)
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1500)
		n, _ := r.Body.Read(buf)
		reply, _ := core.BuildDNSResponse(buf[:n], core.RCodeNoError, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	defer dohSrv.Close()

	results := BenchmarkDNS(context.Background(), []DNSBenchmarkTarget{
		{Provider: "LocalDoH", DoHURL: dohSrv.URL, Protocol: "doh"},
		{Provider: "LocalUDP", Address: pc.LocalAddr().String(), Protocol: "udp"},
		{Provider: "DeadUDP", Address: "127.0.0.1:1", Protocol: "udp"},
	})
	if len(results) != 3 || !results[0].Success || !results[1].Success || results[2].Success {
		t.Fatalf("BenchmarkDNS unexpected order/success: %+v", results)
	}
}

func TestProbeQUICVersionNegAndPathMTU(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 23 {
			return
		}
		var vn []byte
		vn = append(vn, 0x80, 0, 0, 0, 0, buf[5])
		vn = append(vn, buf[6:14]...)
		vn = append(vn, buf[14])
		vn = append(vn, buf[15:23]...)
		vn = binary.BigEndian.AppendUint32(vn, 0x00000001)
		vn = binary.BigEndian.AppendUint32(vn, 0x6b3343cf)
		_, _ = pc.WriteTo(vn, addr)
	}()

	qres := ProbeQUICVersionNeg(pc.LocalAddr().String(), time.Second)
	if !qres.Reachable || len(qres.Versions) != 2 || !strings.Contains(qres.Versions[0], "00000001") {
		t.Fatalf("ProbeQUICVersionNeg failed: %+v", qres)
	}

	if mtu := DiscoverPathMTU("test", func(p int) bool { return p <= 1464 }); mtu != 1492 {
		t.Fatalf("DiscoverPathMTU = %d, want 1492 (PPPoE)", mtu)
	}
	if mtu := DiscoverPathMTU("test", func(p int) bool { return p <= 1472 }); mtu != 1500 {
		t.Fatalf("DiscoverPathMTU = %d, want 1500", mtu)
	}
	calls := 0
	if mtu := DiscoverPathMTU("test", func(p int) bool {
		calls++
		return calls > 1 && p <= 1472
	}); mtu != 1500 {
		t.Fatalf("DiscoverPathMTU transient drop retry = %d, want 1500", mtu)
	}

	// Verify QUIC Version Negotiation retries once on transient packet drop
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	go func() {
		buf := make([]byte, 2048)
		_, _, _ = pc2.ReadFrom(buf) // drop first packet intentionally
		n, addr, err := pc2.ReadFrom(buf)
		if err != nil || n < 23 {
			return
		}
		var vn []byte
		vn = append(vn, 0x80, 0, 0, 0, 0, buf[5])
		vn = append(vn, buf[6:14]...)
		vn = append(vn, buf[14])
		vn = append(vn, buf[15:23]...)
		vn = binary.BigEndian.AppendUint32(vn, 0x00000001)
		_, _ = pc2.WriteTo(vn, addr)
	}()
	qRetry := ProbeQUICVersionNeg(pc2.LocalAddr().String(), 150*time.Millisecond)
	if !qRetry.Reachable {
		t.Fatalf("expected ProbeQUICVersionNeg to succeed on second attempt: %+v", qRetry)
	}

	// Verify HTTP/2 TLS DoH transport negotiates h2 even with custom TLSClientConfig
	h2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "HTTP/2 required", http.StatusHTTPVersionNotSupported)
			return
		}
		buf := make([]byte, 1500)
		n, _ := r.Body.Read(buf)
		reply, _ := core.BuildDNSResponse(buf[:n], core.RCodeNoError, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	defer h2Srv.Close()
	tr := newDoHTransport()
	pool := x509.NewCertPool()
	pool.AddCert(h2Srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	client := &http.Client{Timeout: time.Second, Transport: tr}
	req := core.BuildDNSQuery(0x7701, "cloudflare.com", core.DNSTypeA)
	rReq, _ := http.NewRequest(http.MethodPost, h2Srv.URL, bytes.NewReader(req))
	rReq.Header.Set("Content-Type", "application/dns-message")
	resp, err := client.Do(rReq)
	if err != nil {
		t.Fatalf("HTTP/2 DoH transport failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.CurveID == 0 {
		t.Fatalf("expected HTTP/2 200 OK with TLS CurveID from newDoHTransport, got proto=%d status=%d tls=%+v", resp.ProtoMajor, resp.StatusCode, resp.TLS)
	}
}

func TestDNSBenchmarkWarmH2ReuseAndResponsivenessRPM(t *testing.T) {
	if rpm := computeResponsivenessRPM(40.0); rpm != 1500 {
		t.Fatalf("computeResponsivenessRPM(40) = %d, want 1500", rpm)
	}
	if rpm0 := computeResponsivenessRPM(0); rpm0 != 0 {
		t.Fatalf("computeResponsivenessRPM(0) = %d, want 0", rpm0)
	}

	var newConns, h2Reqs atomic.Int32
	h2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 {
			h2Reqs.Add(1)
		}
		buf := make([]byte, 1500)
		n, _ := r.Body.Read(buf)
		reply, _ := core.BuildDNSResponse(buf[:n], core.RCodeNoError, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	h2Srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			newConns.Add(1)
		}
	}
	h2Srv.EnableHTTP2 = true
	h2Srv.StartTLS()
	defer h2Srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(h2Srv.Certificate())
	qwire := core.BuildDNSQuery(0x7701, "cloudflare.com", core.DNSTypeA)
	res := benchmarkDoHWithPool(context.Background(), DNSBenchmarkTarget{
		Provider: "LocalH2DoH", DoHURL: h2Srv.URL, Protocol: "doh",
	}, qwire, pool)
	if !res.Success || res.ColdMs <= 0 || res.AvgMs <= 0 || res.ProtoDetail != "HTTP/2.0" || res.TLSCurve == "" {
		t.Fatalf("unexpected warm HTTP/2 DoH benchmark result: %+v", res)
	}
	if newConns.Load() != 1 || h2Reqs.Load() != 3 {
		t.Fatalf("expected 1 reused TCP+TLS connection across 3 HTTP/2 requests, got conns=%d reqs=%d", newConns.Load(), h2Reqs.Load())
	}
}

func TestLatencyForecastInOfflineBufferbloat(t *testing.T) {
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("netpulse-ok"))
	}))
	defer dlSrv.Close()

	probeAddr := strings.TrimPrefix(dlSrv.URL, "http://")
	bb := MeasureBufferbloat(context.Background(), probeAddr, "", 200*time.Millisecond)
	if len(bb.RTTMsSamples) < 5 {
		t.Fatalf("expected >=5 RTT samples captured, got %d", len(bb.RTTMsSamples))
	}
	fc := core.AnalyzeLatencySamples(bb.RTTMsSamples)
	if fc.Samples != len(bb.RTTMsSamples) || fc.Trend == "" || fc.Explanation == "" {
		t.Fatalf("expected populated LatencyForecast from RTT samples, got %+v", fc)
	}
}

func TestRFC9250DoQMultiTargetAndQUICVersionDecode(t *testing.T) {
	decoded := DecodeQUICVersions([]string{"0x00000001", "0x6b3343cf", "0xfafaca3a", "0x00000001"})
	if len(decoded) != 2 || decoded[0] != "QUICv1 (RFC 9000)" || decoded[1] != "QUICv2 (RFC 9369)" {
		t.Fatalf("DecodeQUICVersions failed: %+v", decoded)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil || n < 23 {
				return
			}
			var vn []byte
			vn = append(vn, 0x80, 0, 0, 0, 0, buf[5])
			vn = append(vn, buf[6:14]...)
			vn = append(vn, buf[14])
			vn = append(vn, buf[15:23]...)
			vn = binary.BigEndian.AppendUint32(vn, 0x00000001)
			vn = binary.BigEndian.AppendUint32(vn, 0x6b3343cf)
			_, _ = pc.WriteTo(vn, addr)
		}
	}()

	res := ProbeDoQTargets([]string{"127.0.0.1:1", pc.LocalAddr().String()}, 120*time.Millisecond)
	if !res.Reachable || res.Target != pc.LocalAddr().String() || len(res.VersionNames) != 2 || res.VersionNames[1] != "QUICv2 (RFC 9369)" {
		t.Fatalf("expected ProbeDoQTargets fallback to secondary DoQ responder, got %+v", res)
	}
	resH3 := ProbeDoH3Targets([]string{"127.0.0.1:1", pc.LocalAddr().String()}, 120*time.Millisecond)
	if !resH3.Reachable || resH3.Target != pc.LocalAddr().String() {
		t.Fatalf("expected ProbeDoH3Targets anycast race to reach responder, got %+v", resH3)
	}
}
