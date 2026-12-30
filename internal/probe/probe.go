package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpulse/internal/core"
)

// DNSBenchmarkTarget describes an upstream resolver to benchmark over DoH or UDP/53.
type DNSBenchmarkTarget struct {
	Provider      string  `json:"provider"`
	Address       string  `json:"address"`
	DoHURL        string  `json:"doh_url,omitempty"`
	Protocol      string  `json:"protocol"`
	ProtoDetail   string  `json:"proto_detail,omitempty"`
	AvgMs         float64 `json:"avg_ms"`
	ColdMs        float64 `json:"cold_ms,omitempty"`
	Success       bool    `json:"success"`
	TLSCurve      string  `json:"tls_curve,omitempty"`
	PQCNegotiated bool    `json:"pqc_negotiated,omitempty"`
}

// BufferbloatResult measures idle vs loaded latency delta under saturation stream.
type BufferbloatResult struct {
	IdleAvgMs         float64 `json:"idle_avg_ms"`
	LoadedAvgMs       float64 `json:"loaded_avg_ms"`
	DeltaMs           float64 `json:"delta_ms"`
	JitterMs          float64 `json:"jitter_ms"`
	PacketLossPct     float64 `json:"packet_loss_pct"`
	Grade             string    `json:"grade"`
	ResponsivenessRPM int       `json:"responsiveness_rpm,omitempty"`
	DownloadMbps      float64   `json:"download_mbps"`
	RTTMsSamples      []float64 `json:"-"`
}

// QUICProbeResult checks UDP reachability and QUIC version negotiation (RFC 9000 / 9369 / 9250).
type QUICProbeResult struct {
	Reachable    bool     `json:"reachable"`
	Target       string   `json:"target"`
	RTTMs        float64  `json:"rtt_ms"`
	Versions     []string `json:"versions,omitempty"`
	VersionNames []string `json:"version_names,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// ProbeReport summarizes causal physical telemetry across LAN, Router, DNS, QUIC, and MTU.
type ProbeReport struct {
	Timestamp     int64                `json:"timestamp"`
	GatewayIP     string               `json:"gateway_ip"`
	GatewayRTTMs  float64              `json:"gateway_rtt_ms"`
	GatewayLoss   float64              `json:"gateway_loss_pct"`
	Bufferbloat   BufferbloatResult    `json:"bufferbloat"`
	DNSBenchmarks []DNSBenchmarkTarget `json:"dns_benchmarks"`
	FastestDNS    string               `json:"fastest_dns"`
	FastestDNSMs  float64              `json:"fastest_dns_ms"`
	HTTP3QUIC       QUICProbeResult      `json:"http3_quic"`
	DoQ             QUICProbeResult      `json:"doq"`
	PathMTU         int                  `json:"path_mtu"`
	LatencyForecast core.LatencyForecast `json:"latency_forecast,omitempty"`
}

var (
	pingTimeRe = regexp.MustCompile(`(?i)(?:time|tiempo)\s*[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*ms`)
	pingLossRe = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*%`)
	winGwRe    = regexp.MustCompile(`^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)`)
)

// ParsePingOutput extracts RTT samples (ms) and packet loss percentage from EN/ES OS ping output.
func ParsePingOutput(output string) ([]float64, float64) {
	var rtts []float64
	loss := 100.0
	parsedLoss := false
	for _, line := range strings.Split(output, "\n") {
		if m := pingTimeRe.FindStringSubmatch(line); len(m) == 2 {
			val := strings.ReplaceAll(m[1], ",", ".")
			if ms, err := strconv.ParseFloat(val, 64); err == nil {
				if strings.Contains(line, "<1ms") || strings.Contains(line, "<1 ms") {
					ms = 0.5
				}
				rtts = append(rtts, ms)
			}
		}
		if strings.Contains(strings.ToLower(line), "loss") || strings.Contains(strings.ToLower(line), "perdidos") {
			if m := pingLossRe.FindStringSubmatch(line); len(m) == 2 {
				if p, err := strconv.ParseFloat(m[1], 64); err == nil {
					loss = p
					parsedLoss = true
				}
			}
		}
	}
	if !parsedLoss && len(rtts) > 0 {
		loss = 0.0
	}
	return rtts, loss
}

// DetectDefaultGateway inspects the OS routing table to find the active IPv4 default gateway.
func DetectDefaultGateway() string {
	cmd := exec.Command("ip", "route", "show", "default")
	if runtime.GOOS == "windows" {
		cmd = exec.Command("route", "print", "0.0.0.0")
	}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if runtime.GOOS == "windows" {
			if m := winGwRe.FindStringSubmatch(line); len(m) == 2 {
				return m[1]
			}
		} else if fields := strings.Fields(line); len(fields) >= 3 && fields[0] == "default" && fields[1] == "via" {
			return fields[2]
		}
	}
	return ""
}

// PingHost executes a bounded OS ICMP echo probe (read-only) and returns avg ms and loss %.
func PingHost(ctx context.Context, host string, count int) (float64, float64) {
	if strings.TrimSpace(host) == "" || count <= 0 {
		return 0, 100
	}
	nFlag, wFlag, wVal := "-c", "-W", "1"
	if runtime.GOOS == "windows" {
		nFlag, wFlag, wVal = "-n", "-w", "800"
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(count+2)*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ping", nFlag, strconv.Itoa(count), wFlag, wVal, host).CombinedOutput()
	rtts, loss := ParsePingOutput(string(out))
	if len(rtts) == 0 {
		if err != nil {
			return 0, 100
		}
		return 0, loss
	}
	var sum float64
	for _, v := range rtts {
		sum += v
	}
	return math.Round((sum/float64(len(rtts)))*100) / 100, loss
}

// MeasureTCPHandshakes measures pure TCP connect handshake latency without needing ICMP privileges.
func MeasureTCPHandshakes(ctx context.Context, target string, samples int, perTimeout time.Duration) ([]float64, float64) {
	var rtts []float64
	var failed int
	dialer := net.Dialer{Timeout: perTimeout}
	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			failed += samples - i
			break
		}
		t0 := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", target)
		elapsed := float64(time.Since(t0).Microseconds()) / 1000.0
		if err != nil {
			failed++
			continue
		}
		_ = conn.Close()
		rtts = append(rtts, math.Round(elapsed*100)/100)
	}
	if samples == 0 {
		return nil, 0
	}
	loss := math.Round((float64(failed)/float64(samples))*10000) / 100
	return rtts, loss
}

func avgSlice(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	return math.Round((sum/float64(len(vals)))*100) / 100
}

func runDownloadLoad(ctx context.Context, downloadURL string, loadDur time.Duration) (<-chan int64, <-chan time.Duration) {
	bytesCh := make(chan int64, 1)
	durCh := make(chan time.Duration, 1)
	dlReady := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() { readyOnce.Do(func() { close(dlReady) }) }
	go func() {
		defer markReady()
		t0 := time.Now()
		client := &http.Client{Timeout: loadDur, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
		if err != nil {
			bytesCh <- 0
			durCh <- 0
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			bytesCh <- 0
			durCh <- 0
			return
		}
		defer resp.Body.Close()
		markReady()
		n, _ := io.Copy(io.Discard, resp.Body)
		el := time.Since(t0)
		if n > 0 && el <= 0 {
			el = time.Microsecond
		}
		bytesCh <- n
		durCh <- el
	}()
	select {
	case <-dlReady:
	case <-time.After(loadDur / 2):
	}
	time.Sleep(80 * time.Millisecond)
	return bytesCh, durCh
}

// MeasureBufferbloat compares idle RTT against parallel saturation download RTT to grade router queues A+..F.
func MeasureBufferbloat(ctx context.Context, probeAddr, downloadURL string, loadDur time.Duration) BufferbloatResult {
	idleRTTs, idleLoss := MeasureTCPHandshakes(ctx, probeAddr, 5, 1200*time.Millisecond)
	idleAvg := avgSlice(idleRTTs)
	loadCtx, cancel := context.WithTimeout(ctx, loadDur)
	defer cancel()
	var bytesCh <-chan int64
	var durCh <-chan time.Duration
	if downloadURL != "" {
		bytesCh, durCh = runDownloadLoad(loadCtx, downloadURL, loadDur)
	}
	loadedRTTs, loadedLoss := MeasureTCPHandshakes(loadCtx, probeAddr, 5, 1200*time.Millisecond)
	cancel()
	var dlBytes int64
	var dlElapsed time.Duration
	if bytesCh != nil {
		dlBytes, dlElapsed = <-bytesCh, <-durCh
	}
	loadedAvg := avgSlice(loadedRTTs)
	if loadedAvg == 0 {
		loadedAvg = idleAvg
	}
	return buildBufferbloatSummary(idleAvg, loadedAvg, idleRTTs, loadedRTTs, max(idleLoss, loadedLoss), dlBytes, dlElapsed)
}

func buildBufferbloatSummary(idleAvg, loadedAvg float64, idleRTTs, loadedRTTs []float64, maxLoss float64, dlBytes int64, dlElapsed time.Duration) BufferbloatResult {
	grade, delta := core.GradeBufferbloat(idleAvg, loadedAvg)
	var mbps float64
	if dlBytes > 0 && dlElapsed > 0 {
		mbps = math.Round(((float64(dlBytes)*8)/dlElapsed.Seconds()/1_000_000)*100) / 100
	}
	allRTTs := append(idleRTTs, loadedRTTs...)
	return BufferbloatResult{
		IdleAvgMs: idleAvg, LoadedAvgMs: loadedAvg, DeltaMs: delta,
		JitterMs: core.ComputeRFC3550Jitter(allRTTs), PacketLossPct: maxLoss, Grade: grade,
		ResponsivenessRPM: computeResponsivenessRPM(loadedAvg), DownloadMbps: mbps, RTTMsSamples: allRTTs,
	}
}

func computeResponsivenessRPM(loadedAvgMs float64) int {
	if loadedAvgMs <= 0 {
		return 0
	}
	return int(math.Round(60000.0 / math.Max(loadedAvgMs, 0.5)))
}

// DefaultDNSTargets returns Anycast DoH and UDP DNS benchmark targets.
func DefaultDNSTargets() []DNSBenchmarkTarget {
	return []DNSBenchmarkTarget{
		{Provider: "Cloudflare DoH (PQC)", Address: "1.1.1.1:443", DoHURL: "https://1.1.1.1/dns-query", Protocol: "doh"},
		{Provider: "Quad9 DoH", Address: "9.9.9.9:443", DoHURL: "https://9.9.9.9/dns-query", Protocol: "doh"},
		{Provider: "Google DoH", Address: "8.8.8.8:443", DoHURL: "https://8.8.8.8/dns-query", Protocol: "doh"},
		{Provider: "Cloudflare UDP", Address: "1.1.1.1:53", Protocol: "udp"},
		{Provider: "Google UDP", Address: "8.8.8.8:53", Protocol: "udp"},
	}
}

func newDoHTransport() *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		},
	}
}

func probeQueryCopy(base []byte, seq byte) []byte {
	q := append([]byte(nil), base...)
	if len(q) >= 2 {
		q[1] = q[1] + seq
	}
	return q
}

func doSingleDoH(ctx context.Context, client *http.Client, dohURL string, qwire []byte) (float64, string, tls.CurveID, bool) {
	t0 := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(qwire))
	if err != nil {
		return 0, "", 0, false
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", 0, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/dns-message") {
		return 0, "", 0, false
	}
	if _, err := core.ParseDNSMessage(body); err != nil {
		return 0, "", 0, false
	}
	var curve tls.CurveID
	if resp.TLS != nil {
		curve = resp.TLS.CurveID
	}
	return elapsedMs(t0), resp.Proto, curve, true
}

func elapsedMs(t0 time.Time) float64 {
	ms := math.Round((float64(time.Since(t0).Nanoseconds())/1e6)*100) / 100
	if ms < 0.01 {
		return 0.01
	}
	return ms
}

func benchmarkDoHWithPool(ctx context.Context, t DNSBenchmarkTarget, qwire []byte, pool *x509.CertPool) DNSBenchmarkTarget {
	tr := newDoHTransport()
	if pool != nil {
		tr.TLSClientConfig.RootCAs = pool
	}
	client := &http.Client{Timeout: 1800 * time.Millisecond, Transport: tr}
	defer client.CloseIdleConnections()

	coldMs, proto, curve, ok := doSingleDoH(ctx, client, t.DoHURL, probeQueryCopy(qwire, 0))
	if !ok {
		return t
	}
	t.ColdMs = coldMs
	t.ProtoDetail = proto
	if curve != 0 {
		t.TLSCurve = curve.String()
		t.PQCNegotiated = curve == tls.X25519MLKEM768
	}
	var warm []float64
	for step := byte(1); step <= 2; step++ {
		if ms, p2, _, wOK := doSingleDoH(ctx, client, t.DoHURL, probeQueryCopy(qwire, step)); wOK {
			warm = append(warm, ms)
			if p2 != "" {
				t.ProtoDetail = p2
			}
		}
	}
	t.Success = true
	if len(warm) > 0 {
		t.AvgMs = avgSlice(warm)
	} else {
		t.AvgMs = coldMs
	}
	return t
}

func doSingleUDPDNS(conn net.Conn, qwire []byte) (float64, bool) {
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	t0 := time.Now()
	if _, err := conn.Write(qwire); err != nil {
		return 0, false
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, false
	}
	if _, err := core.ParseDNSMessage(buf[:n]); err != nil {
		return 0, false
	}
	return elapsedMs(t0), true
}

func benchmarkUDPResolver(ctx context.Context, t DNSBenchmarkTarget, qwire []byte) DNSBenchmarkTarget {
	conn, err := (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(ctx, "udp", t.Address)
	if err != nil {
		return t
	}
	defer conn.Close()
	coldMs, ok := doSingleUDPDNS(conn, probeQueryCopy(qwire, 0))
	if !ok {
		return t
	}
	t.ColdMs = coldMs
	t.ProtoDetail = "UDP/53"
	var warm []float64
	for step := byte(1); step <= 2; step++ {
		if ms, wOK := doSingleUDPDNS(conn, probeQueryCopy(qwire, step)); wOK {
			warm = append(warm, ms)
		}
	}
	t.Success = true
	if len(warm) > 0 {
		t.AvgMs = avgSlice(warm)
	} else {
		t.AvgMs = coldMs
	}
	return t
}

func benchmarkOneResolver(ctx context.Context, t DNSBenchmarkTarget, qwire []byte) DNSBenchmarkTarget {
	if t.Protocol == "doh" && t.DoHURL != "" {
		return benchmarkDoHWithPool(ctx, t, qwire, nil)
	}
	return benchmarkUDPResolver(ctx, t, qwire)
}

// BenchmarkDNS probes resolvers concurrently and sorts successful endpoints fastest first.
func BenchmarkDNS(ctx context.Context, targets []DNSBenchmarkTarget) []DNSBenchmarkTarget {
	if len(targets) == 0 {
		targets = DefaultDNSTargets()
	}
	qwire := core.BuildDNSQuery(0x7701, "cloudflare.com", core.DNSTypeA)
	out := make([]DNSBenchmarkTarget, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, item DNSBenchmarkTarget) {
			defer wg.Done()
			out[idx] = benchmarkOneResolver(ctx, item, qwire)
		}(i, tgt)
	}
	wg.Wait()
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Success != out[j].Success {
			return out[i].Success
		}
		return out[i].AvgMs < out[j].AvgMs
	})
	return out
}

// DecodeQUICVersions maps raw RFC 9000 / RFC 9369 version hex strings to human labels, skipping GREASE.
func DecodeQUICVersions(versions []string) []string {
	var names []string
	seen := map[string]bool{}
	for _, raw := range versions {
		low := strings.ToLower(strings.TrimSpace(raw))
		if len(low) == 10 && low[3] == 'a' && low[5] == 'a' && low[7] == 'a' && low[9] == 'a' {
			continue // Ignore RFC 9000 GREASE entropy versions (0x?a?a?a?a)
		}
		label := low
		switch low {
		case "0x00000001":
			label = "QUICv1 (RFC 9000)"
		case "0x6b3343cf":
			label = "QUICv2 (RFC 9369)"
		case "0x709a50c4":
			label = "QUICv2-draft"
		}
		if !seen[label] {
			seen[label] = true
			names = append(names, label)
		}
	}
	return names
}

// ProbeQUICTargets probes candidate QUIC UDP endpoints concurrently and returns the fastest responder.
func ProbeQUICTargets(targets, defaults []string, timeout time.Duration) QUICProbeResult {
	if len(targets) == 0 {
		targets = defaults
	}
	results := make([]QUICProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, ep string) {
			defer wg.Done()
			results[idx] = ProbeQUICVersionNeg(ep, timeout)
		}(i, tgt)
	}
	wg.Wait()
	var best QUICProbeResult
	for _, r := range results {
		if r.Reachable && (!best.Reachable || r.RTTMs < best.RTTMs) {
			best = r
		}
	}
	if best.Reachable {
		return best
	}
	return results[0]
}

// ProbeDoQTargets probes candidate RFC 9250 DoQ endpoints concurrently and returns the fastest responder.
func ProbeDoQTargets(targets []string, timeout time.Duration) QUICProbeResult {
	return ProbeQUICTargets(targets, []string{"94.140.14.14:853", "94.140.15.15:853", "149.112.112.112:853"}, timeout)
}

// ProbeDoH3Targets probes candidate DoH3 / HTTP3 anycast UDP/443 endpoints concurrently.
func ProbeDoH3Targets(targets []string, timeout time.Duration) QUICProbeResult {
	return ProbeQUICTargets(targets, []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}, timeout)
}

// ProbeQUICVersionNeg sends a 1200-byte RFC 9000 Initial grease probe to test UDP QUIC/DoQ reachability.
func ProbeQUICVersionNeg(target string, timeout time.Duration) QUICProbeResult {
	var res QUICProbeResult
	for attempt := 0; attempt < 2; attempt++ {
		res = probeQUICOnce(target, timeout)
		if res.Reachable {
			return res
		}
	}
	return res
}

func parseQUICVersionList(buf []byte, n int) []string {
	var out []string
	dcidLen := int(buf[5])
	off := 6 + dcidLen
	if off >= n {
		return out
	}
	scidLen := int(buf[off])
	off += 1 + scidLen
	for off+4 <= n {
		if v := binary.BigEndian.Uint32(buf[off : off+4]); v != 0 {
			out = append(out, fmt.Sprintf("0x%08x", v))
		}
		off += 4
	}
	return out
}

func probeQUICOnce(target string, timeout time.Duration) QUICProbeResult {
	res := QUICProbeResult{Target: target}
	pkt := make([]byte, 1200)
	pkt[0], pkt[5], pkt[14] = 0xc3, 8, 8
	binary.BigEndian.PutUint32(pkt[1:5], 0x0a0a0a0a)
	_, _ = rand.Read(pkt[6:14])
	_, _ = rand.Read(pkt[15:23])

	conn, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	t0 := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		res.Error = err.Error()
		return res
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.RTTMs = math.Round((float64(time.Since(t0).Microseconds())/1000.0)*100) / 100
	if n < 7 || (buf[0]&0x80) == 0 || binary.BigEndian.Uint32(buf[1:5]) != 0 {
		res.Error = "invalid quic version negotiation response"
		return res
	}
	res.Reachable = true
	res.Versions = parseQUICVersionList(buf, n)
	res.VersionNames = DecodeQUICVersions(res.Versions)
	return res
}

// DiscoverPathMTU binary-searches maximum non-fragmenting Path MTU using pingFn (or OS DF ping if nil).
func DiscoverPathMTU(host string, pingFn func(payload int) bool) int {
	if pingFn == nil {
		if strings.TrimSpace(host) == "" {
			return 1500
		}
		pingFn = func(payload int) bool {
			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.Command("ping", "-f", "-l", strconv.Itoa(payload), "-n", "1", "-w", "1000", host)
			} else {
				cmd = exec.Command("ping", "-M", "do", "-s", strconv.Itoa(payload), "-c", "1", "-W", "1", host)
			}
			return cmd.Run() == nil
		}
	}
	probeDF := func(payload int) bool {
		return pingFn(payload) || pingFn(payload)
	}
	lo, hi, best := 1200, 1472, 1200
	if !probeDF(lo) {
		return 1280
	}
	if probeDF(hi) {
		return hi + 28
	}
	for lo <= hi {
		mid := (lo + hi) / 2
		if probeDF(mid) {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best + 28
}

func runIdleNetworkProbes(ctx context.Context, gw string, rep *ProbeReport) {
	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		if gw != "" {
			rep.GatewayRTTMs, rep.GatewayLoss = PingHost(ctx, gw, 3)
		}
	}()
	go func() {
		defer wg.Done()
		rep.DNSBenchmarks = BenchmarkDNS(ctx, nil)
		for _, item := range rep.DNSBenchmarks {
			if item.Success {
				rep.FastestDNS, rep.FastestDNSMs = item.Provider, item.AvgMs
				return
			}
		}
	}()
	go func() { defer wg.Done(); rep.HTTP3QUIC = ProbeDoH3Targets(nil, 1200*time.Millisecond) }()
	go func() { defer wg.Done(); rep.DoQ = ProbeDoQTargets(nil, 1200*time.Millisecond) }()
	go func() { defer wg.Done(); rep.PathMTU = DiscoverPathMTU("1.1.1.1", nil) }()
	wg.Wait()
}

// RunQuickDiagnostic runs idle probes (gateway, DNS, QUIC/DoQ, PathMTU) before loaded bufferbloat saturation.
func RunQuickDiagnostic(ctx context.Context, downloadURL string) ProbeReport {
	if downloadURL == "" {
		downloadURL = "https://speed.cloudflare.com/__down?bytes=4000000"
	}
	gw := DetectDefaultGateway()
	rep := ProbeReport{Timestamp: time.Now().Unix(), GatewayIP: gw}
	runIdleNetworkProbes(ctx, gw, &rep)
	// Run download saturation separately so bufferbloat load never induces false ICMP/UDP drops above.
	rep.Bufferbloat = MeasureBufferbloat(ctx, "1.1.1.1:443", downloadURL, 2200*time.Millisecond)
	rep.LatencyForecast = core.AnalyzeLatencySamples(rep.Bufferbloat.RTTMsSamples)
	return rep
}
