package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/core"
)

// DomainVerdict reports phishing/blocklist evaluation for a single host/URL.
type DomainVerdict struct {
	Host        string   `json:"host"`
	Blocked     bool     `json:"blocked"`
	Verdict     string   `json:"verdict"`
	Score       int      `json:"risk_score"`
	Reasons     []string `json:"reasons,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
}

// UpstreamEndpoint describes a DoH or Strict-DoT upstream resolver.
type UpstreamEndpoint struct {
	Name       string `json:"name"`
	Protocol   string `json:"protocol"` // "doh" or "dot"
	Address    string `json:"address"`  // URL for doh, host:port for dot
	ServerName string `json:"server_name,omitempty"`
}

// PinnedAddr represents a verified IP candidate ready for connection pinning.
type PinnedAddr struct {
	IP     string
	Family int // 4 or 6
}

type cacheEntry struct {
	wire       []byte
	qname      string
	qtype      uint16
	storedAt   time.Time
	expiresAt  time.Time
	staleUntil time.Time
}

// DNSGuardServer provides local UDP+TCP RFC 7766 DNS sinkholing, Anti-Rebinding, and DoH/Strict-DoT forwarding.
type DNSGuardServer struct {
	Feeds           *ThreatFeedManager
	Upstreams       []UpstreamEndpoint
	HTTPClient      *http.Client
	DNSSECEnforced  bool
	PrefetchEnabled bool
	MaxCacheEntries int
	StaleWindow     time.Duration
	RateLimiter     *core.IPRateLimiter
	BeaconTracker   *core.BeaconTracker
	OverlayRegistry map[string][]netip.Addr
	OnCanaryHit     func(domain, clientIP, qtype string)

	nowFn            func() time.Time
	mu               sync.RWMutex
	running          bool
	listenAddr       string
	listenPort       int
	posCache         map[string]cacheEntry
	negCache         map[string]cacheEntry
	prefetching      map[string]bool
	staleLastAttempt map[string]time.Time
	recentBlks       []map[string]any
	recentCanaries   []map[string]any
	udpConn          net.PacketConn
	tcpListener      net.Listener
	stopCh           chan struct{}
	wg               sync.WaitGroup

	QueriesTotal     atomic.Int64
	BlockedTotal     atomic.Int64
	CanaryHits       atomic.Int64
	TunnelBlocks     atomic.Int64
	NXDomainBursts   atomic.Int64
	RebindingBlocks  atomic.Int64
	CacheHits        atomic.Int64
	PrefetchHits     atomic.Int64
	StaleHits        atomic.Int64
	StaleRefreshHits atomic.Int64
	UpstreamErrors   atomic.Int64
}

var localRebindExemptSuffixes = []string{".local", ".lan", ".home.arpa", ".ipv7"}

// NewDNSGuardServer creates a configured DNS Guard with X25519MLKEM768 DoH + Strict-DoT upstreams.
func NewDNSGuardServer(feeds *ThreatFeedManager, dnssecEnforced bool) *DNSGuardServer {
	return &DNSGuardServer{
		Feeds:           feeds,
		DNSSECEnforced:  dnssecEnforced,
		PrefetchEnabled: true,
		MaxCacheEntries: 2048,
		StaleWindow:     time.Hour,
		RateLimiter:     core.NewIPRateLimiter(200, 10.0, 2048),
		BeaconTracker:   core.NewBeaconTracker(256),
		OverlayRegistry: map[string][]netip.Addr{
			"self.ipv7": {netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("fd77::1")},
		},
		Upstreams: []UpstreamEndpoint{
			{Name: "Cloudflare DoH", Protocol: "doh", Address: "https://1.1.1.1/dns-query"},
			{Name: "Google DoH", Protocol: "doh", Address: "https://8.8.8.8/dns-query"},
			{Name: "Cloudflare Strict-DoT", Protocol: "dot", Address: "1.1.1.1:853", ServerName: "cloudflare-dns.com"},
			{Name: "Quad9 Strict-DoT", Protocol: "dot", Address: "9.9.9.9:853", ServerName: "dns.quad9.net"},
		},
		HTTPClient: &http.Client{
			Timeout: 3500 * time.Millisecond,
			Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
				},
			},
		},
		posCache:         map[string]cacheEntry{},
		negCache:         map[string]cacheEntry{},
		prefetching:      map[string]bool{},
		staleLastAttempt: map[string]time.Time{},
	}
}

// RegisterOverlayHost maps a `.ipv7` overlay name to IPv4/IPv6 overlay addresses.
func (g *DNSGuardServer) RegisterOverlayHost(name string, addrs []netip.Addr) {
	norm := core.NormalizeDomain(name)
	if norm == "" {
		return
	}
	g.mu.Lock()
	g.OverlayRegistry[norm] = append([]netip.Addr(nil), addrs...)
	g.mu.Unlock()
}

// CheckDomain runs allowlist, blocklist, and zero-day phishing/tunneling heuristic evaluation.
func (g *DNSGuardServer) CheckDomain(raw string) DomainVerdict {
	heur := core.InspectDomainHeuristics(raw)
	host := heur.Host
	if host == "canary.ipv7" || strings.HasSuffix(host, ".canary.ipv7") {
		return DomainVerdict{Host: host, Blocked: true, Verdict: "DECEPTION_CANARY_HIT", Score: 100, Reasons: []string{"deception_canary_dns"}, Explanation: "Dominio señuelo CanaryShield (.canary.ipv7): activa trampa NXDOMAIN y alerta crítica."}
	}
	if host == "" {
		return DomainVerdict{Verdict: "INVALID", Explanation: "Dominio o URL inválido."}
	}
	if host == "canary.ipv7" || strings.HasSuffix(host, ".canary.ipv7") {
		return DomainVerdict{Host: host, Blocked: true, Verdict: "DECEPTION_CANARY_HIT", Score: 100, Reasons: []string{"deception_canary"}, Explanation: "Señuelo DNS .canary.ipv7 activado: posible reconocimiento interno."}
	}
	if g.Feeds != nil {
		if g.Feeds.IsAllowed(host) {
			return DomainVerdict{Host: host, Blocked: false, Verdict: "ALLOWLISTED", Score: 0, Explanation: "Permitido explícitamente por tu regla local (allowlist)."}
		}
		if blocked, reason := g.Feeds.IsBlocked(host); blocked {
			return DomainVerdict{Host: host, Blocked: true, Verdict: "BLOCKED", Reasons: []string{reason}, Score: 100, Explanation: "Bloqueado por lista de amenazas (" + reason + ")."}
		}
	}
	if heur.Verdict == "DANGEROUS" {
		return DomainVerdict{Host: host, Blocked: true, Verdict: "DANGEROUS", Score: heur.RiskScore, Reasons: heur.Reasons, Explanation: heur.Explanation}
	}
	return DomainVerdict{Host: host, Blocked: false, Verdict: heur.Verdict, Score: heur.RiskScore, Reasons: heur.Reasons, Explanation: heur.Explanation}
}

func hasTunnelReason(reasons []string) bool {
	for _, r := range reasons {
		if strings.Contains(r, "tunnel") || r == "hex_payload_label" || r == "multi_label_dns_payload" {
			return true
		}
	}
	return false
}

func (g *DNSGuardServer) recordBlock(qname, reason, explanation string) {
	g.BlockedTotal.Add(1)
	g.mu.Lock()
	defer g.mu.Unlock()
	if explanation == "" {
		explanation = core.ExplainDomainReasons("BLOCKED", []string{reason})
	}
	entry := map[string]any{"timestamp": time.Now().Unix(), "domain": qname, "reason": reason, "explanation": explanation}
	g.recentBlks = append([]map[string]any{entry}, g.recentBlks...)
	if len(g.recentBlks) > 100 {
		g.recentBlks = g.recentBlks[:100]
	}
}

func (g *DNSGuardServer) recordCanaryDNS(qname, clientIP, qtype string) {
	g.CanaryHits.Add(1)
	if qtype == "" {
		qtype = "dns"
	}
	entry := map[string]any{
		"timestamp": time.Now().Unix(),
		"channel":   "dns",
		"domain":    qname,
		"source_ip": clientIP,
		"qtype":     qtype,
		"code":      "DECEPTION_CANARY_HIT",
	}
	g.mu.Lock()
	g.recentCanaries = append([]map[string]any{entry}, g.recentCanaries...)
	if len(g.recentCanaries) > 40 {
		g.recentCanaries = g.recentCanaries[:40]
	}
	cb := g.OnCanaryHit
	g.mu.Unlock()
	g.recordBlock(qname, "DECEPTION_CANARY_DNS", "Señuelo DNS .canary.ipv7 activado: posible reconocimiento interno.")
	if cb != nil {
		go cb(qname, clientIP, qtype)
	}
}

func (g *DNSGuardServer) lookupOverlay(qname string) ([]netip.Addr, bool) {
	if qname != "ipv7" && !strings.HasSuffix(qname, ".ipv7") {
		return nil, false
	}
	g.mu.RLock()
	addrs, ok := g.OverlayRegistry[qname]
	g.mu.RUnlock()
	return addrs, ok
}

func isLocalRebindExempt(qname string) bool {
	for _, suf := range localRebindExemptSuffixes {
		if qname == strings.TrimPrefix(suf, ".") || strings.HasSuffix(qname, suf) {
			return true
		}
	}
	return false
}

func (g *DNSGuardServer) now() time.Time {
	if g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func (g *DNSGuardServer) maybeTriggerPrefetch(key, qname string, qtype uint16, fromStale bool) {
	if qname == "" || qtype == 0 {
		return
	}
	g.mu.Lock()
	if g.prefetching == nil {
		g.prefetching = map[string]bool{}
	}
	if len(g.prefetching) >= 128 || g.prefetching[key] {
		g.mu.Unlock()
		return
	}
	g.prefetching[key] = true
	g.wg.Add(1)
	g.mu.Unlock()

	go func() {
		defer func() {
			g.mu.Lock()
			delete(g.prefetching, key)
			g.mu.Unlock()
			g.wg.Done()
		}()
		qWire := core.BuildDNSQuery(0x7705, qname, qtype)
		reply, parsed, errKind := g.queryUpstreams(qWire, qname, 0x7705)
		if errKind == "" && len(reply) >= 12 && parsed != nil {
			g.storeCache(key, reply, parsed)
			if fromStale {
				g.StaleRefreshHits.Add(1)
			} else {
				g.PrefetchHits.Add(1)
			}
		}
	}()
}

// WaitPrefetches blocks until any asynchronous cache prefetch or stale refresh goroutines complete.
func (g *DNSGuardServer) WaitPrefetches() { g.wg.Wait() }

func (g *DNSGuardServer) lookupCache(key string, queryID uint16) ([]byte, bool) {
	now := g.now()
	g.mu.RLock()
	if ent, ok := g.posCache[key]; ok && now.Before(ent.expiresAt) {
		g.mu.RUnlock()
		elapsed := uint32(max(0, int64(now.Sub(ent.storedAt).Seconds())))
		ttlSpan, rem := ent.expiresAt.Sub(ent.storedAt), ent.expiresAt.Sub(now)
		if g.PrefetchEnabled && ttlSpan >= 4*time.Second && rem <= ttlSpan/10 {
			g.maybeTriggerPrefetch(key, ent.qname, ent.qtype, false)
		}
		g.CacheHits.Add(1)
		return core.UpdateCachedDNSWire(ent.wire, queryID, elapsed, 0), true
	}
	if ent, ok := g.negCache[key]; ok && now.Before(ent.expiresAt) {
		g.mu.RUnlock()
		elapsed := uint32(max(0, int64(now.Sub(ent.storedAt).Seconds())))
		g.CacheHits.Add(1)
		return core.UpdateCachedDNSWire(ent.wire, queryID, elapsed, 0), true
	}
	g.mu.RUnlock()
	return nil, false
}

func (g *DNSGuardServer) lookupStale(key string, queryID uint16) ([]byte, bool) {
	if g.DNSSECEnforced {
		return nil, false
	}
	now := g.now()
	g.mu.Lock()
	ent, ok := g.posCache[key]
	if !ok || !now.Before(ent.staleUntil) {
		g.mu.Unlock()
		return nil, false
	}
	doRefresh := false
	if g.PrefetchEnabled && ent.qname != "" && now.Sub(g.staleLastAttempt[key]) >= 30*time.Second {
		if g.staleLastAttempt == nil {
			g.staleLastAttempt = map[string]time.Time{}
		}
		g.staleLastAttempt[key] = now
		doRefresh = true
	}
	g.mu.Unlock()
	if doRefresh {
		g.maybeTriggerPrefetch(key, ent.qname, ent.qtype, true)
	}
	g.StaleHits.Add(1)
	return core.UpdateCachedDNSWire(ent.wire, queryID, 0, 30), true
}

// lookupStaleRecheck aplica la política RFC 8767 de recheck periódico: si el registro ya
// fue servido obsoleto y pasaron >=30s desde el último intento, sirve el obsoleto al
// instante y revalida en segundo plano (sin bloquear al cliente en el upstream).
func (g *DNSGuardServer) lookupStaleRecheck(key string, queryID uint16) ([]byte, bool) {
	if !g.PrefetchEnabled || g.DNSSECEnforced {
		return nil, false
	}
	now := g.now()
	g.mu.Lock()
	ent, ok := g.posCache[key]
	if !ok || ent.qname == "" || !now.Before(ent.staleUntil) {
		g.mu.Unlock()
		return nil, false
	}
	lastAttempt, attempted := g.staleLastAttempt[key]
	if !attempted || now.Sub(lastAttempt) < 30*time.Second {
		g.mu.Unlock()
		return nil, false
	}
	g.staleLastAttempt[key] = now
	g.mu.Unlock()
	g.maybeTriggerPrefetch(key, ent.qname, ent.qtype, true)
	g.StaleHits.Add(1)
	return core.UpdateCachedDNSWire(ent.wire, queryID, 0, 30), true
}

func evictCacheLocked(cache map[string]cacheEntry, maxEntries int, now time.Time) {
	if len(cache) < maxEntries {
		return
	}
	for k, ent := range cache {
		if !now.Before(ent.staleUntil) {
			delete(cache, k)
		}
	}
	targetCap := max(0, maxEntries-max(1, maxEntries/4))
	for len(cache) > targetCap && len(cache) > 0 {
		var oldestKey string
		var oldestTS time.Time
		for k, ent := range cache {
			if oldestKey == "" || ent.storedAt.Before(oldestTS) {
				oldestKey = k
				oldestTS = ent.storedAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(cache, oldestKey)
	}
}

func (g *DNSGuardServer) storeCache(key string, wire []byte, msg *core.DNSMessage) {
	now := g.now()
	maxEntries := g.MaxCacheEntries
	if maxEntries <= 0 {
		maxEntries = 2048
	}
	staleWin := g.StaleWindow
	if staleWin <= 0 {
		staleWin = time.Hour
	}
	cp := append([]byte(nil), wire...)
	var qname string
	var qtype uint16
	if msg != nil && len(msg.Questions) > 0 {
		qname, qtype = msg.Questions[0].Name, msg.Questions[0].Type
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.posCache == nil {
		g.posCache = map[string]cacheEntry{}
	}
	if g.negCache == nil {
		g.negCache = map[string]cacheEntry{}
	}
	if msg.RCode() == core.RCodeNXDomain {
		evictCacheLocked(g.negCache, maxEntries, now)
		ttl := core.ComputeNegativeTTL(msg, 60)
		exp := now.Add(time.Duration(ttl) * time.Second)
		g.negCache[key] = cacheEntry{wire: cp, qname: qname, qtype: qtype, storedAt: now, expiresAt: exp, staleUntil: exp}
	} else if msg.RCode() == core.RCodeNoError {
		ttl := core.ComputePositiveTTL(msg, 60)
		if ttl <= 0 {
			return
		}
		evictCacheLocked(g.posCache, maxEntries, now)
		exp := now.Add(time.Duration(ttl) * time.Second)
		g.posCache[key] = cacheEntry{wire: cp, qname: qname, qtype: qtype, storedAt: now, expiresAt: exp, staleUntil: exp.Add(staleWin)}
	}
}

type tlsHandshakeInfo struct {
	Curve string
	ALPN  string
	PQC   bool
	ECH   bool
}

func extractTLSInfo(cs *tls.ConnectionState) tlsHandshakeInfo {
	if cs == nil {
		return tlsHandshakeInfo{}
	}
	return tlsHandshakeInfo{
		Curve: cs.CurveID.String(),
		ALPN:  cs.NegotiatedProtocol,
		PQC:   cs.CurveID == tls.X25519MLKEM768,
		ECH:   cs.ECHAccepted,
	}
}

func (g *DNSGuardServer) forwardOne(ctx context.Context, up UpstreamEndpoint, reqWire []byte) ([]byte, tlsHandshakeInfo, error) {
	if up.Protocol == "dot" {
		return g.forwardDoT(up, reqWire)
	}
	return g.forwardDoH(ctx, up, reqWire)
}

func (g *DNSGuardServer) forwardDoT(up UpstreamEndpoint, reqWire []byte) ([]byte, tlsHandshakeInfo, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", up.Address, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       up.ServerName,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		return nil, tlsHandshakeInfo{}, err
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	info := extractTLSInfo(&cs)
	_ = conn.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	framed := make([]byte, 2+len(reqWire))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(reqWire)))
	copy(framed[2:], reqWire)
	if _, err := conn.Write(framed); err != nil {
		return nil, info, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, info, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < 12 || n > 65535 {
		return nil, info, fmt.Errorf("invalid dot frame len %d", n)
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, info, err
	}
	return reply, info, nil
}

func (g *DNSGuardServer) forwardDoH(ctx context.Context, up UpstreamEndpoint, reqWire []byte) ([]byte, tlsHandshakeInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, up.Address, bytes.NewReader(reqWire))
	if err != nil {
		return nil, tlsHandshakeInfo{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := g.HTTPClient.Do(req)
	if err != nil {
		return nil, tlsHandshakeInfo{}, err
	}
	defer resp.Body.Close()
	info := extractTLSInfo(resp.TLS)
	if resp.StatusCode != http.StatusOK {
		return nil, info, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); !strings.Contains(ct, "application/dns-message") {
		return nil, info, fmt.Errorf("unexpected doh content-type %q", ct)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	return body, info, err
}

func (g *DNSGuardServer) queryUpstreams(reqWire []byte, qname string, expectedID uint16) ([]byte, *core.DNSMessage, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, up := range g.Upstreams {
		reply, _, err := g.forwardOne(ctx, up, reqWire)
		if err != nil || len(reply) < 12 {
			continue
		}
		msg, err := core.ParseDNSMessage(reply)
		if err != nil || !msg.IsResponse() || msg.ID != expectedID {
			continue
		}
		if r := msg.RCode(); r == core.RCodeServFail || r == core.RCodeRefused || r == core.RCodeFormErr {
			continue
		}
		if ok, _, _ := core.ValidateAnswerBailiwick(qname, msg); !ok {
			return nil, nil, "out_of_bailiwick"
		}
		if !isLocalRebindExempt(qname) {
			for _, ip := range core.ExtractReplyIPs(msg) {
				if core.IsSSRFIP(ip, false) {
					return nil, nil, "dns_rebinding"
				}
			}
		}
		if g.DNSSECEnforced && !msg.AD() && msg.RCode() == core.RCodeNoError && len(msg.Answers) > 0 {
			return nil, nil, "dnssec_unverified"
		}
		return reply, msg, ""
	}
	return nil, nil, "upstream_failed"
}

func (g *DNSGuardServer) checkPolicyWire(wire []byte, msg *core.DNSMessage, qname, clientIP string, nowSec float64) ([]byte, bool) {
	if qname == "canary.ipv7" || strings.HasSuffix(qname, ".canary.ipv7") {
		qtype := ""
		if msg != nil && len(msg.Questions) > 0 {
			qtype = fmt.Sprintf("TYPE%d", msg.Questions[0].Type)
		}
		g.recordCanaryDNS(qname, clientIP, qtype)
		r, _ := core.BuildDNSResponse(wire, core.RCodeNXDomain, nil, 5)
		return r, true
	}
	if qname == "_dns.resolver.arpa" || strings.HasSuffix(qname, ".resolver.arpa") {
		g.recordBlock(qname, "ddr_blocked", "")
		r, _ := core.BuildDNSResponse(wire, core.RCodeNXDomain, nil, 5)
		return r, true
	}
	if addrs, ok := g.lookupOverlay(qname); ok {
		r, _ := core.BuildDNSResponse(wire, core.RCodeNoError, addrs, 30)
		return r, true
	}
	if qname == "ipv7" || strings.HasSuffix(qname, ".ipv7") {
		r, _ := core.BuildDNSResponse(wire, core.RCodeNXDomain, nil, 5)
		return r, true
	}
	if verdict := g.CheckDomain(qname); verdict.Blocked {
		reason := verdict.Verdict
		if hasTunnelReason(verdict.Reasons) {
			g.TunnelBlocks.Add(1)
			reason = "DNS_TUNNELING"
		}
		g.recordBlock(qname, reason, verdict.Explanation)
		r, _ := core.BuildDNSResponse(wire, core.RCodeNXDomain, nil, 60)
		return r, true
	}
	if g.BeaconTracker != nil {
		g.BeaconTracker.RecordQuery(qname, nowSec)
	}
	return nil, false
}

// HandleWireQuery processes one raw DNS wire query enforcing rate limit, DDR, .ipv7, feeds, heuristics & rebinding.
func (g *DNSGuardServer) HandleWireQuery(wire []byte, clientIP string, udpMaxBytes int) []byte {
	g.QueriesTotal.Add(1)
	if g.RateLimiter != nil && clientIP != "" && !g.RateLimiter.Allow(clientIP, 0) {
		r, _ := core.BuildDNSResponse(wire, core.RCodeRefused, nil, 0)
		return r
	}
	msg, err := core.ParseDNSMessage(wire)
	if err != nil || len(msg.Questions) == 0 {
		r, _ := core.BuildDNSResponse(wire, core.RCodeFormErr, nil, 0)
		return r
	}
	q, nowSec := msg.Questions[0], float64(g.now().UnixNano())/1e9
	if blockedResp, done := g.checkPolicyWire(wire, msg, q.Name, clientIP, nowSec); done {
		return blockedResp
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", q.Name, q.Type, q.Class)
	if cached, hit := g.lookupCache(cacheKey, msg.ID); hit {
		return maybeTruncateUDP(cached, udpMaxBytes)
	}
	if stale, hit := g.lookupStaleRecheck(cacheKey, msg.ID); hit {
		return maybeTruncateUDP(stale, udpMaxBytes)
	}
	reply, parsedReply, errKind := g.queryUpstreams(wire, q.Name, msg.ID)
	if errKind == "dns_rebinding" || errKind == "out_of_bailiwick" || errKind == "dnssec_unverified" {
		g.RebindingBlocks.Add(1)
		g.recordBlock(q.Name, errKind, "")
		r, _ := core.BuildDNSResponse(wire, core.RCodeRefused, nil, 5)
		return r
	}
	if reply == nil {
		if stale, hit := g.lookupStale(cacheKey, msg.ID); hit {
			return maybeTruncateUDP(stale, udpMaxBytes)
		}
		g.UpstreamErrors.Add(1)
		r, _ := core.BuildDNSResponse(wire, core.RCodeServFail, nil, 5)
		return r
	}
	if parsedReply != nil && parsedReply.RCode() == core.RCodeNXDomain && g.BeaconTracker != nil {
		if _, burst := g.BeaconTracker.RecordNXDomain(q.Name, nowSec); burst {
			g.NXDomainBursts.Add(1)
		}
	}
	g.storeCache(cacheKey, reply, parsedReply)
	return maybeTruncateUDP(reply, udpMaxBytes)
}

func maybeTruncateUDP(wire []byte, maxBytes int) []byte {
	if maxBytes <= 0 || len(wire) <= maxBytes {
		return wire
	}
	out := append([]byte(nil), wire[:min(maxBytes, len(wire))]...)
	if len(out) >= 4 {
		out[2] |= 0x02 // Set TC=1 so client retries via RFC 7766 TCP
	}
	return out
}

// ResolveHostIPsChecked resolves hostname through local .ipv7 or encrypted DoH/DoT with rebinding rejection.
func (g *DNSGuardServer) ResolveHostIPsChecked(host string) ([]PinnedAddr, string) {
	norm := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if norm == "" {
		return nil, "INVALID_TARGET"
	}
	if addrs, ok := g.lookupOverlay(norm); ok {
		out := make([]PinnedAddr, 0, len(addrs))
		for _, a := range addrs {
			fam := 4
			if a.Is6() {
				fam = 6
			}
			out = append(out, PinnedAddr{IP: a.String(), Family: fam})
		}
		return out, ""
	}
	if v := g.CheckDomain(norm); v.Blocked {
		return nil, v.Verdict
	}
	var out []PinnedAddr
	seen := map[string]bool{}
	for _, qt := range []uint16{core.DNSTypeA, core.DNSTypeAAAA} {
		q := core.BuildDNSQuery(0x7702, norm, qt)
		reply := g.HandleWireQuery(q, "", 0)
		msg, err := core.ParseDNSMessage(reply)
		if err != nil {
			continue
		}
		if msg.RCode() == core.RCodeRefused {
			return nil, "DNS_REBINDING"
		}
		for _, addr := range core.ExtractReplyIPs(msg) {
			s := addr.String()
			if !seen[s] {
				seen[s] = true
				fam := 4
				if addr.Is6() {
					fam = 6
				}
				out = append(out, PinnedAddr{IP: s, Family: fam})
			}
		}
	}
	return out, ""
}

// ClearCache empties positive and optionally negative cached DNS records.
func (g *DNSGuardServer) ClearCache(includeNeg bool) {
	g.mu.Lock()
	g.posCache = map[string]cacheEntry{}
	if includeNeg {
		g.negCache = map[string]cacheEntry{}
	}
	g.mu.Unlock()
}

func bindDNSListenerPair(host string, candidates []int) (net.PacketConn, net.Listener, error) {
	var lastErr error
	for _, cand := range candidates {
		pconn, err := net.ListenPacket("udp", net.JoinHostPort(host, fmt.Sprintf("%d", cand)))
		if err != nil {
			lastErr = err
			continue
		}
		actual := pconn.LocalAddr().(*net.UDPAddr).Port
		tln, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", actual)))
		if err != nil {
			_ = pconn.Close()
			lastErr = err
			continue
		}
		return pconn, tln, nil
	}
	return nil, nil, fmt.Errorf("failed starting DNS Guard: %v", lastErr)
}

// Start binds simultaneous UDP + TCP RFC 7766 listeners (ephemeral port=0 or fallback ports).
func (g *DNSGuardServer) Start(host string, port int, fallbackPorts bool) (string, int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running {
		return g.listenAddr, g.listenPort, nil
	}
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	candidates := []int{port}
	if port == 0 {
		candidates = []int{0, 0, 0, 0, 0}
	} else if fallbackPorts {
		candidates = []int{port, 53553, 53535, 0, 0, 0}
	}
	pc, tl, err := bindDNSListenerPair(host, candidates)
	if err != nil {
		return "", 0, err
	}
	actualPort := pc.LocalAddr().(*net.UDPAddr).Port
	g.udpConn, g.tcpListener = pc, tl
	g.listenPort, g.listenAddr = actualPort, pc.LocalAddr().String()
	g.stopCh = make(chan struct{})
	g.running = true
	g.wg.Add(2)
	go g.serveUDP(pc)
	go g.serveTCP(tl)
	return g.listenAddr, actualPort, nil
}

func (g *DNSGuardServer) serveUDP(pc net.PacketConn) {
	defer g.wg.Done()
	readPtr := core.PacketBufPool.Acquire(core.TierMTUBytes * 2)
	defer core.PacketBufPool.Release(readPtr)
	buf := *readPtr
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pktPtr := core.PacketBufPool.Acquire(n)
		pkt := (*pktPtr)[:n]
		copy(pkt, buf[:n])
		g.wg.Add(1)
		go func(pPtr *[]byte, raw []byte) {
			defer g.wg.Done()
			defer core.PacketBufPool.Release(pPtr)
			if resp := g.HandleWireQuery(raw, addr.String(), 1232); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}(pktPtr, pkt)
	}
}

func (g *DNSGuardServer) serveTCP(tl net.Listener) {
	defer g.wg.Done()
	for {
		conn, err := tl.Accept()
		if err != nil {
			return
		}
		g.wg.Add(1)
		go func(c net.Conn) {
			defer g.wg.Done()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n < 12 || n > 65535 {
				return
			}
			wire := make([]byte, n)
			if _, err := io.ReadFull(c, wire); err != nil {
				return
			}
			if resp := g.HandleWireQuery(wire, c.RemoteAddr().String(), 0); len(resp) > 0 {
				framed := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(framed[:2], uint16(len(resp)))
				copy(framed[2:], resp)
				_, _ = c.Write(framed)
			}
		}(conn)
	}
}

// Stop shuts down UDP and TCP listeners cleanly and waits for active handlers.
func (g *DNSGuardServer) Stop() {
	g.mu.Lock()
	if !g.running {
		g.mu.Unlock()
		return
	}
	g.running = false
	close(g.stopCh)
	pc, tl := g.udpConn, g.tcpListener
	g.udpConn, g.tcpListener = nil, nil
	g.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if tl != nil {
		_ = tl.Close()
	}
	g.wg.Wait()
}

// ProbeECHCapability queries DNS HTTPS (RFC 9848) SvcParamKey=5 and verifies an RFC 9849 TLS 1.3 ECH handshake.
func (g *DNSGuardServer) ProbeECHCapability(domain string) map[string]any {
	return g.probeECHTarget(domain, "", nil)
}

func (g *DNSGuardServer) resolveECHDialEndpoint(host, dialAddr string, msg *core.DNSMessage) string {
	if dialAddr != "" {
		return dialAddr
	}
	for _, ip := range core.ExtractReplyIPs(msg) {
		if !core.IsSSRFIP(ip, false) {
			return net.JoinHostPort(ip.String(), "443")
		}
	}
	if pinned, rerr := g.ResolveHostIPsChecked(host); rerr == "" && len(pinned) > 0 {
		return net.JoinHostPort(pinned[0].IP, "443")
	}
	return net.JoinHostPort(host, "443")
}

func (g *DNSGuardServer) probeECHTarget(domain, dialAddr string, roots *x509.CertPool) map[string]any {
	host := core.NormalizeDomain(domain)
	if host == "" {
		host = "crypto.cloudflare.com"
	}
	q := core.BuildDNSQuery(0x7710, host, core.DNSTypeHTTPS)
	_, msg, errKind := g.queryUpstreams(q, host, 0x7710)
	if msg == nil {
		return map[string]any{"domain": host, "https_rr_ech": false, "ech_accepted": false, "error": errKind}
	}
	echs := core.ExtractECHConfigs(msg)
	if len(echs) == 0 {
		return map[string]any{"domain": host, "https_rr_ech": false, "ech_accepted": false, "error": "no_ech_in_https_rr"}
	}
	meta := core.DecodeECHConfigMeta(echs[0])
	ep := g.resolveECHDialEndpoint(host, dialAddr, msg)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", ep, &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: host, RootCAs: roots,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, EncryptedClientHelloConfigList: echs[0],
	})
	if err != nil {
		return map[string]any{
			"domain": host, "https_rr_ech": true, "ech_accepted": false,
			"ech_public_name": meta.PublicName, "ech_kem": meta.KEMName, "ech_configs_count": meta.ConfigsCount, "error": err.Error(),
		}
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	info := extractTLSInfo(&cs)
	return map[string]any{
		"domain": host, "https_rr_ech": true, "ech_accepted": info.ECH,
		"ech_public_name": meta.PublicName, "ech_kem": meta.KEMName, "ech_version": meta.Version, "ech_configs_count": meta.ConfigsCount,
		"tls_curve": info.Curve, "pqc_negotiated": info.PQC,
	}
}

func pickDDRCandidate(recs []core.DDRRecord) core.DDRRecord {
	for _, r := range recs {
		for _, a := range r.ALPN {
			if a == "h2" || a == "dot" {
				return r
			}
		}
	}
	for _, r := range recs {
		for _, a := range r.ALPN {
			if a == "h3" {
				return r
			}
		}
	}
	return recs[0]
}

func queryUDPWire(ctx context.Context, addr string, req []byte) ([]byte, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func pickDDRDialEndpoint(addr netip.Addr, rec core.DDRRecord, tlsDialOverride string) (string, string) {
	if tlsDialOverride != "" {
		return tlsDialOverride, ""
	}
	dialHost := addr.String()
	for _, h := range rec.IPHints {
		if h != addr && core.IsSSRFIP(h, false) {
			return "", "ssrf_ip_hint_rejected"
		}
		if h == addr || !core.IsSSRFIP(h, false) {
			dialHost = h.String()
			break
		}
	}
	return net.JoinHostPort(dialHost, fmt.Sprintf("%d", rec.Port)), ""
}

func dialAndVerifyDDRTLS(addr netip.Addr, dialEp string, rec core.DDRRecord, roots *x509.CertPool, res map[string]any) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2500 * time.Millisecond}, "tcp", dialEp, &tls.Config{
		MinVersion:       tls.VersionTLS12,
		ServerName:       rec.Target,
		RootCAs:          roots,
		NextProtos:       rec.ALPN,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		res["spoof_rejected"] = true
		res["error"] = err.Error()
		return
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	info := extractTLSInfo(&cs)
	res["tls_curve"] = info.Curve
	res["pqc_negotiated"] = info.PQC
	res["alpn_negotiated"] = info.ALPN
	if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].VerifyHostname(addr.String()) != nil {
		res["spoof_rejected"] = true
		res["error"] = "tls_ip_san_mismatch"
		return
	}
	res["verified_ip_san"] = true
}

func (g *DNSGuardServer) verifyDDRWith(resolverIP, dnsAddr, tlsDialOverride string, roots *x509.CertPool) map[string]any {
	res := map[string]any{"resolver_ip": resolverIP, "rfc": "RFC 9462 (_dns.resolver.arpa)", "ddr_supported": false, "verified_ip_san": false, "spoof_rejected": false}
	addr, err := netip.ParseAddr(strings.TrimSpace(resolverIP))
	if err != nil {
		res["error"] = "invalid_resolver_ip"
		return res
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	wire, err := queryUDPWire(ctx, dnsAddr, core.BuildDNSQuery(0x7711, "_dns.resolver.arpa", core.DNSTypeSVCB))
	if err != nil {
		res["error"] = err.Error()
		return res
	}
	msg, err := core.ParseDNSMessage(wire)
	if err != nil {
		res["error"] = err.Error()
		return res
	}
	recs := core.ExtractDDRRecords(msg)
	if len(recs) == 0 {
		res["error"] = "no_svcb_ddr_records"
		return res
	}
	rec := pickDDRCandidate(recs)
	res["ddr_supported"], res["designated_target"], res["protocol"] = true, rec.Target, rec.Protocol
	res["port"], res["alpns"], res["doh_path"] = rec.Port, rec.ALPN, rec.DoHPath
	res["ech_advertised"], res["records_count"] = rec.ECHPresent, len(recs)
	dialEp, rejectErr := pickDDRDialEndpoint(addr, rec, tlsDialOverride)
	if rejectErr != "" {
		res["spoof_rejected"] = true
		res["error"] = rejectErr
		return res
	}
	dialAndVerifyDDRTLS(addr, dialEp, rec, roots, res)
	return res
}

// VerifyResolverDDR probes _dns.resolver.arpa SVCB (RFC 9462) and verifies TLS IP-SAN ownership.
func (g *DNSGuardServer) VerifyResolverDDR(resolverIP string, roots *x509.CertPool) map[string]any {
	clean := strings.TrimSpace(resolverIP)
	return g.verifyDDRWith(clean, net.JoinHostPort(clean, "53"), "", roots)
}

func hasPublicUpstream(ups []UpstreamEndpoint) bool {
	for _, u := range ups {
		a := strings.ToLower(strings.TrimSpace(u.Address))
		if a != "" && !strings.Contains(a, "127.0.0.1") && !strings.Contains(a, "localhost") && !strings.Contains(a, "[::1]") {
			return true
		}
	}
	return false
}

// ProbeEncryptedUpstreams verifies DoH/Strict-DoT configuration (or performs live PQ TLS + ECH + DDR probes).
func (g *DNSGuardServer) ProbeEncryptedUpstreams(offline bool) map[string]any {
	out := map[string]any{
		"offline":     offline,
		"tls_library": "Go 1.26 crypto/tls (X25519MLKEM768 + ECH RFC 9849 + DDR RFC 9462)",
		"upstreams":   []map[string]any{},
	}
	if offline {
		var items []map[string]any
		for _, u := range g.Upstreams {
			items = append(items, map[string]any{"name": u.Name, "protocol": u.Protocol, "address": u.Address, "ready": true})
		}
		out["upstreams"] = items
		out["ech_probe"] = map[string]any{"domain": "crypto.cloudflare.com", "offline": true, "ready": true}
		out["ddr_probe"] = map[string]any{"rfc": "RFC 9462 (_dns.resolver.arpa)", "offline": true, "ready": true}
		return out
	}
	q := core.BuildDNSQuery(0x7709, "cloudflare.com", core.DNSTypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	items := make([]map[string]any, 0, len(g.Upstreams))
	for _, u := range g.Upstreams {
		t0 := time.Now()
		rep, info, err := g.forwardOne(ctx, u, q)
		parsedOK := false
		if err == nil && len(rep) >= 12 {
			_, perr := core.ParseDNSMessage(rep)
			parsedOK = perr == nil
		}
		items = append(items, map[string]any{
			"name": u.Name, "protocol": u.Protocol, "address": u.Address,
			"ok": parsedOK, "rtt_ms": float64(time.Since(t0).Microseconds()) / 1000.0,
			"tls_curve": info.Curve, "pqc_negotiated": info.PQC, "alpn": info.ALPN, "ech_accepted": info.ECH,
		})
	}
	out["upstreams"] = items
	out["ech_probe"] = g.ProbeECHCapability("crypto.cloudflare.com")
	if hasPublicUpstream(g.Upstreams) {
		out["ddr_probe"] = g.VerifyResolverDDR("1.1.1.1", nil)
	} else {
		out["ddr_probe"] = map[string]any{"rfc": "RFC 9462 (_dns.resolver.arpa)", "offline": false, "skipped": "local_mock_upstreams"}
	}
	return out
}

// Status returns live DNS Guard telemetry counters and recent block events.
func (g *DNSGuardServer) Status() map[string]any {
	g.mu.RLock()
	defer g.mu.RUnlock()
	recent := make([]map[string]any, len(g.recentBlks))
	copy(recent, g.recentBlks)
	canaries := make([]map[string]any, len(g.recentCanaries))
	copy(canaries, g.recentCanaries)
	var alerts []core.BeaconAlert
	if g.BeaconTracker != nil {
		alerts = g.BeaconTracker.Alerts(10)
	}
	return map[string]any{
		"running":            g.running,
		"listen":             g.listenAddr,
		"port":               g.listenPort,
		"dnssec_enforced":    g.DNSSECEnforced,
		"queries_total":      g.QueriesTotal.Load(),
		"blocked_total":      g.BlockedTotal.Load(),
		"canary_hits":        g.CanaryHits.Load(),
		"recent_canary_hits": canaries,
		"tunnel_blocks":      g.TunnelBlocks.Load(),
		"nxdomain_bursts":    g.NXDomainBursts.Load(),
		"rebinding_blocks":   g.RebindingBlocks.Load(),
		"cache_hits":         g.CacheHits.Load(),
		"prefetch_enabled":   g.PrefetchEnabled,
		"prefetch_hits":      g.PrefetchHits.Load(),
		"stale_hits":         g.StaleHits.Load(),
		"stale_refresh_hits": g.StaleRefreshHits.Load(),
		"cache_entries":      len(g.posCache) + len(g.negCache),
		"upstream_errors":    g.UpstreamErrors.Load(),
		"recent_blocks":      recent,
		"beacon_alerts":      alerts,
	}
}
