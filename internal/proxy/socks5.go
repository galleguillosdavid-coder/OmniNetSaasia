package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/core"
	"netpulse/internal/dns"
)

// BlockedEgressPorts defines high-risk lateral/admin ports refused by default.
var BlockedEgressPorts = map[int]bool{
	22: true, 23: true, 25: true, 135: true, 137: true, 138: true, 139: true, 445: true,
	593: true, 1433: true, 1521: true, 3306: true, 3389: true, 4444: true, 5432: true, 5900: true,
}

// BlockEvent captures a recent refused SOCKS5 request.
type BlockEvent struct {
	Timestamp int64  `json:"timestamp"`
	Target    string `json:"target"`
	Port      int    `json:"port"`
	Reason    string `json:"reason"`
}

// EgressPolicy validates outbound SOCKS5 destinations against SSRF, DNS Guard & Collective IPs.
type EgressPolicy struct {
	DNSGuard              *dns.DNSGuardServer
	AllowLoopbackForTests bool
	BlockedPorts          map[int]bool
	AllowedPorts          map[int]bool
	AllowedDomainSuffixes []string
	AgentMode             bool
}

// NewAgentEgressPolicy returns a least-privilege Agent/MCP egress policy blocking LAN/metadata/raw-IP bypasses.
func NewAgentEgressPolicy(dnsGuard *dns.DNSGuardServer, allowedDomains []string, allowedPorts []int) EgressPolicy {
	ports := map[int]bool{80: true, 443: true}
	if len(allowedPorts) > 0 {
		ports = make(map[int]bool, len(allowedPorts))
		for _, p := range allowedPorts {
			if p >= 1 && p <= 65535 {
				ports[p] = true
			}
		}
	}
	sufs := make([]string, 0, len(allowedDomains))
	for _, d := range allowedDomains {
		if norm := core.NormalizeDomain(d); norm != "" {
			sufs = append(sufs, norm)
		}
	}
	return EgressPolicy{
		DNSGuard:              dnsGuard,
		AllowLoopbackForTests: false,
		AllowedPorts:          ports,
		AllowedDomainSuffixes: sufs,
		AgentMode:             true,
	}
}

func (p *EgressPolicy) checkAgentDomainAllowlist(lowHost string) bool {
	if len(p.AllowedDomainSuffixes) == 0 {
		return true
	}
	for _, suf := range p.AllowedDomainSuffixes {
		if lowHost == suf || strings.HasSuffix(lowHost, "."+suf) {
			return true
		}
	}
	return false
}

func isCollectiveBlocked(addr netip.Addr, badIPs map[string]struct{}) bool {
	if len(badIPs) == 0 {
		return false
	}
	if _, ok := badIPs[addr.Unmap().String()]; ok {
		return true
	}
	for _, emb := range core.ExtractEmbeddedIPv4(addr) {
		if _, ok := badIPs[emb.String()]; ok {
			return true
		}
	}
	return false
}

func (p *EgressPolicy) evalIPLiteral(addr netip.Addr, nonCanon bool, badIPs map[string]struct{}) (bool, string, []dns.PinnedAddr) {
	if isCollectiveBlocked(addr, badIPs) {
		return false, "BLOCKED_COLLECTIVE_IP", nil
	}
	fam := 4
	if addr.Is6() {
		fam = 6
	}
	if !nonCanon && core.IsOverlayIP(addr) {
		return true, "OK_IPV7_OVERLAY", []dns.PinnedAddr{{IP: addr.String(), Family: fam}}
	}
	allowLB := p.AllowLoopbackForTests && !nonCanon
	if core.IsSSRFIP(addr, allowLB) {
		return false, "BLOCKED_SSRF", nil
	}
	return true, "OK", []dns.PinnedAddr{{IP: addr.String(), Family: fam}}
}

func normalizeProxyHost(host string) string {
	clean := strings.TrimRight(strings.TrimSpace(host), ".")
	if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
		return strings.TrimSpace(clean[1 : len(clean)-1])
	}
	return clean
}

func isMetadataOrLocalHost(low string, allowLB bool) bool {
	if _, meta := core.MetadataHosts[low]; meta || (!allowLB && (low == "localhost" || strings.HasSuffix(low, ".localhost"))) {
		return true
	}
	for meta := range core.MetadataHosts {
		if strings.HasSuffix(low, "."+meta) {
			return true
		}
	}
	return false
}

func (p *EgressPolicy) filterDomainCandidates(low string, badIPs map[string]struct{}) (bool, string, []dns.PinnedAddr) {
	if p.DNSGuard == nil {
		return false, "DNS_GUARD_UNAVAILABLE", nil
	}
	if verdict := p.DNSGuard.CheckDomain(low); verdict.Blocked {
		return false, verdict.Verdict, nil
	}
	rawAddrs, blockReason := p.DNSGuard.ResolveHostIPsChecked(low)
	if blockReason != "" {
		if blockReason == "DNS_REBINDING" {
			return false, "BLOCKED_SSRF", nil
		}
		return false, blockReason, nil
	}
	if len(rawAddrs) == 0 {
		return false, "DNS_RESOLVE_FAILED", nil
	}
	isIPv7 := low == "ipv7" || strings.HasSuffix(low, ".ipv7")
	var valid []dns.PinnedAddr
	for _, cand := range rawAddrs {
		addr, err := netip.ParseAddr(cand.IP)
		if err != nil {
			continue
		}
		if isCollectiveBlocked(addr, badIPs) {
			return false, "BLOCKED_COLLECTIVE_IP", nil
		}
		if !(isIPv7 && core.IsOverlayIP(addr)) && core.IsSSRFIP(addr, p.AllowLoopbackForTests) {
			return false, "BLOCKED_SSRF", nil
		}
		valid = append(valid, cand)
	}
	if len(valid) == 0 {
		return false, "BLOCKED_SSRF", nil
	}
	if len(valid) > 4 {
		valid = valid[:4]
	}
	if isIPv7 {
		return true, "OK_IPV7_OVERLAY", valid
	}
	return true, "OK", valid
}

// EvaluateCandidates returns (allowed, reason, pinned_candidates) using DNS pinning + Anti-SSRF.
func (p *EgressPolicy) EvaluateCandidates(host string, port int) (bool, string, []dns.PinnedAddr) {
	clean := normalizeProxyHost(host)
	if clean == "" {
		return false, "INVALID_TARGET", nil
	}
	if port < 1 || port > 65535 {
		return false, "BLOCKED_PORT", nil
	}
	if p.AllowedPorts != nil && !p.AllowedPorts[port] {
		return false, "BLOCKED_PORT_LEAST_PRIVILEGE", nil
	}
	ports := p.BlockedPorts
	if ports == nil {
		ports = BlockedEgressPorts
	}
	if ports[port] {
		return false, "BLOCKED_PORT", nil
	}
	var badIPs map[string]struct{}
	if p.DNSGuard != nil && p.DNSGuard.Feeds != nil {
		badIPs = p.DNSGuard.Feeds.CollectiveBlockedIPs()
	}
	if addr, nc, ok := core.ParseIPLiteral(clean, true); ok {
		okIP, rsn, cands := p.evalIPLiteral(addr, nc, badIPs)
		if okIP && p.AgentMode {
			return false, "BLOCKED_AGENT_RAW_IP", nil
		}
		return okIP, rsn, cands
	}
	low := strings.ToLower(clean)
	if isMetadataOrLocalHost(low, p.AllowLoopbackForTests && !p.AgentMode) {
		return false, "BLOCKED_SSRF", nil
	}
	if p.AgentMode && !p.checkAgentDomainAllowlist(low) {
		return false, "BLOCKED_AGENT_DOMAIN_ALLOWLIST", nil
	}
	return p.filterDomainCandidates(low, badIPs)
}

// Socks5GatewayServer implements an RFC 1928 Anti-SSRF TCP CONNECT proxy with RFC 8305 Happy Eyeballs v2 dialing.
type Socks5GatewayServer struct {
	Policy               EgressPolicy
	MaxConcurrentTunnels int
	MaxConnsPerIP        int
	HandshakeTimeout     time.Duration
	RelayIdleTimeout     time.Duration
	DialAttemptDelay     time.Duration

	mu              sync.Mutex
	running         bool
	boundHost       string
	boundPort       int
	listener        net.Listener
	wg              sync.WaitGroup
	activeTunnels   int
	activeByIP      map[string]int
	blockedByReason map[string]int
	recentBlocks    []BlockEvent
	recentJA4       []JA4Observation

	ConnectionsTotal atomic.Int64
	AllowedTotal     atomic.Int64
	BlockedTotal     atomic.Int64
	DroppedOverload  atomic.Int64
	TimedOutTotal    atomic.Int64
	DialWinsV4       atomic.Int64
	DialWinsV6       atomic.Int64
}

// NewSocks5GatewayServer creates a configured RFC 1928 SOCKS5 gateway backed by dnsGuard.
func NewSocks5GatewayServer(dnsGuard *dns.DNSGuardServer, allowLoopbackForTests bool) *Socks5GatewayServer {
	return &Socks5GatewayServer{
		Policy:               EgressPolicy{DNSGuard: dnsGuard, AllowLoopbackForTests: allowLoopbackForTests},
		MaxConcurrentTunnels: 128,
		MaxConnsPerIP:        64,
		HandshakeTimeout:     5 * time.Second,
		RelayIdleTimeout:     120 * time.Second,
		DialAttemptDelay:     250 * time.Millisecond,
		activeByIP:           map[string]int{},
		blockedByReason:      map[string]int{},
	}
}

// InterleavePinnedAddrs sorts resolved IP candidates alternating IPv6 and IPv4 per RFC 8305 Section 4.
func InterleavePinnedAddrs(cands []dns.PinnedAddr) []dns.PinnedAddr {
	var v6, v4 []dns.PinnedAddr
	for _, c := range cands {
		if c.Family == 6 {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}
	out := make([]dns.PinnedAddr, 0, len(cands))
	for i := 0; i < max(len(v6), len(v4)); i++ {
		if i < len(v6) {
			out = append(out, v6[i])
		}
		if i < len(v4) {
			out = append(out, v4[i])
		}
	}
	return out
}

func (s *Socks5GatewayServer) tryAcquireSlot(clientIP string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeTunnels >= s.MaxConcurrentTunnels || s.activeByIP[clientIP] >= s.MaxConnsPerIP {
		s.DroppedOverload.Add(1)
		return false
	}
	s.activeTunnels++
	s.activeByIP[clientIP]++
	return true
}

func (s *Socks5GatewayServer) releaseSlot(clientIP string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeTunnels > 0 {
		s.activeTunnels--
	}
	if rem := s.activeByIP[clientIP] - 1; rem > 0 {
		s.activeByIP[clientIP] = rem
	} else {
		delete(s.activeByIP, clientIP)
	}
}

func (s *Socks5GatewayServer) recordBlock(target string, port int, reason string) {
	s.BlockedTotal.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blockedByReason[reason]++
	s.recentBlocks = append([]BlockEvent{{Timestamp: time.Now().Unix(), Target: target, Port: port, Reason: reason}}, s.recentBlocks...)
	if len(s.recentBlocks) > 200 {
		s.recentBlocks = s.recentBlocks[:200]
	}
}

func buildSocksReply(rep byte, addr net.Addr) []byte {
	ip := net.IPv4(0, 0, 0, 0).To4()
	port := 0
	if ta, ok := addr.(*net.TCPAddr); ok && ta != nil {
		if v4 := ta.IP.To4(); v4 != nil {
			ip = v4
		} else if v6 := ta.IP.To16(); v6 != nil {
			var b [22]byte
			b[0], b[1], b[2], b[3] = 5, rep, 0, 4
			copy(b[4:20], v6)
			binary.BigEndian.PutUint16(b[20:22], uint16(ta.Port))
			return b[:]
		}
		port = ta.Port
	}
	var b [10]byte
	b[0], b[1], b[2], b[3] = 5, rep, 0, 1
	copy(b[4:8], ip)
	binary.BigEndian.PutUint16(b[8:10], uint16(port))
	return b[:]
}

func readSocksRequest(conn net.Conn, timeout time.Duration) (byte, string, int, byte) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 5 || hdr[1] == 0 {
		return 0, "", 0, 0
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return 0, "", 0, 0
	}
	noAuth := false
	for _, m := range methods {
		if m == 0 {
			noAuth = true
		}
	}
	if !noAuth {
		_, _ = conn.Write([]byte{5, 0xff})
		return 0, "", 0, 0
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return 0, "", 0, 0
	}
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 5 {
		return 0, "", 0, 0
	}
	host, atypErr := readSocksTargetAddr(conn, req[3])
	if host == "" {
		return 0, "", 0, atypErr
	}
	var pbuf [2]byte
	if _, err := io.ReadFull(conn, pbuf[:]); err != nil {
		return 0, "", 0, 0
	}
	return req[1], host, int(binary.BigEndian.Uint16(pbuf[:])), 0
}

func readSocksTargetAddr(conn net.Conn, atyp byte) (string, byte) {
	switch atyp {
	case 1:
		var b4 [4]byte
		if _, err := io.ReadFull(conn, b4[:]); err != nil {
			return "", 0
		}
		return netip.AddrFrom4(b4).String(), 0
	case 3:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil || dlen[0] == 0 {
			return "", 0x01
		}
		dbuf := make([]byte, dlen[0])
		if _, err := io.ReadFull(conn, dbuf); err != nil {
			return "", 0
		}
		return strings.TrimSpace(string(dbuf)), 0
	case 4:
		var b16 [16]byte
		if _, err := io.ReadFull(conn, b16[:]); err != nil {
			return "", 0
		}
		return netip.AddrFrom16(b16).String(), 0
	default:
		return "", 0x08
	}
}

func (s *Socks5GatewayServer) inspectFirstClientBytes(host string, port int, chunk []byte) {
	if len(chunk) < 42 || chunk[0] != 0x16 || chunk[1] != 0x03 {
		return
	}
	obs, ok := ClassifyTLSClientHello(host, port, chunk)
	if !ok {
		return
	}
	s.mu.Lock()
	s.recentJA4 = append([]JA4Observation{obs}, s.recentJA4...)
	if len(s.recentJA4) > 40 {
		s.recentJA4 = s.recentJA4[:40]
	}
	s.mu.Unlock()
}

func (s *Socks5GatewayServer) pipeRelayDirection(dst, src, client, remote net.Conn, host string, port int, isClient bool, idleTimeout time.Duration, lastAct *atomic.Int64, timedOut *atomic.Bool, wg *sync.WaitGroup) {
	defer wg.Done()
	bufPtr := core.PacketBufPool.Acquire(core.TierJumboBytes)
	defer core.PacketBufPool.Release(bufPtr)
	buf, firstChunk := *bufPtr, isClient
	for {
		_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
		n, rerr := src.Read(buf)
		if n > 0 {
			lastAct.Store(time.Now().UnixNano())
			if firstChunk {
				firstChunk = false
				s.inspectFirstClientBytes(host, port, buf[:n])
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr == nil {
			continue
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() && time.Since(time.Unix(0, lastAct.Load())) < idleTimeout {
			continue
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			if timedOut.CompareAndSwap(false, true) {
				s.TimedOutTotal.Add(1)
			}
			_ = client.Close()
			_ = remote.Close()
			return
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		return
	}
}

func (s *Socks5GatewayServer) relayDuplex(client, remote net.Conn, host string, port int) {
	idleTimeout := s.RelayIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	var lastAct atomic.Int64
	lastAct.Store(time.Now().UnixNano())
	var timedOut atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	go s.pipeRelayDirection(remote, client, client, remote, host, port, true, idleTimeout, &lastAct, &timedOut, &wg)
	go s.pipeRelayDirection(client, remote, client, remote, host, port, false, idleTimeout, &lastAct, &timedOut, &wg)
	wg.Wait()
}

type dialAttemptRes struct {
	conn net.Conn
	cand dns.PinnedAddr
}

func stopDialTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func advanceHappyEyeballs(launch func(dns.PinnedAddr), ordered []dns.PinnedAddr, nextIdx *int, timer *time.Timer, delay time.Duration, stopFirst bool) {
	if *nextIdx >= len(ordered) {
		return
	}
	launch(ordered[*nextIdx])
	*nextIdx++
	if stopFirst {
		stopDialTimer(timer)
	}
	if *nextIdx < len(ordered) {
		timer.Reset(delay)
	}
}

func startEyeballsAttempt(ctx context.Context, cancel context.CancelFunc, port int, wg *sync.WaitGroup, won *atomic.Bool, winCh chan<- dialAttemptRes, failCh chan<- struct{}) func(dns.PinnedAddr) {
	return func(c dns.PinnedAddr) {
		wg.Add(1)
		go func(tgt dns.PinnedAddr) {
			defer wg.Done()
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(tgt.IP, fmt.Sprintf("%d", port)))
			if err != nil {
				failCh <- struct{}{}
				return
			}
			if won.CompareAndSwap(false, true) {
				winCh <- dialAttemptRes{conn: conn, cand: tgt}
				cancel()
				return
			}
			_ = conn.Close()
		}(c)
	}
}

func runHappyEyeballsRace(ordered []dns.PinnedAddr, port int, delay time.Duration) (net.Conn, dns.PinnedAddr) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	winCh, failCh := make(chan dialAttemptRes, len(ordered)), make(chan struct{}, len(ordered))
	var won atomic.Bool
	var wg sync.WaitGroup
	launch := startEyeballsAttempt(ctx, cancel, port, &wg, &won, winCh, failCh)
	nextIdx, fails := 1, 0
	launch(ordered[0])
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for fails < len(ordered) {
		select {
		case res := <-winCh:
			cancel()
			wg.Wait()
			return res.conn, res.cand
		case <-failCh:
			fails++
			advanceHappyEyeballs(launch, ordered, &nextIdx, timer, delay, true)
		case <-timer.C:
			advanceHappyEyeballs(launch, ordered, &nextIdx, timer, delay, false)
		case <-ctx.Done():
			select {
			case res := <-winCh:
				wg.Wait()
				return res.conn, res.cand
			default:
				wg.Wait()
				return nil, dns.PinnedAddr{}
			}
		}
	}
	wg.Wait()
	return nil, dns.PinnedAddr{}
}

func (s *Socks5GatewayServer) dialHappyEyeballs(cands []dns.PinnedAddr, port int) (net.Conn, dns.PinnedAddr) {
	ordered := InterleavePinnedAddrs(cands)
	if len(ordered) == 0 {
		return nil, dns.PinnedAddr{}
	}
	if len(ordered) == 1 {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ordered[0].IP, fmt.Sprintf("%d", port)), 4*time.Second)
		if err != nil {
			return nil, dns.PinnedAddr{}
		}
		return c, ordered[0]
	}
	delay := s.DialAttemptDelay
	if delay <= 0 {
		delay = 250 * time.Millisecond
	}
	return runHappyEyeballsRace(ordered, port, delay)
}

func (s *Socks5GatewayServer) handleConn(client net.Conn) {
	defer s.wg.Done()
	defer client.Close()
	clientIP := core.CanonicalIPStr(client.RemoteAddr().String())
	if !s.tryAcquireSlot(clientIP) {
		return
	}
	defer s.releaseSlot(clientIP)

	cmd, host, port, errRep := readSocksRequest(client, s.HandshakeTimeout)
	if errRep != 0 {
		_, _ = client.Write(buildSocksReply(errRep, nil))
		return
	}
	if cmd == 0 {
		return
	}
	s.ConnectionsTotal.Add(1)
	if cmd != 1 {
		_, _ = client.Write(buildSocksReply(0x07, nil))
		return
	}
	allowed, reason, cands := s.Policy.EvaluateCandidates(host, port)
	if !allowed || len(cands) == 0 {
		s.recordBlock(host, port, reason)
		_, _ = client.Write(buildSocksReply(0x02, nil))
		return
	}
	remote, winCand := s.dialHappyEyeballs(cands, port)
	if remote == nil {
		_, _ = client.Write(buildSocksReply(0x04, nil))
		return
	}
	if winCand.Family == 6 {
		s.DialWinsV6.Add(1)
	} else {
		s.DialWinsV4.Add(1)
	}
	defer remote.Close()
	s.AllowedTotal.Add(1)
	_, _ = client.Write(buildSocksReply(0x00, remote.LocalAddr()))
	_ = client.SetDeadline(time.Time{})
	s.relayDuplex(client, remote, host, port)
}

// Start opens the RFC 1928 TCP listener (with optional fallback ports).
func (s *Socks5GatewayServer) Start(host string, port int, fallbackPorts bool) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return core.FormatEndpoint(s.boundHost, s.boundPort), s.boundPort, nil
	}
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	cands := []int{port}
	if fallbackPorts && port == 1080 {
		cands = []int{1080, 10808, 0}
	}
	var ln net.Listener
	var lastErr error
	for _, p := range cands {
		l, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", p)))
		if err == nil {
			ln = l
			break
		}
		lastErr = err
	}
	if ln == nil {
		return "", 0, fmt.Errorf("failed starting SOCKS5 gateway: %v", lastErr)
	}
	ta := ln.Addr().(*net.TCPAddr)
	s.listener = ln
	s.boundHost = ta.IP.String()
	s.boundPort = ta.Port
	s.running = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go s.handleConn(c)
		}
	}()
	return core.FormatEndpoint(s.boundHost, s.boundPort), s.boundPort, nil
}

// Stop closes the SOCKS5 listener and waits for active tunnels.
func (s *Socks5GatewayServer) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	ln := s.listener
	s.listener = nil
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
}

// RecentBlocks returns the newest capped blocked egress records.
func (s *Socks5GatewayServer) RecentBlocks(limit int) []BlockEvent {
	lim := core.ClampInt(limit, 50, 0, 500)
	s.mu.Lock()
	defer s.mu.Unlock()
	if lim > len(s.recentBlocks) {
		lim = len(s.recentBlocks)
	}
	out := make([]BlockEvent, lim)
	copy(out, s.recentBlocks[:lim])
	return out
}

// RecentJA4 returns the newest captured TLS ClientHello JA4 observations.
func (s *Socks5GatewayServer) RecentJA4(limit int) []JA4Observation {
	lim := core.ClampInt(limit, 20, 0, 100)
	s.mu.Lock()
	defer s.mu.Unlock()
	if lim > len(s.recentJA4) {
		lim = len(s.recentJA4)
	}
	out := make([]JA4Observation, lim)
	copy(out, s.recentJA4[:lim])
	return out
}

// Status returns SOCKS5 listener & Anti-SSRF enforcement telemetry.
func (s *Socks5GatewayServer) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"running":           s.running,
		"listen":            core.FormatEndpoint(s.boundHost, s.boundPort),
		"port":              s.boundPort,
		"connections_total": s.ConnectionsTotal.Load(),
		"allowed_total":     s.AllowedTotal.Load(),
		"blocked_total":     s.BlockedTotal.Load(),
		"active_tunnels":    s.activeTunnels,
		"dropped_overload":  s.DroppedOverload.Load(),
		"timed_out_total":   s.TimedOutTotal.Load(),
		"dial_wins_v4":      s.DialWinsV4.Load(),
		"dial_wins_v6":      s.DialWinsV6.Load(),
		"ja4_observed":      len(s.recentJA4),
		"happy_eyeballs":    "RFC 8305",
	}
}

// BuildPACScript emits a declarative Proxy Auto-Config script routing .ipv7 & SSRF traps via SOCKS5.
func BuildPACScript(socksHost string, socksPort int) string {
	ep := core.FormatEndpoint(core.CanonicalIPStr(socksHost), socksPort)
	if socksHost == "0.0.0.0" || socksHost == "::" || socksHost == "" {
		ep = fmt.Sprintf("127.0.0.1:%d", socksPort)
	}
	return fmt.Sprintf(`function FindProxyForURL(url, host) {
  var h = (host || "").toLowerCase().replace(/\.$/, "");
  var proxy = "SOCKS5 %s; SOCKS %s";
  if (shExpMatch(h, "*.ipv7") || h === "ipv7") return proxy;
  if (/^(0x[0-9a-f]+|0[0-7]+|[0-9]+)$/i.test(h)) return proxy;
  var meta = ["169.254.169.254","metadata.google.internal","metadata.goog","metadata.azure.com","instance-data","instance-data.ec2.internal"];
  for (var i = 0; i < meta.length; i++) { if (h === meta[i] || shExpMatch(h, "*." + meta[i])) return proxy; }
  if (h === "localhost" || h === "127.0.0.1" || h === "::1" || isPlainHostName(h)) return proxy;
  if (isInNet(h, "10.0.0.0", "255.0.0.0") || isInNet(h, "172.16.0.0", "255.240.0.0") || isInNet(h, "192.168.0.0", "255.255.0.0")) return "DIRECT";
  return proxy + "; DIRECT";
}
`, ep, ep)
}
