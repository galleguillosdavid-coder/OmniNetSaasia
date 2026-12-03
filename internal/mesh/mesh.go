package mesh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/core"
	"netpulse/internal/dns"
)

// SignedThreatAlert represents an Ed25519-signed threat indicator shared across trusted peers.
type SignedThreatAlert struct {
	AlertID        string `json:"alert_id"`
	ReporterID     string `json:"reporter_id"`
	ReporterPubHex string `json:"reporter_pub_hex"`
	IndicatorType  string `json:"indicator_type"` // "domain" or "ip"
	Indicator      string `json:"indicator"`
	Reason         string `json:"reason"`
	Timestamp      int64  `json:"timestamp"`
	SignatureHex   string `json:"signature_hex"`
}

func canonicalAlertBytes(a SignedThreatAlert) []byte {
	payload, _ := json.Marshal(map[string]any{
		"alert_id":       a.AlertID,
		"indicator":      a.Indicator,
		"indicator_type": a.IndicatorType,
		"reason":         a.Reason,
		"reporter_id":    a.ReporterID,
		"timestamp":      a.Timestamp,
	})
	return payload
}

// SignThreatAlert signs a domain or public-IP threat indicator with the local node's Ed25519 key.
func SignThreatAlert(id *NodeIdentity, indType, indicator, reason string) (SignedThreatAlert, error) {
	if indType != "domain" && indType != "ip" {
		return SignedThreatAlert{}, fmt.Errorf("invalid indicator type: %s", indType)
	}
	norm := indicator
	if indType == "domain" {
		norm = core.NormalizeDomain(indicator)
		if norm == "" || core.IsProtectedDomain(norm) {
			return SignedThreatAlert{}, fmt.Errorf("invalid or protected domain: %s", indicator)
		}
	} else {
		addr, _, ok := core.ParseIPLiteral(indicator, false)
		if !ok || core.IsSSRFIP(addr, false) {
			return SignedThreatAlert{}, fmt.Errorf("invalid or protected IP: %s", indicator)
		}
		norm = addr.Unmap().String()
	}
	var rb [8]byte
	_, _ = rand.Read(rb[:])
	a := SignedThreatAlert{
		AlertID:        hex.EncodeToString(rb[:]),
		ReporterID:     id.NodeID,
		ReporterPubHex: hex.EncodeToString(id.EdPub),
		IndicatorType:  indType,
		Indicator:      norm,
		Reason:         reason,
		Timestamp:      time.Now().Unix(),
	}
	sig := ed25519.Sign(id.EdPriv, canonicalAlertBytes(a))
	a.SignatureHex = hex.EncodeToString(sig)
	return a, nil
}

// CollectiveImmunityEngine tracks peer threat reports and enforces indicators meeting quorum.
type CollectiveImmunityEngine struct {
	StateDir  string
	SelfID    *NodeIdentity
	Peers     *PeerRegistry
	Feeds     *dns.ThreatFeedManager
	DNSGuard  *dns.DNSGuardServer
	MinQuorum int

	mu     sync.RWMutex
	alerts map[string]map[string]SignedThreatAlert // indicator_key -> reporter_id -> alert
}

// NewCollectiveImmunityEngine creates a quorum-backed alert engine persisted to immunity.json.
func NewCollectiveImmunityEngine(stateDir string, self *NodeIdentity, peers *PeerRegistry, feeds *dns.ThreatFeedManager, guard *dns.DNSGuardServer, quorum int) *CollectiveImmunityEngine {
	if quorum < 1 {
		quorum = 1
	}
	eng := &CollectiveImmunityEngine{
		StateDir: stateDir, SelfID: self, Peers: peers, Feeds: feeds, DNSGuard: guard,
		MinQuorum: quorum, alerts: map[string]map[string]SignedThreatAlert{},
	}
	if raw, err := os.ReadFile(filepath.Join(stateDir, "immunity.json")); err == nil {
		_ = json.Unmarshal(raw, &eng.alerts)
	}
	eng.reconcile()
	return eng
}

func (e *CollectiveImmunityEngine) isAuthorizedReporter(a SignedThreatAlert) bool {
	if a.ReporterID == e.SelfID.NodeID {
		return strings.EqualFold(a.ReporterPubHex, hex.EncodeToString(e.SelfID.EdPub))
	}
	if e.Peers == nil {
		return false
	}
	peer, ok := e.Peers.Get(a.ReporterID)
	return ok && strings.EqualFold(peer.Ed25519Hex, a.ReporterPubHex)
}

// IngestAlert verifies signature, trust, and anti-poisoning rules before updating quorum enforcement.
func (e *CollectiveImmunityEngine) IngestAlert(a SignedThreatAlert) (bool, string) {
	if !e.isAuthorizedReporter(a) {
		return false, "untrusted_reporter"
	}
	pub, err1 := hex.DecodeString(a.ReporterPubHex)
	sig, err2 := hex.DecodeString(a.SignatureHex)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, canonicalAlertBytes(a), sig) {
		return false, "invalid_signature"
	}
	if a.IndicatorType == "domain" {
		norm := core.NormalizeDomain(a.Indicator)
		if norm == "" || core.IsProtectedDomain(norm) || (e.Feeds != nil && e.Feeds.IsAllowed(norm)) {
			return false, "protected_or_allowlisted"
		}
		a.Indicator = norm
	} else if a.IndicatorType == "ip" {
		addr, _, ok := core.ParseIPLiteral(a.Indicator, false)
		if !ok || core.IsSSRFIP(addr, false) {
			return false, "protected_ip"
		}
		a.Indicator = addr.Unmap().String()
	} else {
		return false, "invalid_type"
	}

	key := a.IndicatorType + ":" + a.Indicator
	e.mu.Lock()
	if e.alerts[key] == nil {
		e.alerts[key] = map[string]SignedThreatAlert{}
	}
	e.alerts[key][a.ReporterID] = a
	raw, _ := json.MarshalIndent(e.alerts, "", "  ")
	_ = core.AtomicWriteFile(filepath.Join(e.StateDir, "immunity.json"), raw)
	e.mu.Unlock()

	e.reconcile()
	return true, "ingested"
}

func (e *CollectiveImmunityEngine) reconcile() {
	e.mu.RLock()
	var doms, ips []string
	for key, reps := range e.alerts {
		if len(reps) < e.MinQuorum {
			continue
		}
		if strings.HasPrefix(key, "domain:") {
			doms = append(doms, strings.TrimPrefix(key, "domain:"))
		} else if strings.HasPrefix(key, "ip:") {
			ips = append(ips, strings.TrimPrefix(key, "ip:"))
		}
	}
	e.mu.RUnlock()
	if e.Feeds != nil {
		e.Feeds.SetCollectiveState(doms, ips)
	}
	if e.DNSGuard != nil {
		e.DNSGuard.ClearCache(true)
	}
}

// ListEnforced returns active quorum-enforced domains and public IPs.
func (e *CollectiveImmunityEngine) ListEnforced() ([]string, []string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var doms, ips []string
	for key, reps := range e.alerts {
		if len(reps) < e.MinQuorum {
			continue
		}
		if strings.HasPrefix(key, "domain:") {
			doms = append(doms, strings.TrimPrefix(key, "domain:"))
		} else if strings.HasPrefix(key, "ip:") {
			ips = append(ips, strings.TrimPrefix(key, "ip:"))
		}
	}
	sort.Strings(doms)
	sort.Strings(ips)
	return doms, ips
}

func parseSTUNMappedEndpoint(resp []byte, n int) (string, error) {
	msgLen := int(binary.BigEndian.Uint16(resp[2:4]))
	pos, end := 20, min(n, 20+msgLen)
	for pos+4 <= end {
		atype := binary.BigEndian.Uint16(resp[pos : pos+2])
		alen := int(binary.BigEndian.Uint16(resp[pos+2 : pos+4]))
		pos += 4
		if pos+alen > end {
			break
		}
		val := resp[pos : pos+alen]
		if (atype == 0x0020 || atype == 0x0001) && alen >= 8 && val[1] == 0x01 {
			port := int(binary.BigEndian.Uint16(val[2:4]))
			var ip [4]byte
			copy(ip[:], val[4:8])
			if atype == 0x0020 {
				port ^= 0x2112
				ip[0] ^= 0x21
				ip[1] ^= 0x12
				ip[2] ^= 0xa4
				ip[3] ^= 0x42
			}
			return fmt.Sprintf("%d.%d.%d.%d:%d", ip[0], ip[1], ip[2], ip[3], port), nil
		}
		pos += (alen + 3) &^ 3
	}
	return "", fmt.Errorf("no mapped address in stun reply")
}

// DiscoverPublicEndpointSTUN performs an RFC 5389 STUN Binding Request to learn mapped public IP:port.
func DiscoverPublicEndpointSTUN(stunAddr string, timeout time.Duration) (string, error) {
	if strings.TrimSpace(stunAddr) == "" {
		stunAddr = "stun.cloudflare.com:3478"
	}
	conn, err := net.DialTimeout("udp", stunAddr, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint32(req[4:8], 0x2112a442)
	_, _ = rand.Read(req[8:20])
	if _, err := conn.Write(req); err != nil {
		return "", err
	}
	resp := make([]byte, 1024)
	n, err := conn.Read(resp)
	if err != nil || n < 20 || string(resp[8:20]) != string(req[8:20]) {
		return "", fmt.Errorf("invalid stun response")
	}
	return parseSTUNMappedEndpoint(resp, n)
}

// GenerateWireGuardConfig builds a standard WireGuard peer configuration block.
func GenerateWireGuardConfig(self *NodeIdentity, listenPort int, peers []PeerCard) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n# Node: %s\nAddress = %s/16, %s/64\nListenPort = %d\n\n", self.NodeID, self.IPv4Hint, self.IPv6Addr, listenPort)
	for _, p := range peers {
		fmt.Fprintf(&b, "[Peer]\n# %s (%s)\nPublicKey = %s\nAllowedIPs = %s/32, %s/128\n", p.Name, p.NodeID, p.X25519B64, p.IPv4Hint, p.IPv6Addr)
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
		b.WriteString("PersistentKeepalive = 25\n\n")
	}
	return b.String()
}

type meshFrame struct {
	Type  string          `json:"type"` // "ping", "pong", "chat", "alert"
	MsgID string          `json:"msg_id"`
	TS    float64         `json:"ts"`
	Text  string          `json:"text,omitempty"`
	Alert json.RawMessage `json:"alert,omitempty"`
}

// MeshNode handles optional P2P Zero-Trust v2 encrypted UDP/TCP-443 datagrams with Pre-PQC flood defense.
type MeshNode struct {
	Identity *NodeIdentity
	Peers    *PeerRegistry
	Immunity *CollectiveImmunityEngine
	Limiter  *core.IPRateLimiter
	PreGate  *PrePQCGate

	mu          sync.Mutex
	running     bool
	conn        net.PacketConn
	addr        string
	port        int
	tcpRunning  bool
	tcpListener net.Listener
	tcpAddr     string
	tcpPort     int
	seenIDs     map[string]float64
	pongs       map[string]chan string
	inbox       []map[string]any
	rekey       map[string]*SessionRekeyTracker

	TCPFallbacks atomic.Int64
	RekeyEvents  atomic.Int64
}

// NewMeshNode creates a P2P UDP/TCP node backed by PrePQCGate and PQC v2 hybrid cryptography.
func NewMeshNode(id *NodeIdentity, peers *PeerRegistry, immunity *CollectiveImmunityEngine) *MeshNode {
	gate := NewPrePQCGate(120, 10.0)
	return &MeshNode{
		Identity: id,
		Peers:    peers,
		Immunity: immunity,
		Limiter:  gate.Limiter,
		PreGate:  gate,
		seenIDs:  map[string]float64{},
		pongs:    map[string]chan string{},
		rekey:    map[string]*SessionRekeyTracker{},
	}
}

// Start opens the UDP mesh socket on host:port (supports port=0 ephemeral bind).
func (m *MeshNode) Start(host string, port int) (string, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return m.addr, m.port, nil
	}
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return "", 0, err
	}
	m.conn = pc
	m.addr = pc.LocalAddr().String()
	m.port = pc.LocalAddr().(*net.UDPAddr).Port
	m.running = true
	go m.recvLoop(pc)
	return m.addr, m.port, nil
}

// Stop closes the UDP and optional TCP fallback mesh sockets cleanly.
func (m *MeshNode) Stop() {
	m.mu.Lock()
	wasRunning := m.running
	m.running = false
	c := m.conn
	m.conn = nil
	tcpLn := m.tcpListener
	m.tcpListener = nil
	m.tcpRunning = false
	m.mu.Unlock()
	if wasRunning && c != nil {
		_ = c.Close()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
}

func mustMarshalFrame(f meshFrame) ([]byte, error) {
	return json.Marshal(f)
}

func verifyPongFrame(plain []byte, msgID string) bool {
	var f meshFrame
	return json.Unmarshal(plain, &f) == nil && f.Type == "pong" && f.MsgID == msgID
}

func (m *MeshNode) recordRekeyBytes(peerID string, delta int64) {
	if peerID == "" || delta <= 0 {
		return
	}
	now := time.Now().Unix()
	m.mu.Lock()
	defer m.mu.Unlock()
	trk := m.rekey[peerID]
	if trk == nil {
		t0 := NewSessionRekeyTracker(peerID, m.Identity.EdPub, now)
		trk = &t0
		m.rekey[peerID] = trk
	}
	if rot, _, _ := trk.Advance(m.Identity.EdPub, delta, now); rot {
		m.RekeyEvents.Add(1)
	}
}

func (m *MeshNode) recvLoop(pc net.PacketConn) {
	bufPtr := core.PacketBufPool.Acquire(core.TierJumboBytes)
	defer core.PacketBufPool.Release(bufPtr)
	buf := (*bufPtr)[:65535]
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		raw := buf[:n]
		ok, reason := m.PreGate.Allow(raddr.String(), raw, time.Now().Unix())
		if !ok || reason == "punch" {
			continue
		}
		reply, _, handled := m.processEnvelope(raw, raddr.String())
		if handled && len(reply) > 0 {
			_, _ = pc.WriteTo(reply, raddr)
		}
	}
}

func (m *MeshNode) pruneSeenIDsLocked(now float64) {
	const maxSeen = 2048
	if len(m.seenIDs) < maxSeen {
		return
	}
	for id, ts := range m.seenIDs {
		if math.Abs(now-ts) > 120.0 {
			delete(m.seenIDs, id)
		}
	}
	for len(m.seenIDs) > 1536 {
		var oldestID string
		var oldestTS float64
		for id, ts := range m.seenIDs {
			if oldestID == "" || ts < oldestTS {
				oldestID = id
				oldestTS = ts
			}
		}
		if oldestID == "" {
			break
		}
		delete(m.seenIDs, oldestID)
	}
}

func (m *MeshNode) processEnvelope(raw []byte, remoteAddr string) ([]byte, string, bool) {
	senderID, plain, err := HybridOpenV2(m.Identity, raw)
	if err != nil || m.Peers == nil {
		if m.PreGate != nil {
			m.PreGate.RecordStrike(remoteAddr, time.Now().Unix())
		}
		return nil, "", false
	}
	if _, trusted := m.Peers.Get(senderID); !trusted {
		return nil, "", false
	}
	var f meshFrame
	if json.Unmarshal(plain, &f) != nil || f.MsgID == "" {
		return nil, "", false
	}
	t0 := float64(time.Now().Unix())
	if math.Abs(t0-f.TS) > 120.0 {
		return nil, "", false
	}
	m.mu.Lock()
	if _, dup := m.seenIDs[f.MsgID]; dup {
		m.mu.Unlock()
		return nil, "", false
	}
	m.pruneSeenIDsLocked(t0)
	m.seenIDs[f.MsgID] = t0
	ch := m.pongs[f.MsgID]
	m.mu.Unlock()
	m.recordRekeyBytes(senderID, int64(len(raw)))
	return m.dispatchMeshFrame(f, senderID, t0, ch), senderID, true
}

func (m *MeshNode) dispatchMeshFrame(f meshFrame, senderID string, t0 float64, ch chan string) []byte {
	switch f.Type {
	case "ping":
		reply, _ := mustMarshalFrame(meshFrame{Type: "pong", MsgID: f.MsgID, TS: t0})
		if p, ok := m.Peers.Get(senderID); ok {
			if sealed, serr := HybridSealV2(m.Identity.NodeID, p, reply); serr == nil {
				return sealed
			}
		}
	case "pong":
		if ch != nil {
			select {
			case ch <- senderID:
			default:
			}
		}
	case "chat":
		m.mu.Lock()
		m.inbox = append([]map[string]any{{"from": senderID, "text": f.Text, "ts": f.TS}}, m.inbox...)
		if len(m.inbox) > 50 {
			m.inbox = m.inbox[:50]
		}
		m.mu.Unlock()
	case "alert":
		var a SignedThreatAlert
		if m.Immunity != nil && json.Unmarshal(f.Alert, &a) == nil {
			_, _ = m.Immunity.IngestAlert(a)
		}
	}
	return nil
}

// PingPeer sends a v2 PQC-encrypted UDP ping (auto-falling back to TCP/443 when prefixed or UDP fails).
func (m *MeshNode) PingPeer(peerID, endpointOverride string, timeout time.Duration) (float64, error) {
	peer, ok := m.Peers.Get(peerID)
	if !ok {
		return 0, fmt.Errorf("unknown peer %s", peerID)
	}
	ep := strings.TrimSpace(peer.Endpoint)
	if strings.TrimSpace(endpointOverride) != "" {
		ep = strings.TrimSpace(endpointOverride)
	}
	if strings.HasPrefix(ep, "tcp://") {
		return m.pingPeerTCP(peer, ep, timeout)
	}
	raddr, err := net.ResolveUDPAddr("udp", ep)
	if err != nil {
		return 0, err
	}
	var rb [8]byte
	_, _ = rand.Read(rb[:])
	msgID := hex.EncodeToString(rb[:])
	frameBytes, _ := mustMarshalFrame(meshFrame{Type: "ping", MsgID: msgID, TS: float64(time.Now().Unix())})
	sealed, err := HybridSealV2(m.Identity.NodeID, peer, frameBytes)
	if err != nil {
		return 0, err
	}
	ch := make(chan string, 1)
	m.mu.Lock()
	m.pongs[msgID] = ch
	conn := m.conn
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.pongs, msgID)
		m.mu.Unlock()
	}()
	if conn == nil {
		return 0, fmt.Errorf("mesh node not started")
	}
	m.recordRekeyBytes(peerID, int64(len(sealed)))
	return m.dispatchUDPPingWithTCPFallback(conn, peer, raddr, ep, sealed, ch, timeout)
}

func (m *MeshNode) dispatchUDPPingWithTCPFallback(conn net.PacketConn, peer PeerCard, raddr *net.UDPAddr, ep string, sealed []byte, ch chan string, timeout time.Duration) (float64, error) {
	t0 := time.Now()
	if _, err := conn.WriteTo(sealed, raddr); err != nil {
		if host, _, herr := net.SplitHostPort(ep); herr == nil {
			if rtt, terr := m.pingPeerTCP(peer, net.JoinHostPort(host, "443"), timeout); terr == nil {
				return rtt, nil
			}
		}
		return 0, err
	}
	select {
	case <-ch:
		return float64(time.Since(t0).Microseconds()) / 1000.0, nil
	case <-time.After(timeout):
		if host, _, herr := net.SplitHostPort(ep); herr == nil {
			if rtt, terr := m.pingPeerTCP(peer, net.JoinHostPort(host, "443"), timeout); terr == nil {
				return rtt, nil
			}
		}
		return 0, fmt.Errorf("mesh ping timeout")
	}
}

// Status returns live mesh listener, Pre-PQC flood gate, TCP/443 fallback, and rekey telemetry.
func (m *MeshNode) Status() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	var droppedPre, passedPre, punches int64
	if m.PreGate != nil {
		droppedPre = m.PreGate.DroppedTotal.Load()
		passedPre = m.PreGate.PassedTotal.Load()
		punches = m.PreGate.PunchTotal.Load()
	}
	return map[string]any{
		"running":       m.running,
		"listen":        m.addr,
		"port":          m.port,
		"tcp_running":   m.tcpRunning,
		"tcp_listen":    m.tcpAddr,
		"tcp_port":      m.tcpPort,
		"tcp_fallbacks": m.TCPFallbacks.Load(),
		"pre_pqc_drop":  droppedPre,
		"pre_pqc_pass":  passedPre,
		"hole_punches":  punches,
		"rekey_events":  m.RekeyEvents.Load(),
		"peers":         len(m.Peers.List()),
		"inbox_msgs":    len(m.inbox),
	}
}
