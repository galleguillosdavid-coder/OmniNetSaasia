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
	"time"

	"netpulse/internal/core"
	"netpulse/internal/dns"
)

// SignedThreatAlert represents an Ed25519-signed threat indicator shared across trusted peers.
type SignedThreatAlert struct {
	AlertID       string `json:"alert_id"`
	ReporterID    string `json:"reporter_id"`
	ReporterPubHex string `json:"reporter_pub_hex"`
	IndicatorType string `json:"indicator_type"` // "domain" or "ip"
	Indicator     string `json:"indicator"`
	Reason        string `json:"reason"`
	Timestamp     int64  `json:"timestamp"`
	SignatureHex  string `json:"signature_hex"`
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
	msgLen := int(binary.BigEndian.Uint16(resp[2:4]))
	pos := 20
	end := min(n, 20+msgLen)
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
	Type    string          `json:"type"` // "ping", "pong", "chat", "alert"
	MsgID   string          `json:"msg_id"`
	TS      float64         `json:"ts"`
	Text    string          `json:"text,omitempty"`
	Alert   json.RawMessage `json:"alert,omitempty"`
}

// MeshNode handles optional P2P Zero-Trust v2 encrypted UDP datagrams with replay protection.
type MeshNode struct {
	Identity *NodeIdentity
	Peers    *PeerRegistry
	Immunity *CollectiveImmunityEngine
	Limiter  *core.IPRateLimiter

	mu      sync.Mutex
	running bool
	conn    net.PacketConn
	addr    string
	port    int
	seenIDs map[string]float64
	pongs   map[string]chan string
	inbox   []map[string]any
}

// NewMeshNode creates a P2P UDP node backed by PQC v2 hybrid cryptography.
func NewMeshNode(id *NodeIdentity, peers *PeerRegistry, immunity *CollectiveImmunityEngine) *MeshNode {
	return &MeshNode{
		Identity: id,
		Peers:    peers,
		Immunity: immunity,
		Limiter:  core.NewIPRateLimiter(120, 10.0, 1024),
		seenIDs:  map[string]float64{},
		pongs:    map[string]chan string{},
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

// Stop closes the UDP mesh socket cleanly.
func (m *MeshNode) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	m.running = false
	c := m.conn
	m.conn = nil
	m.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (m *MeshNode) recvLoop(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if !m.Limiter.Allow(raddr.String(), 0) {
			continue
		}
		m.handlePacket(buf[:n], raddr)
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

func (m *MeshNode) handlePacket(raw []byte, raddr net.Addr) {
	senderID, plain, err := HybridOpenV2(m.Identity, raw)
	if err != nil || m.Peers == nil {
		return
	}
	if _, trusted := m.Peers.Get(senderID); !trusted {
		return
	}
	var f meshFrame
	if json.Unmarshal(plain, &f) != nil || f.MsgID == "" {
		return
	}
	t0 := float64(time.Now().Unix())
	if math.Abs(t0-f.TS) > 120.0 {
		return
	}
	m.mu.Lock()
	if _, dup := m.seenIDs[f.MsgID]; dup {
		m.mu.Unlock()
		return
	}
	m.pruneSeenIDsLocked(t0)
	m.seenIDs[f.MsgID] = t0
	ch := m.pongs[f.MsgID]
	conn := m.conn
	m.mu.Unlock()

	switch f.Type {
	case "ping":
		reply, _ := json.Marshal(meshFrame{Type: "pong", MsgID: f.MsgID, TS: t0})
		if p, ok := m.Peers.Get(senderID); ok && conn != nil {
			if sealed, serr := HybridSealV2(m.Identity.NodeID, p, reply); serr == nil {
				_, _ = conn.WriteTo(sealed, raddr)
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
}

// PingPeer sends a v2 PQC-encrypted UDP ping to peerID and waits for a verified pong.
func (m *MeshNode) PingPeer(peerID, endpointOverride string, timeout time.Duration) (float64, error) {
	peer, ok := m.Peers.Get(peerID)
	if !ok {
		return 0, fmt.Errorf("unknown peer %s", peerID)
	}
	ep := peer.Endpoint
	if strings.TrimSpace(endpointOverride) != "" {
		ep = strings.TrimSpace(endpointOverride)
	}
	raddr, err := net.ResolveUDPAddr("udp", ep)
	if err != nil {
		return 0, err
	}
	var rb [8]byte
	_, _ = rand.Read(rb[:])
	msgID := hex.EncodeToString(rb[:])
	frameBytes, _ := json.Marshal(meshFrame{Type: "ping", MsgID: msgID, TS: float64(time.Now().Unix())})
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
	t0 := time.Now()
	if _, err := conn.WriteTo(sealed, raddr); err != nil {
		return 0, err
	}
	select {
	case <-ch:
		return float64(time.Since(t0).Microseconds()) / 1000.0, nil
	case <-time.After(timeout):
		return 0, fmt.Errorf("mesh ping timeout")
	}
}

// Status returns live mesh listener state and inbox/peer counts.
func (m *MeshNode) Status() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]any{
		"running":    m.running,
		"listen":     m.addr,
		"port":       m.port,
		"peers":      len(m.Peers.List()),
		"inbox_msgs": len(m.inbox),
	}
}
