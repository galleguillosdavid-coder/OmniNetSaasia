package mesh

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netpulse/internal/core"
)

const punchMagic = "IP7P"

// PrePQCGate filters floods, malformed frames, and repeat offenders before ML-KEM decapsulation runs.
type PrePQCGate struct {
	Limiter     *core.IPRateLimiter
	MaxStrikes  int
	CooldownSec int64

	mu      sync.Mutex
	strikes map[string]int
	banned  map[string]int64

	PassedTotal  atomic.Int64
	DroppedTotal atomic.Int64
	PunchTotal   atomic.Int64
}

// NewPrePQCGate builds a bounded flood shield protecting ML-KEM-768 decapsulation CPU cycles.
func NewPrePQCGate(maxReqs int, windowSec float64) *PrePQCGate {
	return &PrePQCGate{
		Limiter:     core.NewIPRateLimiter(maxReqs, windowSec, 1024),
		MaxStrikes:  8,
		CooldownSec: 30,
		strikes:     map[string]int{},
		banned:      map[string]int64{},
	}
}

// IsHolePunchPacket reports whether raw is a 20-byte IP7P NAT hole-punch probe.
func IsHolePunchPacket(raw []byte) bool {
	return len(raw) == 20 && string(raw[:4]) == punchMagic
}

// Allow inspects rate limits, ban status, and frame shape before PQC envelope parsing.
func (g *PrePQCGate) Allow(remoteAddr string, raw []byte, nowUnix int64) (bool, string) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	ip := core.CanonicalIPStr(remoteAddr)
	if g.Limiter != nil && !g.Limiter.Allow(ip, float64(nowUnix)) {
		g.DroppedTotal.Add(1)
		return false, "rate_limited"
	}
	g.mu.Lock()
	if until, ok := g.banned[ip]; ok {
		if nowUnix < until {
			g.mu.Unlock()
			g.DroppedTotal.Add(1)
			return false, "pre_pqc_cooldown"
		}
		delete(g.banned, ip)
		delete(g.strikes, ip)
	}
	g.mu.Unlock()

	if IsHolePunchPacket(raw) {
		g.PunchTotal.Add(1)
		return true, "punch"
	}
	if len(raw) < 32 || len(raw) > 65535 || raw[0] != 0x7b {
		g.RecordStrike(ip, nowUnix)
		g.DroppedTotal.Add(1)
		return false, "malformed_pre_pqc"
	}
	g.PassedTotal.Add(1)
	return true, "ok"
}

// RecordStrike increments invalid-crypto strikes for ip and applies temporary cooldown on repeated failures.
func (g *PrePQCGate) RecordStrike(remoteAddr string, nowUnix int64) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	ip := core.CanonicalIPStr(remoteAddr)
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.strikes) > 2048 {
		g.strikes = map[string]int{}
	}
	if len(g.banned) > 2048 {
		for k, u := range g.banned {
			if nowUnix >= u {
				delete(g.banned, k)
			}
		}
	}
	g.strikes[ip]++
	if g.strikes[ip] >= g.MaxStrikes {
		g.banned[ip] = nowUnix + g.CooldownSec
		delete(g.strikes, ip)
	}
}

// PunchUDPHole sends UDP NAT hole-punching datagrams toward ep from the active Mesh UDP socket.
func (m *MeshNode) PunchUDPHole(ep string, rounds int, interval time.Duration) (int, error) {
	m.mu.Lock()
	conn := m.conn
	m.mu.Unlock()
	if conn == nil {
		return 0, fmt.Errorf("mesh UDP node not running")
	}
	raddr, err := net.ResolveUDPAddr("udp", strings.TrimPrefix(strings.TrimSpace(ep), "udp://"))
	if err != nil {
		return 0, err
	}
	if rounds < 1 {
		rounds = 1
	}
	if rounds > 6 {
		rounds = 6
	}
	pkt := make([]byte, 20)
	copy(pkt[:4], punchMagic)
	copy(pkt[4:12], m.Identity.EdPub[:8])
	sent := 0
	for i := 0; i < rounds; i++ {
		_, _ = rand.Read(pkt[12:20])
		if _, werr := conn.WriteTo(pkt, raddr); werr == nil {
			sent++
		}
		if i+1 < rounds && interval > 0 {
			time.Sleep(interval)
		}
	}
	return sent, nil
}

// StartTCPFallback opens an optional TCP listener (e.g. :443 or ephemeral) for UDP-blocked networks.
func (m *MeshNode) StartTCPFallback(host string, port int) (string, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tcpRunning {
		return m.tcpAddr, m.tcpPort, nil
	}
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return "", 0, err
	}
	m.tcpListener = ln
	m.tcpAddr = ln.Addr().String()
	m.tcpPort = ln.Addr().(*net.TCPAddr).Port
	m.tcpRunning = true
	go m.tcpAcceptLoop(ln)
	return m.tcpAddr, m.tcpPort, nil
}

func writeFramedEnvelope(w io.Writer, payload []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFramedEnvelope(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	sz := binary.BigEndian.Uint32(hdr[:])
	if sz < 32 || sz > 65535 {
		return nil, fmt.Errorf("invalid tcp mesh frame size %d", sz)
	}
	buf := make([]byte, sz)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (m *MeshNode) tcpAcceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go m.handleTCPConn(c)
	}
}

func (m *MeshNode) handleTCPConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	raw, err := readFramedEnvelope(c)
	if err != nil {
		return
	}
	if ok, reason := m.PreGate.Allow(c.RemoteAddr().String(), raw, time.Now().Unix()); !ok || reason == "punch" {
		return
	}
	reply, _, ok := m.processEnvelope(raw, c.RemoteAddr().String())
	if ok && len(reply) > 0 {
		_ = writeFramedEnvelope(c, reply)
	}
}

func (m *MeshNode) pingPeerTCP(peer PeerCard, tcpAddr string, timeout time.Duration) (float64, error) {
	var rb [8]byte
	_, _ = rand.Read(rb[:])
	msgID := hex.EncodeToString(rb[:])
	frameBytes, _ := mustMarshalFrame(meshFrame{Type: "ping", MsgID: msgID, TS: float64(time.Now().Unix())})
	sealed, err := HybridSealV2(m.Identity.NodeID, peer, frameBytes)
	if err != nil {
		return 0, err
	}
	addr := strings.TrimPrefix(strings.TrimSpace(tcpAddr), "tcp://")
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := writeFramedEnvelope(conn, sealed); err != nil {
		return 0, err
	}
	respSealed, err := readFramedEnvelope(conn)
	if err != nil {
		return 0, err
	}
	senderID, plain, err := HybridOpenV2(m.Identity, respSealed)
	if err != nil || senderID != peer.NodeID {
		return 0, fmt.Errorf("invalid tcp pong envelope")
	}
	if !verifyPongFrame(plain, msgID) {
		return 0, fmt.Errorf("mismatched tcp pong msg_id")
	}
	m.TCPFallbacks.Add(1)
	m.recordRekeyBytes(peer.NodeID, int64(len(sealed)+len(respSealed)))
	return float64(time.Since(t0).Microseconds()) / 1000.0, nil
}
