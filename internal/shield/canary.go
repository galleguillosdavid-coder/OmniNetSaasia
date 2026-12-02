package shield

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxCanaryHits = 64

var reservedCanaryPorts = map[int]bool{
	1080: true, 5353: true, 8770: true, 11434: true, 51877: true, 53553: true,
}

// CanaryHit records a connection attempt against an internal passive deception listener.
type CanaryHit struct {
	Timestamp      int64  `json:"timestamp"`
	RemoteIP       string `json:"remote_ip"`
	RemotePort     int    `json:"remote_port"`
	TargetPort     int    `json:"target_port"`
	Protocol       string `json:"protocol"`
	DecoyKind      string `json:"decoy_kind"`
	TLSClientHello bool   `json:"tls_client_hello,omitempty"`
	PayloadHex     string `json:"payload_hex,omitempty"`
	Reason         string `json:"reason"`
}

// CanaryStatus exposes active decoy listeners, BlastRadiusGuard rejections, and hit history.
type CanaryStatus struct {
	Running      bool        `json:"running"`
	ListenHost   string      `json:"listen_host"`
	Ports        []int       `json:"ports"`
	BlockedPorts []int       `json:"blocked_ports,omitempty"`
	HitsTotal    int64       `json:"hits_total"`
	RecentHits   []CanaryHit `json:"recent_hits"`
}

// CanaryShield runs zero-footprint passive TCP decoy listeners bounded by BlastRadiusGuard.
type CanaryShield struct {
	onHit func(CanaryHit)

	mu           sync.Mutex
	running      bool
	listenHost   string
	listeners    []net.Listener
	ports        []int
	blockedPorts []int
	recentHits   []CanaryHit
	hitsTotal    atomic.Int64
	wg           sync.WaitGroup
}

// NewCanaryShield creates a passive local deception sensor with optional alert callback.
func NewCanaryShield(onHit func(CanaryHit)) *CanaryShield {
	return &CanaryShield{onHit: onHit}
}

// CheckSafeCanaryPort enforces BlastRadiusGuard boundaries so decoys never collide with critical ports.
func CheckSafeCanaryPort(port int) bool {
	if port == 0 {
		return true
	}
	if port <= 1024 || port > 65535 || reservedCanaryPorts[port] {
		return false
	}
	return true
}

func decoyBannerForPort(port int) (string, string) {
	switch port {
	case 2222:
		return "ssh-decoy", "SSH-2.0-OpenSSH_8.9p1\r\n"
	case 8088, 8443:
		return "http-decoy", "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Router\"\r\nConnection: close\r\n\r\n"
	default:
		return "tcp-decoy", ""
	}
}

// Start binds passive decoy TCP sockets on safe non-conflicting ports under BlastRadiusGuard.
func (c *CanaryShield) Start(listenHost string, ports []int) CanaryStatus {
	c.Stop()
	host := strings.TrimSpace(listenHost)
	if host == "" {
		host = "127.0.0.1"
	}
	if len(ports) == 0 {
		ports = []int{2222, 4445, 8443}
	}
	var lns []net.Listener
	var activePorts, rejected []int
	for _, p := range ports {
		if !CheckSafeCanaryPort(p) {
			rejected = append(rejected, p)
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, p))
		if err != nil {
			rejected = append(rejected, p)
			continue
		}
		lns = append(lns, ln)
		if ta, ok := ln.Addr().(*net.TCPAddr); ok {
			activePorts = append(activePorts, ta.Port)
		}
	}
	c.mu.Lock()
	c.listenHost = host
	c.listeners = lns
	c.ports = activePorts
	c.blockedPorts = rejected
	c.running = len(lns) > 0
	for _, ln := range lns {
		c.wg.Add(1)
		go c.serveDecoyListener(ln)
	}
	c.mu.Unlock()
	return c.Status()
}

// Stop closes all active decoy TCP listeners and waits for workers to exit cleanly.
func (c *CanaryShield) Stop() CanaryStatus {
	c.mu.Lock()
	lns := c.listeners
	c.listeners = nil
	c.ports = nil
	c.running = false
	c.mu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
	c.wg.Wait()
	return c.Status()
}

func (c *CanaryShield) serveDecoyListener(ln net.Listener) {
	defer c.wg.Done()
	targetPort := 0
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		targetPort = ta.Port
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		c.wg.Add(1)
		go c.handleDecoyConn(conn, targetPort)
	}
}

func (c *CanaryShield) handleDecoyConn(conn net.Conn, targetPort int) {
	defer c.wg.Done()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))

	kind, banner := decoyBannerForPort(targetPort)
	buf := make([]byte, 1024)
	_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	n, _ := conn.Read(buf)
	if banner != "" {
		_, _ = conn.Write([]byte(banner))
	}
	isTLS := n >= 3 && buf[0] == 0x16 && buf[1] == 0x03
	var payloadHex string
	if n > 0 {
		capN := min(n, 512)
		payloadHex = hex.EncodeToString(buf[:capN])
	}
	rHost, rPort := "", 0
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		rHost, rPort = ra.IP.String(), ra.Port
	}
	c.RecordHit(CanaryHit{
		Timestamp: time.Now().Unix(), RemoteIP: rHost, RemotePort: rPort, TargetPort: targetPort,
		Protocol: "tcp", DecoyKind: kind, TLSClientHello: isTLS, PayloadHex: payloadHex,
		Reason: "deception_canary_hit",
	})
}

// RecordHit stores a deception hit in bounded memory and notifies listeners asynchronously.
func (c *CanaryShield) RecordHit(hit CanaryHit) {
	if hit.Timestamp <= 0 {
		hit.Timestamp = time.Now().Unix()
	}
	c.hitsTotal.Add(1)
	c.mu.Lock()
	c.recentHits = append([]CanaryHit{hit}, c.recentHits...)
	if len(c.recentHits) > maxCanaryHits {
		c.recentHits = c.recentHits[:maxCanaryHits]
	}
	cb := c.onHit
	c.mu.Unlock()
	if cb != nil {
		go cb(hit)
	}
}

// Status returns active decoy sockets, BlastRadiusGuard exclusions, and recent hits.
func (c *CanaryShield) Status() CanaryStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	hits := make([]CanaryHit, len(c.recentHits))
	copy(hits, c.recentHits)
	ports := make([]int, len(c.ports))
	copy(ports, c.ports)
	blocked := make([]int, len(c.blockedPorts))
	copy(blocked, c.blockedPorts)
	return CanaryStatus{
		Running:      c.running,
		ListenHost:   c.listenHost,
		Ports:        ports,
		BlockedPorts: blocked,
		HitsTotal:    c.hitsTotal.Load(),
		RecentHits:   hits,
	}
}
