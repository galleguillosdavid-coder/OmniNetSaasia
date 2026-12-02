package shield

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

func TestCanaryShieldBlastRadiusAndHitCapture(t *testing.T) {
	for _, unsafe := range []int{-1, 22, 80, 445, 1080, 8770, 53553, 51877, 70000} {
		if CheckSafeCanaryPort(unsafe) {
			t.Fatalf("expected BlastRadiusGuard to refuse canary port %d", unsafe)
		}
	}
	for _, safe := range []int{0, 2222, 4445, 8443} {
		if !CheckSafeCanaryPort(safe) {
			t.Fatalf("expected BlastRadiusGuard to permit safe decoy port %d", safe)
		}
	}

	var mu sync.Mutex
	var gotHits []CanaryHit
	cs := NewCanaryShield(func(h CanaryHit) {
		mu.Lock()
		gotHits = append(gotHits, h)
		mu.Unlock()
	})
	st := cs.Start("127.0.0.1", []int{8770, 445, 0})
	defer cs.Stop()
	if !st.Running || len(st.Ports) != 1 || len(st.BlockedPorts) != 2 {
		t.Fatalf("expected 1 ephemeral port active and 2 BlastRadiusGuard blocks, got %+v", st)
	}

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", st.Ports[0]), 2*time.Second)
	if err != nil {
		t.Fatalf("failed dialing decoy listener: %v", err)
	}
	_, _ = conn.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01})
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(gotHits)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	after := cs.Status()
	if after.HitsTotal != 1 || len(after.RecentHits) != 1 || !after.RecentHits[0].TLSClientHello || after.RecentHits[0].Reason != "deception_canary_hit" {
		t.Fatalf("expected captured TLS canary hit, got status=%+v", after)
	}
	stopped := cs.Stop()
	if stopped.Running || len(stopped.Ports) != 0 {
		t.Fatalf("expected clean Stop(), got %+v", stopped)
	}
}
