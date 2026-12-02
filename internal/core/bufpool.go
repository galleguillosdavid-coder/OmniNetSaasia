package core

import (
	"sync"
	"sync/atomic"
)

const (
	// TierSmallBytes handles tiny keepalives, SAS frames, and control headers (64 B).
	TierSmallBytes = 64
	// TierMTUBytes handles standard DNS/UDP and L3 Ethernet frames (1500 B).
	TierMTUBytes = 1500
	// TierJumboBytes handles full UDP/SOCKS5 stream chunks and TLS ClientHello records (64 KiB).
	TierJumboBytes = 65536
)

// BufPool3Tier recycles 64B, 1500B, and 64KB byte buffers using pointer pools to avoid slice-header allocs.
type BufPool3Tier struct {
	small sync.Pool
	mtu   sync.Pool
	jumbo sync.Pool

	Acquires atomic.Int64
	Releases atomic.Int64
	Oversize atomic.Int64
}

// PacketBufPool is the shared 3-tier buffer pool for SOCKS5, DNS Guard, and Mesh listeners.
var PacketBufPool = NewBufPool3Tier()

// NewBufPool3Tier initializes a 3-level pool for 64B, 1500B, and 64KB slices.
func NewBufPool3Tier() *BufPool3Tier {
	return &BufPool3Tier{
		small: sync.Pool{New: func() any { b := make([]byte, TierSmallBytes); return &b }},
		mtu:   sync.Pool{New: func() any { b := make([]byte, TierMTUBytes); return &b }},
		jumbo: sync.Pool{New: func() any { b := make([]byte, TierJumboBytes); return &b }},
	}
}

// Acquire returns a pooled buffer pointer whose slice length is >= minSize (and <= capacity).
func (p *BufPool3Tier) Acquire(minSize int) *[]byte {
	p.Acquires.Add(1)
	if minSize <= 0 {
		minSize = TierSmallBytes
	}
	var bp *[]byte
	switch {
	case minSize <= TierSmallBytes:
		bp = p.small.Get().(*[]byte)
		*bp = (*bp)[:TierSmallBytes]
	case minSize <= TierMTUBytes:
		bp = p.mtu.Get().(*[]byte)
		*bp = (*bp)[:TierMTUBytes]
	case minSize <= TierJumboBytes:
		bp = p.jumbo.Get().(*[]byte)
		*bp = (*bp)[:TierJumboBytes]
	default:
		p.Oversize.Add(1)
		b := make([]byte, minSize)
		bp = &b
	}
	return bp
}

// Release returns a buffer pointer to its matching capacity tier cleanly.
func (p *BufPool3Tier) Release(bp *[]byte) {
	if bp == nil {
		return
	}
	p.Releases.Add(1)
	c := cap(*bp)
	switch {
	case c == TierSmallBytes:
		*bp = (*bp)[:TierSmallBytes]
		p.small.Put(bp)
	case c == TierMTUBytes:
		*bp = (*bp)[:TierMTUBytes]
		p.mtu.Put(bp)
	case c == TierJumboBytes:
		*bp = (*bp)[:TierJumboBytes]
		p.jumbo.Put(bp)
	}
}

// Stats returns pool acquisition, release, and oversize allocation counters.
func (p *BufPool3Tier) Stats() map[string]int64 {
	return map[string]int64{
		"acquires": p.Acquires.Load(),
		"releases": p.Releases.Load(),
		"oversize": p.Oversize.Load(),
	}
}
