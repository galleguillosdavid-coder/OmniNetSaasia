package core

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AtomicWriteFile writes data atomically via a same-directory temp file and rename.
func AtomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// IPRateLimiter enforces bounded sliding-window rate limits per canonical client IP.
type IPRateLimiter struct {
	mu            sync.Mutex
	maxRequests   int
	windowSec     float64
	maxTrackedIPs int
	buckets       map[string][]float64
	order         []string
}

// NewIPRateLimiter constructs a sliding-window IP limiter with bounded memory eviction.
func NewIPRateLimiter(maxRequests int, windowSec float64, maxTrackedIPs int) *IPRateLimiter {
	if maxRequests < 1 {
		maxRequests = 1
	}
	if windowSec <= 0 {
		windowSec = 10
	}
	if maxTrackedIPs < 8 {
		maxTrackedIPs = 8
	}
	return &IPRateLimiter{
		maxRequests:   maxRequests,
		windowSec:     windowSec,
		maxTrackedIPs: maxTrackedIPs,
		buckets:       make(map[string][]float64),
	}
}

func (r *IPRateLimiter) pruneKeyLocked(key string, cutoff float64) bool {
	ts := r.buckets[key]
	idx := 0
	for idx < len(ts) && ts[idx] < cutoff {
		idx++
	}
	if idx == len(ts) {
		delete(r.buckets, key)
		return false
	}
	if idx > 0 {
		r.buckets[key] = ts[idx:]
	}
	return true
}

func (r *IPRateLimiter) evictIfNeededLocked(cutoff float64) {
	if len(r.buckets) < r.maxTrackedIPs {
		return
	}
	kept := make([]string, 0, len(r.order))
	for _, k := range r.order {
		if r.pruneKeyLocked(k, cutoff) {
			kept = append(kept, k)
		}
	}
	for len(r.buckets) >= r.maxTrackedIPs && len(kept) > 0 {
		victim := kept[0]
		kept = kept[1:]
		delete(r.buckets, victim)
	}
	r.order = kept
}

// Allow records an attempt from clientIP and reports whether it sits within budget.
func (r *IPRateLimiter) Allow(clientIP string, nowSec float64) bool {
	if nowSec <= 0 {
		nowSec = float64(time.Now().UnixNano()) / 1e9
	}
	key := CanonicalIPStr(clientIP)
	cutoff := nowSec - r.windowSec

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.buckets[key]; ok {
		r.pruneKeyLocked(key, cutoff)
	}
	if _, ok := r.buckets[key]; !ok {
		r.evictIfNeededLocked(cutoff)
		r.order = append(r.order, key)
	}
	ts := r.buckets[key]
	if len(ts) >= r.maxRequests {
		return false
	}
	r.buckets[key] = append(ts, nowSec)
	return true
}

// Stats returns active tracked IP count after pruning expired buckets.
func (r *IPRateLimiter) Stats(nowSec float64) int {
	if nowSec <= 0 {
		nowSec = float64(time.Now().UnixNano()) / 1e9
	}
	cutoff := nowSec - r.windowSec
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := make([]string, 0, len(r.order))
	for _, k := range r.order {
		if r.pruneKeyLocked(k, cutoff) {
			kept = append(kept, k)
		}
	}
	r.order = kept
	return len(r.buckets)
}
