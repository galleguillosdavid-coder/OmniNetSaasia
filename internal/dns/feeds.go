package dns

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpulse/internal/core"
)

const (
	MaxBytesPerFeed = 12_000_000
	MaxLinesPerFeed = 350_000
)

var SeedBlockedDomains = []string{"eicar-test.ipvn7.invalid", "malware-test.ipvn7.invalid"}

// FeedSpec configures a single threat blocklist download source with optional Ed25519 verification.
type FeedSpec struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Format    string `json:"format"`
	SHA256Hex string `json:"sha256_hex,omitempty"`
	SigHex    string `json:"sig_hex,omitempty"`
	PubKeyHex string `json:"pub_key_hex,omitempty"`
}

// DefaultFeeds configures community phishing/malware blocklists.
func DefaultFeeds() []FeedSpec {
	feeds := []FeedSpec{
		{Name: "phishing_army", URL: "https://phishing.army/download/phishing_army_blocklist_extended.txt", Format: "domains"},
		{Name: "stevenblack", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Format: "hosts"},
		{Name: "urlhaus", URL: "https://malware-filter.gitlab.io/urlhaus-filter/urlhaus-filter-hosts-online.txt", Format: "hosts"},
	}
	if key := strings.TrimSpace(os.Getenv("ABUSECH_AUTH_KEY")); key != "" {
		feeds = append(feeds, FeedSpec{
			Name:   "urlhaus_api",
			URL:    "https://urlhaus-api.abuse.ch/v2/files/exports/" + key + "/hostfile.txt",
			Format: "hosts",
		})
	}
	return feeds
}

func defaultFeedHostLookup(h string) ([]netip.Addr, error) {
	ips, lerr := net.LookupIP(h)
	if lerr != nil {
		return nil, lerr
	}
	var out []netip.Addr
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// ValidateFeedURL verifies scheme, syntax, and ensures every resolved IP is public global (anti-SSRF).
func ValidateFeedURL(rawURL string, lookupFn func(string) ([]netip.Addr, error)) ([]netip.Addr, string) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil, "feed_ssrf_blocked:invalid_url"
	}
	if p := u.Port(); p != "" {
		if portNum, perr := strconv.Atoi(p); perr != nil || portNum < 1 || portNum > 65535 {
			return nil, "feed_ssrf_blocked:invalid_port"
		}
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, "feed_ssrf_blocked:empty_host"
	}
	if _, meta := core.MetadataHosts[host]; meta {
		return nil, "feed_ssrf_blocked:metadata_host"
	}
	if addr, _, ok := core.ParseIPLiteral(host, true); ok {
		if core.IsSSRFIP(addr, false) {
			return nil, "feed_ssrf_blocked:restricted_ip"
		}
		return []netip.Addr{addr}, ""
	}
	if lookupFn == nil {
		lookupFn = defaultFeedHostLookup
	}
	addrs, err := lookupFn(host)
	if err != nil || len(addrs) == 0 {
		return nil, "feed_ssrf_blocked:resolve_failed"
	}
	for _, a := range addrs {
		if core.IsSSRFIP(a, false) {
			return nil, "feed_ssrf_blocked:restricted_ip"
		}
	}
	return addrs, ""
}

// ParseFeedLines extracts normalized domains from domains/hosts/urlhaus formats safely.
func ParseFeedLines(body, format string) (map[string]struct{}, error) {
	lines := strings.Split(body, "\n")
	if len(lines) > MaxLinesPerFeed {
		return nil, fmt.Errorf("feed exceeds max lines %d", MaxLinesPerFeed)
	}
	out := make(map[string]struct{})
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if i := strings.IndexByte(line, '#'); i != -1 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		cand := extractFeedCandidate(line, format)
		norm := core.NormalizeDomain(cand)
		if norm == "" {
			continue
		}
		if _, ign := core.IgnoredHosts[norm]; ign || core.IsProtectedDomain(norm) {
			continue
		}
		out[norm] = struct{}{}
	}
	return out, nil
}

func extractFeedCandidate(line, format string) string {
	switch format {
	case "hosts":
		f := strings.Fields(line)
		if len(f) < 2 {
			return ""
		}
		return f[1]
	case "urlhaus":
		if strings.Contains(line, "://") {
			if u, err := url.Parse(line); err == nil {
				return u.Hostname()
			}
		}
		return line
	default:
		f := strings.Fields(line)
		if len(f) == 0 {
			return ""
		}
		return f[0]
	}
}

func verifyFeedSignature(item FeedSpec, body []byte) error {
	sum := sha256.Sum256(body)
	if item.SHA256Hex != "" && !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(item.SHA256Hex)) {
		return fmt.Errorf("sha256 mismatch on feed %s", item.Name)
	}
	if item.SigHex != "" || item.PubKeyHex != "" {
		pub, err1 := hex.DecodeString(strings.TrimSpace(item.PubKeyHex))
		sig, err2 := hex.DecodeString(strings.TrimSpace(item.SigHex))
		if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("invalid ed25519 manifest material on %s", item.Name)
		}
		payload := fmt.Sprintf("%s|%s|%s", item.Name, item.URL, hex.EncodeToString(sum[:]))
		if !ed25519.Verify(pub, []byte(payload), sig) {
			return fmt.Errorf("ed25519 manifest verification failed on %s", item.Name)
		}
	}
	return nil
}

// ThreatFeedManager maintains 4-tier domain block/allow filtering and safe atomic persistence.
type ThreatFeedManager struct {
	StateDir    string
	LookupFn    func(string) ([]netip.Addr, error)
	HTTPClient  *http.Client
	mu          sync.RWMutex
	feedBySrc   map[string]map[string]struct{}
	feedHashes  map[string]string
	allowSet    map[string]struct{}
	blockSet    map[string]struct{}
	colDomains  map[string]struct{}
	colIPs      map[string]struct{}
	lastRef     int64
	lastSuccess bool
	lastOK      []string
	lastFailed  []string
}

// NewThreatFeedManager initializes persistent local rules, collective rules, and seed domains.
func NewThreatFeedManager(stateDir string) *ThreatFeedManager {
	m := &ThreatFeedManager{
		StateDir:   stateDir,
		feedBySrc:  map[string]map[string]struct{}{"_seeds": {}},
		feedHashes: map[string]string{},
		allowSet:   map[string]struct{}{},
		blockSet:   map[string]struct{}{},
		colDomains: map[string]struct{}{},
		colIPs:     map[string]struct{}{},
	}
	for _, s := range SeedBlockedDomains {
		m.feedBySrc["_seeds"][s] = struct{}{}
	}
	m.loadPersisted()
	return m
}

func (m *ThreatFeedManager) loadPersisted() {
	if raw, err := os.ReadFile(filepath.Join(m.StateDir, "custom_rules.json")); err == nil {
		var rules struct {
			Allow []string `json:"allow"`
			Block []string `json:"block"`
		}
		if json.Unmarshal(raw, &rules) == nil {
			for _, d := range rules.Allow {
				if n := core.NormalizeDomain(d); n != "" {
					m.allowSet[n] = struct{}{}
				}
			}
			for _, d := range rules.Block {
				if n := core.NormalizeDomain(d); n != "" {
					m.blockSet[n] = struct{}{}
				}
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(m.StateDir, "blocklist.txt")); err == nil {
		if set, perr := ParseFeedLines(string(raw), "domains"); perr == nil {
			m.feedBySrc["cached"] = set
		}
	}
	if raw, err := os.ReadFile(filepath.Join(m.StateDir, "collective_blocklist.txt")); err == nil {
		if set, perr := ParseFeedLines(string(raw), "domains"); perr == nil {
			m.colDomains = set
		}
	}
	if raw, err := os.ReadFile(filepath.Join(m.StateDir, "feed_meta.json")); err == nil {
		var meta struct {
			Success     bool     `json:"success"`
			FeedsOK     []string `json:"feeds_ok"`
			FeedsFailed []string `json:"feeds_failed"`
			LastRefresh int64    `json:"last_refresh"`
		}
		if json.Unmarshal(raw, &meta) == nil {
			m.lastSuccess = meta.Success
			m.lastOK = meta.FeedsOK
			m.lastFailed = meta.FeedsFailed
			m.lastRef = meta.LastRefresh
		}
	}
}

func (m *ThreatFeedManager) saveCustomRulesLocked() error {
	allow := sortedKeys(m.allowSet)
	block := sortedKeys(m.blockSet)
	raw, err := json.MarshalIndent(map[string]any{"allow": allow, "block": block}, "", "  ")
	if err != nil {
		return err
	}
	return core.AtomicWriteFile(filepath.Join(m.StateDir, "custom_rules.json"), raw)
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// AddCustomAllow adds domain to the highest-priority allowlist.
func (m *ThreatFeedManager) AddCustomAllow(domain string) error {
	norm := core.NormalizeDomain(domain)
	if norm == "" {
		return fmt.Errorf("invalid domain: %s", domain)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowSet[norm] = struct{}{}
	delete(m.blockSet, norm)
	return m.saveCustomRulesLocked()
}

// AddCustomBlock adds domain to the manual blocklist unless protected.
func (m *ThreatFeedManager) AddCustomBlock(domain string) error {
	norm := core.NormalizeDomain(domain)
	if norm == "" || core.IsProtectedDomain(norm) {
		return fmt.Errorf("cannot block protected or invalid domain: %s", domain)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blockSet[norm] = struct{}{}
	delete(m.allowSet, norm)
	return m.saveCustomRulesLocked()
}

// RemoveCustomRule deletes domain from allow/block custom lists.
func (m *ThreatFeedManager) RemoveCustomRule(domain string) error {
	norm := core.NormalizeDomain(domain)
	if norm == "" {
		return fmt.Errorf("invalid domain: %s", domain)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.allowSet, norm)
	delete(m.blockSet, norm)
	return m.saveCustomRulesLocked()
}

// SetCollectiveState replaces active collective blocked domains and IPs atomically.
func (m *ThreatFeedManager) SetCollectiveState(domains, ips []string) {
	doms := map[string]struct{}{}
	for _, d := range domains {
		if n := core.NormalizeDomain(d); n != "" && !core.IsProtectedDomain(n) {
			doms[n] = struct{}{}
		}
	}
	badIPs := map[string]struct{}{}
	for _, ip := range ips {
		if c := core.CanonicalIPStr(ip); c != "" && c != "unknown" {
			if addr, _, ok := core.ParseIPLiteral(c, false); ok && !core.IsSSRFIP(addr, false) {
				badIPs[c] = struct{}{}
			}
		}
	}
	m.mu.Lock()
	m.colDomains = doms
	m.colIPs = badIPs
	m.mu.Unlock()
}

// CollectiveBlockedIPs returns a copy of active collectively flagged public IPs.
func (m *ThreatFeedManager) CollectiveBlockedIPs() map[string]struct{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]struct{}, len(m.colIPs))
	for k := range m.colIPs {
		out[k] = struct{}{}
	}
	return out
}

func matchesSetOrParent(dom string, set map[string]struct{}) bool {
	if _, ok := set[dom]; ok {
		return true
	}
	for i := 0; i < len(dom); i++ {
		if dom[i] == '.' {
			if _, ok := set[dom[i+1:]]; ok {
				return true
			}
		}
	}
	return false
}

// IsBlocked evaluates domain against 4-tier priority: Allow -> Manual Block -> Collective -> Feeds.
func (m *ThreatFeedManager) IsBlocked(domain string) (bool, string) {
	norm := core.NormalizeDomain(domain)
	if norm == "" {
		return false, ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if matchesSetOrParent(norm, m.allowSet) {
		return false, "allowlisted"
	}
	if matchesSetOrParent(norm, m.blockSet) {
		return true, "custom_blocklist"
	}
	if matchesSetOrParent(norm, m.colDomains) {
		return true, "collective_blocklist"
	}
	for src, set := range m.feedBySrc {
		if matchesSetOrParent(norm, set) {
			return true, "feed:" + src
		}
	}
	return false, ""
}

// IsAllowed explicitly checks whether domain is on the local allowlist.
func (m *ThreatFeedManager) IsAllowed(domain string) bool {
	norm := core.NormalizeDomain(domain)
	if norm == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return matchesSetOrParent(norm, m.allowSet)
}

func (m *ThreatFeedManager) pinnedDownloadClient(pinned []netip.Addr) *http.Client {
	if m.HTTPClient != nil {
		return m.HTTPClient
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			for _, ip := range pinned {
				if conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); derr == nil {
					return conn, nil
				}
			}
			return nil, fmt.Errorf("failed dialing validated feed IPs")
		},
	}
	return &http.Client{
		Timeout:   6 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			if _, reason := ValidateFeedURL(req.URL.String(), m.LookupFn); reason != "" {
				return fmt.Errorf("%s", reason)
			}
			return nil
		},
	}
}

// RefreshSummary reports per-feed refresh success/failure while keeping stale cache intact on errors.
type RefreshSummary struct {
	Success      bool           `json:"success"`
	TotalDomains int            `json:"total_domains"`
	FeedCounts   map[string]int `json:"feed_counts"`
	FeedsOK      []string       `json:"feeds_ok"`
	FeedsFailed  []string       `json:"feeds_failed"`
	LastRefresh  int64          `json:"last_refresh"`
}

// Refresh fetches feeds with SSRF IP-pinning + bounds, preserving cached domains for failed feeds.
func (m *ThreatFeedManager) Refresh(ctx context.Context, feeds []FeedSpec) RefreshSummary {
	if len(feeds) == 0 {
		feeds = DefaultFeeds()
	}
	var okFeeds, failFeeds []string
	for _, spec := range feeds {
		if m.refreshSingleFeed(ctx, spec) {
			okFeeds = append(okFeeds, spec.Name)
		} else {
			failFeeds = append(failFeeds, spec.Name)
		}
	}
	m.commitRefreshState(okFeeds, failFeeds)
	return m.Stats()
}

func (m *ThreatFeedManager) refreshSingleFeed(ctx context.Context, spec FeedSpec) bool {
	pinned, reason := ValidateFeedURL(spec.URL, m.LookupFn)
	if reason != "" {
		return false
	}
	body, err := m.downloadOneFeed(ctx, spec, pinned)
	if err != nil {
		return false
	}
	if err := verifyFeedSignature(spec, body); err != nil {
		return false
	}
	parsed, err := ParseFeedLines(string(body), spec.Format)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(body)
	m.mu.Lock()
	m.feedBySrc[spec.Name] = parsed
	m.feedHashes[spec.Name] = hex.EncodeToString(sum[:])
	m.mu.Unlock()
	return true
}

func (m *ThreatFeedManager) commitRefreshState(okFeeds, failFeeds []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastOK = append([]string(nil), okFeeds...)
	m.lastFailed = append([]string(nil), failFeeds...)
	m.lastSuccess = len(failFeeds) == 0 && len(okFeeds) > 0
	if m.lastSuccess {
		delete(m.feedBySrc, "cached")
	}
	if len(okFeeds) > 0 {
		m.lastRef = time.Now().Unix()
		merged := map[string]struct{}{}
		for name, set := range m.feedBySrc {
			if name != "_seeds" {
				for d := range set {
					merged[d] = struct{}{}
				}
			}
		}
		_ = core.AtomicWriteFile(filepath.Join(m.StateDir, "blocklist.txt"), []byte(strings.Join(sortedKeys(merged), "\n")))
	}
	metaRaw, _ := json.MarshalIndent(map[string]any{
		"success":      m.lastSuccess,
		"feeds_ok":     nonNilStrs(m.lastOK),
		"feeds_failed": nonNilStrs(m.lastFailed),
		"last_refresh": m.lastRef,
	}, "", "  ")
	_ = core.AtomicWriteFile(filepath.Join(m.StateDir, "feed_meta.json"), metaRaw)
}

func nonNilStrs(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return append([]string(nil), in...)
}

func (m *ThreatFeedManager) downloadOneFeed(ctx context.Context, spec FeedSpec, pinned []netip.Addr) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.pinnedDownloadClient(pinned).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytesPerFeed+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBytesPerFeed {
		return nil, fmt.Errorf("feed exceeds max bytes")
	}
	return body, nil
}

// Stats returns deduplicated domain counts, allow/block rule sizes, and feed metadata.
func (m *ThreatFeedManager) Stats() RefreshSummary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	union := map[string]struct{}{}
	counts := map[string]int{}
	for name, set := range m.feedBySrc {
		counts[name] = len(set)
		for d := range set {
			union[d] = struct{}{}
		}
	}
	delete(counts, "_seeds")
	return RefreshSummary{
		Success:      m.lastSuccess,
		TotalDomains: len(union),
		FeedCounts:   counts,
		FeedsOK:      nonNilStrs(m.lastOK),
		FeedsFailed:  nonNilStrs(m.lastFailed),
		LastRefresh:  m.lastRef,
	}
}
