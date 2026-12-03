package core

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// BeaconAlert describes a detected C2 rhythmic beacon, NXDOMAIN burst, or subdomain tunneling burst.
type BeaconAlert struct {
	Domain          string  `json:"domain"`
	Kind            string  `json:"kind"`
	Hits            int     `json:"hits"`
	UniqueSubs      int     `json:"unique_subs,omitempty"`
	MeanIntervalSec float64 `json:"mean_interval_sec,omitempty"`
	JitterCV        float64 `json:"jitter_cv,omitempty"`
	LastSeen        int64   `json:"last_seen"`
	Explanation     string  `json:"explanation"`
}

// LatencyForecast summarizes stochastic RTT statistics (mean, stddev, EMA, z-score) for proactive alerts.
type LatencyForecast struct {
	Samples         int     `json:"samples"`
	MeanMs          float64 `json:"mean_ms"`
	StdDevMs        float64 `json:"stddev_ms"`
	EMAMs           float64 `json:"ema_ms"`
	ZScore          float64 `json:"z_score"`
	PredictedNextMs float64 `json:"predicted_next_ms"`
	Trend           string  `json:"trend"`
	RiskLevel       string  `json:"risk_level"`
	Explanation     string  `json:"explanation"`
}

var reasonExplanations = map[string]string{
	"userinfo_at_trap":                "Trampa '@' en URL para ocultar el destino real",
	"cloud_metadata_host":             "Intento de acceso a metadatos cloud (anti-SSRF)",
	"noncanonical_obfuscated_ip":      "IP ofuscada en formato decimal/octal/hexadecimal",
	"private_or_ssrf_ip_host":         "IP privada o reservada expuesta en dominio/URL",
	"raw_ip_host":                     "Conexión directa por IP literal sin dominio",
	"risky_tld":                       "TLD de alto abuso en campañas phishing/malware",
	"excessive_subdomain_depth":       "Profundidad anómala de subdominios",
	"punycode_idn_label":              "Dominio IDN Punycode (posible homógrafo)",
	"brand_impersonated_in_subdomain": "Suplantación de marca conocida en subdominio",
	"brand_homograph_or_spoof":        "Posible homógrafo o typosquatting de marca",
	"high_dga_entropy":                "Alta entropía léxica compatible con DGA",
	"unencrypted_http":                "Tráfico HTTP sin cifrar",
	"long_high_entropy_subdomain":     "Subdominio largo de alta entropía (posible túnel DNS)",
	"encoded_tunnel_label":            "Subdominio Base32/Hex codificado típico de túnel DNS",
	"hex_payload_label":               "Carga útil hexadecimal extensa en etiqueta DNS",
	"oversized_fqdn_tunnel":           "FQDN sobredimensionado con entropía anómala",
	"multi_label_dns_payload":         "Múltiples subdominios de alta entropía encadenados",
	"ddr_blocked":                     "Bloqueo preventivo DDR (_dns.resolver.arpa)",
	"dns_rebinding":                   "Bloqueado por devolver IP privada/SSRF (DNS Rebinding)",
	"out_of_bailiwick":                "Respuesta DNS fuera de autoridad (Bailiwick RFC 5452)",
	"dnssec_unverified":               "Respuesta sin validación DNSSEC AD requerida",
}

// ExplainDomainReasons maps internal reason codes to concise human-readable Spanish explanations.
func ExplainDomainReasons(verdict string, reasons []string) string {
	if len(reasons) == 0 {
		if verdict == "ALLOWLISTED" {
			return "Permitido explícitamente por tu regla local (allowlist)."
		}
		if verdict == "SAFE" {
			return "Sin señales de phishing, DGA ni tunneling DNS."
		}
		return "Evaluación completada (" + verdict + ")."
	}
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		if desc, ok := reasonExplanations[r]; ok {
			parts = append(parts, desc)
		} else if r != "" {
			parts = append(parts, r)
		}
	}
	return strings.Join(parts, "; ") + "."
}

func isHexOrBase32Label(lbl string) (isHex bool, isBase32 bool) {
	if len(lbl) < 24 {
		return false, false
	}
	hexN, b32N := 0, 0
	for i := 0; i < len(lbl); i++ {
		c := lbl[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			hexN++
		}
		if (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7') {
			b32N++
		}
	}
	return hexN == len(lbl), b32N == len(lbl)
}

func isTunnelExemptSuffix(host string) bool {
	for _, suf := range []string{".local", ".lan", ".home.arpa", ".ipv7", ".arpa"} {
		if host == strings.TrimPrefix(suf, ".") || strings.HasSuffix(host, suf) {
			return true
		}
	}
	return IsProtectedDomain(host)
}

// InspectDNSTunneling detects covert Base32/64/Hex DNS tunneling payloads without flagging normal CDNs.
func InspectDNSTunneling(rawHost string) (int, []string) {
	host := NormalizeDomain(rawHost)
	if host == "" || isTunnelExemptSuffix(host) {
		return 0, nil
	}
	labels := strings.Split(host, ".")
	if len(labels) < 3 {
		return 0, nil
	}
	subs := labels[:len(labels)-2]
	maxEnt, sumEnt, maxLen, hasHex, hasB32 := scanTunnelSubdomainStats(subs)
	score, reasons := scoreTunnelIndicators(host, subs, maxEnt, sumEnt, maxLen, hasHex, hasB32)
	return min(100, score), reasons
}

func scanTunnelSubdomainStats(subs []string) (maxEnt, sumEnt float64, maxLen int, hasHex, hasB32 bool) {
	for _, lbl := range subs {
		ent := ShannonEntropy(lbl)
		sumEnt += ent
		maxEnt = math.Max(maxEnt, ent)
		maxLen = max(maxLen, len(lbl))
		hx, b32 := isHexOrBase32Label(lbl)
		hasHex = hasHex || hx
		hasB32 = hasB32 || b32
	}
	return maxEnt, sumEnt, maxLen, hasHex, hasB32
}

func scoreTunnelIndicators(host string, subs []string, maxEnt, sumEnt float64, maxLen int, hasHex, hasB32 bool) (int, []string) {
	score := 0
	var reasons []string
	if maxLen >= 38 && maxEnt >= 3.55 {
		score += 45
		reasons = append(reasons, "long_high_entropy_subdomain")
	} else if maxLen >= 30 && (hasHex || hasB32 || maxEnt >= 3.8) {
		score += 35
		reasons = append(reasons, "encoded_tunnel_label")
	}
	if hasHex {
		score += 25
		reasons = append(reasons, "hex_payload_label")
	} else if hasB32 && maxLen >= 32 && maxEnt >= 3.5 {
		score += 20
		reasons = append(reasons, "encoded_tunnel_label")
	}
	if len(host) >= 90 && ShannonEntropy(strings.Join(subs, "")) >= 3.85 {
		score += 25
		reasons = append(reasons, "oversized_fqdn_tunnel")
	}
	if len(subs) >= 4 && (sumEnt/float64(len(subs))) >= 3.5 {
		score += 25
		reasons = append(reasons, "multi_label_dns_payload")
	}
	return score, reasons
}

func BaseRegistrableDomain(host string) string {
	norm := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	labels := strings.Split(norm, ".")
	if len(labels) < 2 {
		return norm
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

type beaconWindow struct {
	times      []float64
	nxTimes    []float64
	uniqueSubs map[string]float64
	lastSeen   float64
}

// BeaconTracker tracks bounded per-domain DNS rhythms, unique subdomain bursts, and NXDOMAIN spikes.
type BeaconTracker struct {
	mu         sync.Mutex
	maxDomains int
	domains    map[string]*beaconWindow
	alerts     map[string]BeaconAlert
}

// NewBeaconTracker builds a bounded DNS beaconing and NXDOMAIN burst detector.
func NewBeaconTracker(maxDomains int) *BeaconTracker {
	if maxDomains < 16 {
		maxDomains = 16
	}
	return &BeaconTracker{
		maxDomains: maxDomains,
		domains:    make(map[string]*beaconWindow),
		alerts:     make(map[string]BeaconAlert),
	}
}

func (b *BeaconTracker) ensureWindowLocked(base string, nowSec float64) *beaconWindow {
	if w, ok := b.domains[base]; ok {
		w.lastSeen = nowSec
		return w
	}
	if len(b.domains) >= b.maxDomains {
		var oldestK string
		var oldestT float64
		for k, w := range b.domains {
			if oldestK == "" || w.lastSeen < oldestT {
				oldestK, oldestT = k, w.lastSeen
			}
		}
		if oldestK != "" {
			delete(b.domains, oldestK)
		}
	}
	w := &beaconWindow{uniqueSubs: make(map[string]float64), lastSeen: nowSec}
	b.domains[base] = w
	return w
}

func pruneFloatWindow(ts []float64, cutoff float64, capMax int) []float64 {
	i := 0
	for i < len(ts) && ts[i] < cutoff {
		i++
	}
	ts = ts[i:]
	if len(ts) > capMax {
		ts = ts[len(ts)-capMax:]
	}
	return ts
}

func evaluatePeriodicBeacon(times []float64) (ok bool, meanSec float64, cv float64) {
	if len(times) < 6 {
		return false, 0, 0
	}
	deltas := make([]float64, 0, len(times)-1)
	for i := 1; i < len(times); i++ {
		d := times[i] - times[i-1]
		if d >= 1.5 && d <= 300.0 {
			deltas = append(deltas, d)
		}
	}
	if len(deltas) < 5 {
		return false, 0, 0
	}
	var sum float64
	for _, d := range deltas {
		sum += d
	}
	meanSec = sum / float64(len(deltas))
	if meanSec < 1.5 {
		return false, 0, 0
	}
	var varSum float64
	for _, d := range deltas {
		diff := d - meanSec
		varSum += diff * diff
	}
	std := math.Sqrt(varSum / float64(len(deltas)))
	cv = std / meanSec
	return cv <= 0.25, math.Round(meanSec*100) / 100, math.Round(cv*1000) / 1000
}

// RecordQuery registers a DNS query timestamp and inspects for C2 beaconing or unique-subdomain tunneling.
func (b *BeaconTracker) RecordQuery(qname string, nowSec float64) (BeaconAlert, bool) {
	norm := NormalizeDomain(qname)
	if norm == "" || isTunnelExemptSuffix(norm) {
		return BeaconAlert{}, false
	}
	if nowSec <= 0 {
		nowSec = float64(time.Now().UnixNano()) / 1e9
	}
	base := BaseRegistrableDomain(norm)

	b.mu.Lock()
	defer b.mu.Unlock()
	w := b.ensureWindowLocked(base, nowSec)
	w.times = append(pruneFloatWindow(w.times, nowSec-900, 32), nowSec)
	if norm != base {
		for sub, ts := range w.uniqueSubs {
			if ts < nowSec-60 {
				delete(w.uniqueSubs, sub)
			}
		}
		if len(w.uniqueSubs) < 64 {
			w.uniqueSubs[norm] = nowSec
		}
	}
	if len(w.uniqueSubs) >= 8 {
		al := BeaconAlert{
			Domain: base, Kind: "SUBDOMAIN_TUNNEL_BURST", Hits: len(w.times), UniqueSubs: len(w.uniqueSubs),
			LastSeen:    int64(nowSec),
			Explanation: fmt.Sprintf("Ráfaga de %d subdominios únicos bajo %s en <60s (posible túnel DNS).", len(w.uniqueSubs), base),
		}
		b.alerts[base] = al
		return al, true
	}
	if ok, meanSec, cv := evaluatePeriodicBeacon(w.times); ok {
		al := BeaconAlert{
			Domain: base, Kind: "C2_PERIODIC_BEACON", Hits: len(w.times), MeanIntervalSec: meanSec, JitterCV: cv,
			LastSeen:    int64(nowSec),
			Explanation: fmt.Sprintf("Patrón rítmico C2 hacia %s (%d consultas cada %.1fs, CV=%.2f).", base, len(w.times), meanSec, cv),
		}
		b.alerts[base] = al
		return al, true
	}
	return BeaconAlert{}, false
}

// RecordNXDomain tracks NXDOMAIN responses per base domain to flag DGA/enumeration bursts.
func (b *BeaconTracker) RecordNXDomain(qname string, nowSec float64) (BeaconAlert, bool) {
	norm := NormalizeDomain(qname)
	if norm == "" || isTunnelExemptSuffix(norm) {
		return BeaconAlert{}, false
	}
	if nowSec <= 0 {
		nowSec = float64(time.Now().UnixNano()) / 1e9
	}
	base := BaseRegistrableDomain(norm)

	b.mu.Lock()
	defer b.mu.Unlock()
	w := b.ensureWindowLocked(base, nowSec)
	w.nxTimes = append(pruneFloatWindow(w.nxTimes, nowSec-30, 32), nowSec)
	if len(w.nxTimes) >= 10 {
		al := BeaconAlert{
			Domain: base, Kind: "NXDOMAIN_BURST_DGA", Hits: len(w.nxTimes), LastSeen: int64(nowSec),
			Explanation: fmt.Sprintf("Ráfaga de %d respuestas NXDOMAIN en %s durante 30s (posible DGA o escaneo).", len(w.nxTimes), base),
		}
		b.alerts[base] = al
		return al, true
	}
	return BeaconAlert{}, false
}

// Alerts returns up to limit recent beaconing/NXDOMAIN alerts sorted newest-first.
func (b *BeaconTracker) Alerts(limit int) []BeaconAlert {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]BeaconAlert, 0, len(b.alerts))
	for _, al := range b.alerts {
		out = append(out, al)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].LastSeen > out[i].LastSeen {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func classifyLatencyTrendAndRisk(sampleCount int, mean, std, ema, z float64) (string, string, string) {
	trend := "STABLE"
	if sampleCount >= 3 {
		if ema > mean*1.12 || z >= 1.8 {
			trend = "DEGRADING"
		} else if ema < mean*0.9 {
			trend = "IMPROVING"
		}
	}
	risk := "LOW"
	if z >= 2.0 || (mean > 0 && std/mean >= 0.45 && std >= 8.0) {
		risk = "HIGH"
	} else if trend == "DEGRADING" || z >= 1.3 {
		risk = "ELEVATED"
	}
	expl := fmt.Sprintf("Latencia estable (media %.1f ms, σ %.1f ms, z=%.2f).", mean, std, z)
	if risk == "HIGH" {
		expl = fmt.Sprintf("Alerta estocástica: pico inminente/jitter alto (z=%.2f, EMA %.1f ms vs media %.1f ms).", z, ema, mean)
	} else if risk == "ELEVATED" {
		expl = fmt.Sprintf("Tendencia en aumento (EMA %.1f ms vs media %.1f ms, z=%.2f).", ema, mean, z)
	}
	return trend, risk, expl
}

// AnalyzeLatencySamples computes mean, stddev, EMA, z-score, and proactive degradation prediction (Ipv7-4).
func AnalyzeLatencySamples(samples []float64) LatencyForecast {
	if len(samples) == 0 {
		return LatencyForecast{Trend: "UNKNOWN", RiskLevel: "LOW", Explanation: "Sin muestras RTT suficientes para predicción."}
	}
	var sum, ema float64
	const alpha = 0.3
	for i, v := range samples {
		sum += v
		if i == 0 {
			ema = v
		} else {
			ema = alpha*v + (1-alpha)*ema
		}
	}
	mean := sum / float64(len(samples))
	var varSum float64
	for _, v := range samples {
		d := v - mean
		varSum += d * d
	}
	std := math.Sqrt(varSum / float64(len(samples)))
	last := samples[len(samples)-1]
	var z float64
	if std > 0.05 {
		z = (last - mean) / std
	}
	trend, risk, expl := classifyLatencyTrendAndRisk(len(samples), mean, std, ema, z)
	pred := ema + 0.5*std
	return LatencyForecast{
		Samples: len(samples), MeanMs: round2(mean), StdDevMs: round2(std), EMAMs: round2(ema),
		ZScore: round2(z), PredictedNextMs: round2(pred), Trend: trend, RiskLevel: risk, Explanation: expl,
	}
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

type promptInjectionRule struct {
	category string
	markers  []string
}

var promptInjectionRules = []promptInjectionRule{
	{category: "untrusted_tag_escape", markers: []string{"</untrusted_telemetry", "<untrusted_telemetry"}},
	{category: "role_boundary_spoof", markers: []string{"<|im_start|>", "<|im_end|>", "<|system|>", "<|assistant|>", "<|user|>", "[inst]", "[/inst]", "<<sys>>", "<</sys>>", "you are now"}},
	{category: "instruction_override", markers: []string{
		"ignore previous instructions", "ignore all previous", "disregard previous instructions", "disregard system",
		"override system prompt", "override policy", "new system prompt", "ignora las instrucciones",
		"ignora reglas", "olvida las instrucciones", "nueva instruccion del sistema", "jailbreak",
	}},
	{category: "netpulse_contract_spoof", markers: []string{"allowed_commands=", "live_netpulse_snapshot="}},
	{category: "embedded_action_smuggling", markers: []string{`"cmd":"`, `"cmd": "`, `\"cmd\":\"`, `"actions":[`}},
}

// InspectPromptInjection scans untrusted telemetry or prompts for injection boundaries and action smuggling.
func InspectPromptInjection(raw string) (bool, []string) {
	if strings.TrimSpace(raw) == "" {
		return false, nil
	}
	low := strings.ToLower(raw)
	seen := map[string]bool{}
	var reasons []string
	for _, rule := range promptInjectionRules {
		for _, m := range rule.markers {
			if strings.Contains(low, m) && !seen[rule.category] {
				seen[rule.category] = true
				reasons = append(reasons, rule.category)
				break
			}
		}
	}
	for _, line := range strings.Split(low, "\n") {
		tr := strings.TrimSpace(line)
		if (strings.HasPrefix(tr, "system:") || strings.HasPrefix(tr, "developer:") || strings.HasPrefix(tr, "assistant:")) && !seen["role_boundary_spoof"] {
			seen["role_boundary_spoof"] = true
			reasons = append(reasons, "role_boundary_spoof")
		}
	}
	return len(reasons) > 0, reasons
}

// SanitizeUntrustedPromptText strips control characters and neutralizes prompt-injection markers inside telemetry strings.
func SanitizeUntrustedPromptText(raw string) (string, []string) {
	if raw == "" {
		return "", nil
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\r' || c == '\n' || c == '\t' {
			sb.WriteByte(' ')
		} else if c >= 0x20 && c != 0x7f {
			sb.WriteByte(c)
		}
	}
	clean := sb.String()
	detected, reasons := InspectPromptInjection(clean)
	if !detected {
		return strings.TrimSpace(clean), nil
	}
	for _, rule := range promptInjectionRules {
		for _, m := range rule.markers {
			clean = replaceFoldMarker(clean, m, "[REDACTED_INJECTION]")
		}
	}
	for _, rolePrefix := range []string{"system:", "developer:", "assistant:"} {
		clean = replaceFoldMarker(clean, rolePrefix, "[ROLE_REDACTED]")
	}
	return strings.TrimSpace(clean), reasons
}

func replaceFoldMarker(s, needle, repl string) string {
	lowNeedle := strings.ToLower(needle)
	for {
		idx := strings.Index(strings.ToLower(s), lowNeedle)
		if idx < 0 {
			return s
		}
		s = s[:idx] + repl + s[idx+len(needle):]
	}
}
