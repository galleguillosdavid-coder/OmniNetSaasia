package core

import (
	"math"
	"strings"
)

// TelemetrySnapshot holds physical & OS measurements used for deterministic causal attribution.
type TelemetrySnapshot struct {
	IdlePingMs        float64
	LoadedPingMs      float64
	JitterMs          float64
	PacketLossPct     float64
	DNSLatencyMs      float64
	DOHLossOrSlow     bool
	QUICReachable     bool
	PathMTUBytes      int
	WiFiConnected     bool
	WiFiSignalPct     int
	WiFiBand          string
	WiFiWeak          bool
	SuspiciousTempPID int
	WildcardListeners int
	ARPAnomalies      int
}

// CausalDiagnosis identifies the real primary bottleneck and actionable remediation.
type CausalDiagnosis struct {
	PrimaryCause   string   `json:"primary_cause"`
	HealthScore    int      `json:"health_score"`
	BufferbloatGrd string   `json:"bufferbloat_grade"`
	DeltaMs        float64  `json:"bufferbloat_delta_ms"`
	Summary        string   `json:"summary"`
	Actions        []string `json:"actions"`
}

// ClampInt bounds v into [min, max], returning fallback when invalid.
func ClampInt(v, fallback, minVal, maxVal int) int {
	if v < minVal || v > maxVal {
		if fallback < minVal {
			return minVal
		}
		if fallback > maxVal {
			return maxVal
		}
		return fallback
	}
	return v
}

// ComputeRFC3550Jitter calculates smoothed interarrival jitter from sequential RTT samples in ms.
func ComputeRFC3550Jitter(rtts []float64) float64 {
	if len(rtts) < 2 {
		return 0
	}
	var jitter float64
	for i := 1; i < len(rtts); i++ {
		diff := math.Abs(rtts[i] - rtts[i-1])
		jitter += (diff - jitter) / 16.0
	}
	return math.Round(jitter*100) / 100
}

// GradeBufferbloat classifies added latency under saturation load from A+ to F.
func GradeBufferbloat(idleMs, loadedMs float64) (string, float64) {
	delta := math.Max(0, loadedMs-idleMs)
	delta = math.Round(delta*100) / 100
	switch {
	case delta <= 5:
		return "A+", delta
	case delta <= 15:
		return "A", delta
	case delta <= 30:
		return "B", delta
	case delta <= 60:
		return "C", delta
	case delta <= 150:
		return "D", delta
	default:
		return "F", delta
	}
}

type causeRule struct {
	when    func(s TelemetrySnapshot, delta float64) bool
	cause   string
	penalty int
	summary string
	action  string
}

var causalRules = []causeRule{
	{
		when:    func(s TelemetrySnapshot, _ float64) bool { return s.ARPAnomalies > 0 },
		cause:   "LAN_ARP_ANOMALY",
		penalty: 35,
		summary: "Conflicto o suplantacion ARP detectada en la red local (posible MitM o router duplicado).",
		action:  "Verifica la tabla ARP y el gateway antes de operar credenciales.",
	},
	{
		when:    func(s TelemetrySnapshot, _ float64) bool { return s.PacketLossPct >= 2.0 },
		cause:   "PACKET_LOSS",
		penalty: 35,
		summary: "Perdida real de paquetes hacia internet (>2%), degrada llamadas, juegos y TLS.",
		action:  "Comprueba interferencia Wi-Fi, cableado o microcortes de tu ISP.",
	},
	{
		when:    func(s TelemetrySnapshot, _ float64) bool { return s.SuspiciousTempPID > 0 },
		cause:   "LOCAL_EGRESS_ANOMALY",
		penalty: 30,
		summary: "Procesos ejecutandose desde carpetas temporales mantienen sockets externos activos.",
		action:  "Inspecciona los procesos salientes en Guardián de Egreso y bloquea IPs no confiables.",
	},
	{
		when:    func(s TelemetrySnapshot, delta float64) bool { return delta > 30 },
		cause:   "ROUTER_BUFFERBLOAT",
		penalty: 25,
		summary: "Bufferbloat en el router/ISP: la latencia sube bajo carga (>30 ms extra).",
		action:  "Activa SQM (CAKE/FQ-CoDel) en el router y aplica QoS/ECN-L4S local en Windows.",
	},
	{
		when:    func(s TelemetrySnapshot, _ float64) bool { return s.WiFiConnected && (s.WiFiWeak || s.WiFiSignalPct > 0 && s.WiFiSignalPct < 55) },
		cause:   "WIFI_WEAK_OR_CONGESTED",
		penalty: 20,
		summary: "Senal Wi-Fi debil (<55%) o cifrado inseguro impacta latencia y seguridad.",
		action:  "Pasa a banda 5/6 GHz o cable, y verifica cifrado WPA2/WPA3.",
	},
	{
		when:    func(s TelemetrySnapshot, _ float64) bool { return s.DNSLatencyMs > 60 || s.DOHLossOrSlow },
		cause:   "DNS_SLOW",
		penalty: 15,
		summary: "Resolucion DNS lenta (>60 ms), retrasa la apertura inicial de cada web/app.",
		action:  "Activa DNS Guard local con cache + DoH/DoT hacia Cloudflare/Quad9.",
	},
	{
		when:    func(s TelemetrySnapshot, _ float64) bool { return !s.QUICReachable },
		cause:   "QUIC_UDP443_BLOCKED",
		penalty: 10,
		summary: "Trafico UDP/443 (HTTP/3 QUIC / DoQ) bloqueado o filtrado en la ruta actual.",
		action:  "Mantiene fallback DoH/Strict-DoT TLS 1.3 para evitar bloqueos silenciosos.",
	},
	{
		when:    func(s TelemetrySnapshot, _ float64) bool { return s.PathMTUBytes > 0 && s.PathMTUBytes < 1400 },
		cause:   "MTU_CONSTRAINED",
		penalty: 10,
		summary: "Path MTU por debajo de 1400 bytes, riesgo de fragmentacion o caidas TLS.",
		action:  "Habilita Path MTU / PLPMTUD y ajusta MTU de interfaz de forma reversible.",
	},
}

// DiagnoseCausalBottleneck ranks real network symptoms deterministically without snake-oil claims.
func DiagnoseCausalBottleneck(s TelemetrySnapshot) CausalDiagnosis {
	grade, delta := GradeBufferbloat(s.IdlePingMs, s.LoadedPingMs)
	score := 100
	var primary, summary string
	var actions []string
	for _, r := range causalRules {
		if r.when(s, delta) {
			if primary == "" {
				primary = r.cause
				summary = r.summary
			}
			score -= r.penalty
			actions = append(actions, r.action)
		}
	}
	if score < 0 {
		score = 0
	}
	if primary == "" {
		primary = "HEALTHY"
		summary = "Red saludable: latencia estable, cero perdida y sin bufferbloat relevante."
		actions = []string{"Mantener DNS Guard cifrado y vigilancia pasiva Zero NetLoss."}
	}
	return CausalDiagnosis{
		PrimaryCause:   primary,
		HealthScore:    score,
		BufferbloatGrd: grade,
		DeltaMs:        delta,
		Summary:        summary,
		Actions:        actions,
	}
}

var wifiGenTable = []struct{ prefix, gen string }{
	{"802.11bn", "Wi-Fi 8"},
	{"802.11be", "Wi-Fi 7"},
	{"802.11ax", "Wi-Fi 6"},
	{"802.11ac", "Wi-Fi 5"},
	{"802.11n", "Wi-Fi 4"},
	{"802.11a", "Legacy Wi-Fi"},
	{"802.11g", "Legacy Wi-Fi"},
	{"802.11b", "Legacy Wi-Fi"},
}

// ClassifyWiFiGen maps Windows netsh radio type + frequency band strings cleanly.
func ClassifyWiFiGen(radio, band string) string {
	rLow, bLow := strings.ToLower(radio), strings.ToLower(band)
	for _, row := range wifiGenTable {
		if strings.Contains(rLow, row.prefix) {
			if row.prefix == "802.11ax" && strings.Contains(bLow, "6 ghz") {
				return "Wi-Fi 6E"
			}
			return row.gen
		}
	}
	return strings.TrimSpace(radio)
}

// EvaluateWiFiSecurity scores Wi-Fi authentication/cipher posture without OS dependencies.
func EvaluateWiFiSecurity(connected bool, auth, cipher string) (bool, string, string) {
	if !connected {
		return false, "DISCONNECTED", ""
	}
	a, c := strings.ToLower(strings.TrimSpace(auth)), strings.ToLower(strings.TrimSpace(cipher))
	switch {
	case a == "open" || a == "abierta" || a == "abierto":
		return true, "WEAK", "Open Wi-Fi network without authentication."
	case c == "none" || c == "ninguno" || c == "ninguna":
		return true, "WEAK", "Unencrypted Wi-Fi cipher."
	case strings.Contains(a, "wep") || strings.Contains(c, "wep"):
		return true, "WEAK", "Deprecated WEP security."
	case strings.Contains(c, "tkip"):
		return true, "WEAK", "Deprecated TKIP cipher."
	case strings.Contains(a, "wpa") && !strings.Contains(a, "wpa2") && !strings.Contains(a, "wpa3"):
		return true, "WEAK", "Legacy WPA1 authentication."
	case strings.Contains(a, "wpa3") || strings.Contains(c, "gcmp"):
		return false, "STRONG_WPA3", ""
	case strings.Contains(a, "wpa2") && strings.Contains(c, "ccmp"):
		return false, "GOOD_WPA2", ""
	default:
		return false, "STANDARD", ""
	}
}
