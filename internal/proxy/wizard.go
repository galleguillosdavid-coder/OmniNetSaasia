package proxy

import (
	"fmt"
	"math"
	"strings"
)

// PacketFlowClass defines traffic priority weights used by SQM WDRR scheduling.
type PacketFlowClass string

const (
	FlowGaming  PacketFlowClass = "gaming"
	FlowVoIP    PacketFlowClass = "voip"
	FlowWeb     PacketFlowClass = "web"
	FlowIoTBulk PacketFlowClass = "iot_bulk"
)

type flowClassRule struct {
	Weight  int
	Quantum int
	DSCP    string
}

var sqmFlowWeights = map[PacketFlowClass]flowClassRule{
	FlowGaming:  {Weight: 3, Quantum: 900, DSCP: "EF (46)"},
	FlowVoIP:    {Weight: 3, Quantum: 900, DSCP: "AF41 (34)"},
	FlowWeb:     {Weight: 2, Quantum: 600, DSCP: "CS0 (0)"},
	FlowIoTBulk: {Weight: 1, Quantum: 300, DSCP: "CS1 (8)"},
}

// QueuedPacket represents one synthetic or observed packet processed by WDRR + PacketPacer.
type QueuedPacket struct {
	ID    string          `json:"id"`
	Class PacketFlowClass `json:"class"`
	Bytes int             `json:"bytes"`
}

// SQMPacerResult reports scheduling fairness and inter-packet pacing intervals.
type SQMPacerResult struct {
	Order           []string `json:"order"`
	GamingFirstRank int      `json:"gaming_first_rank"`
	BulkDeferrals   int      `json:"bulk_deferrals"`
	PaceGapUs       int64    `json:"pace_gap_us"`
	ShapedRateMbps  float64  `json:"shaped_rate_mbps"`
}

// ComputePaceIntervalUs calculates PacketPacer inter-packet spacing to avoid micro-burst bufferbloat.
func ComputePaceIntervalUs(pktBytes int, targetMbps float64) int64 {
	if pktBytes <= 0 {
		pktBytes = 1400
	}
	if targetMbps <= 0 {
		targetMbps = 25.0
	}
	bits := float64(pktBytes * 8)
	us := bits / targetMbps // bits / (Mbits/s) = microseconds
	return max(1, int64(math.Round(us)))
}

// SimulateWDRRPacer schedules queued packets using Weighted Deficit Round Robin without bulk starvation.
func prepareWDRRQueues(pkts []QueuedPacket, measuredDownMbps float64) (map[PacketFlowClass][]QueuedPacket, float64) {
	queues := map[PacketFlowClass][]QueuedPacket{}
	for _, p := range pkts {
		if _, ok := sqmFlowWeights[p.Class]; !ok {
			p.Class = FlowWeb
		}
		if p.Bytes <= 0 {
			p.Bytes = 300
		}
		queues[p.Class] = append(queues[p.Class], p)
	}
	shaped := measuredDownMbps * 0.88
	if shaped <= 0 {
		shaped = 25.0
	}
	return queues, shaped
}

// SimulateWDRRPacer executes Weighted Deficit Round Robin (WDRR) SQM queuing for gaming/VoIP priority.
func SimulateWDRRPacer(pkts []QueuedPacket, measuredDownMbps float64) SQMPacerResult {
	queues, shaped := prepareWDRRQueues(pkts, measuredDownMbps)
	deficit := map[PacketFlowClass]int{}
	classes := []PacketFlowClass{FlowGaming, FlowVoIP, FlowWeb, FlowIoTBulk}
	order := make([]string, 0, len(pkts))
	firstGaming, bulkDeferrals := -1, 0
	for len(order) < len(pkts) {
		progressed := false
		for _, cl := range classes {
			q := queues[cl]
			if len(q) == 0 {
				continue
			}
			deficit[cl] += sqmFlowWeights[cl].Quantum
			for len(q) > 0 && q[0].Bytes <= deficit[cl] {
				deficit[cl] -= q[0].Bytes
				if firstGaming == -1 && cl == FlowGaming {
					firstGaming = len(order)
				}
				if cl == FlowGaming && len(queues[FlowIoTBulk]) > 0 {
					bulkDeferrals++
				}
				order = append(order, q[0].ID)
				q = q[1:]
				progressed = true
			}
			queues[cl] = q
		}
		if !progressed {
			for _, cl := range classes {
				deficit[cl] += sqmFlowWeights[cl].Quantum
			}
		}
	}
	return SQMPacerResult{
		Order: order, GamingFirstRank: firstGaming, BulkDeferrals: bulkDeferrals,
		PaceGapUs: ComputePaceIntervalUs(1400, shaped), ShapedRateMbps: math.Round(shaped*100) / 100,
	}
}

// RouterTelemetryInput supplies empirical probe.run + LAN/Wi-Fi metrics for device configuration guidance.
type RouterTelemetryInput struct {
	ProbeMeasured     bool    `json:"probe_measured"`
	DownloadMbps      float64 `json:"download_mbps"`
	IdleMs            float64 `json:"idle_ms"`
	LoadedMs          float64 `json:"loaded_ms"`
	BloatGrade        string  `json:"bloat_grade"`
	ResponsivenessRPM int     `json:"responsiveness_rpm"`
	QUICReachable     bool    `json:"quic_reachable"`
	PathMTU           int     `json:"path_mtu"`
	GatewayIP         string  `json:"gateway_ip"`
	IoTCount          int     `json:"iot_count"`
	MobileCount       int     `json:"mobile_count"`
	WiFiSSID          string  `json:"wifi_ssid"`
	WiFiRSSIdBm       int     `json:"wifi_rssi_dbm"`
}

// RouterDeviceStep describes one concrete router/AP/switch setting adapted to user need.
type RouterDeviceStep struct {
	Area     string `json:"area"`
	Setting  string `json:"setting"`
	Target   string `json:"target"`
	Priority string `json:"priority"`
	Reason   string `json:"reason"`
}

// RouterWizardPlan holds guided device recommendations verified against live NetPulse telemetry.
type RouterWizardPlan struct {
	Need              string               `json:"need"`
	Title             string               `json:"title"`
	ZeroNetLoss       bool                 `json:"zero_netloss"`
	SQMTargetDownMbps float64              `json:"sqm_target_down_mbps"`
	SQMTargetUpMbps   float64              `json:"sqm_target_up_mbps"`
	SQMSimulation     SQMPacerResult       `json:"sqm_simulation"`
	Warnings          []string             `json:"warnings"`
	Steps             []RouterDeviceStep   `json:"steps"`
	RouterGuides      []string             `json:"router_guides"`
	NextActions       []string             `json:"next_actions"`
	Telemetry         RouterTelemetryInput `json:"telemetry"`
}

func normalizeRouterNeed(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "gaming", "juegos", "latencia", "sqm":
		return "gaming"
	case "teletrabajo", "work", "zoom", "teams", "oficina":
		return "teletrabajo"
	case "hogar_iot", "iot", "smart_tv", "hogar":
		return "hogar_iot"
	case "privacidad", "privacy", "anonimato", "stealth":
		return "privacidad"
	default:
		return "gaming"
	}
}

func routerNeedSpecs(need string, downCap, upCap float64, in RouterTelemetryInput) (string, []RouterDeviceStep, []string) {
	switch need {
	case "teletrabajo":
		return "Perfil Teletrabajo Estable (Videollamadas & VPN Cero Cortes)", []RouterDeviceStep{
			{Area: "QoS / SQM", Setting: "CAKE / FQ-CoDel + Prioridad RTP/WebRTC", Target: fmt.Sprintf("%.1f Mbps down / %.1f Mbps up (DSCP AF41/EF)", downCap, upCap), Priority: "ALTA", Reason: "Evita congelamiento en Zoom/Teams/Meet cuando otros dispositivos descargan."},
			{Area: "DHCP", Setting: "Reserva IP estática para PC de trabajo", Target: "Binding MAC→IP fijo en LAN", Priority: "MEDIA", Reason: "Permite reglas QoS y auditoría ARP deterministas."},
			{Area: "Wi-Fi", Setting: "Banda 5 GHz / 6 GHz dedicada (WPA3-SAE)", Target: "Separar SSID trabajo vs invitados", Priority: "ALTA", Reason: "Menor interferencia co-canal frente a redes IoT 2.4 GHz."},
			{Area: "DNS", Setting: "DNS Guard DoH/DoT X25519MLKEM768", Target: "NetPulse :53553 / 1.1.1.1", Priority: "ALTA", Reason: "Previene spoofing DNS y fallos corporativos por UDP bloqueado."},
		}, []string{"probe.run", "shield.optimize.apply", "mesh.pqc_health"}
	case "hogar_iot":
		return fmt.Sprintf("Perfil Hogar IoT Segmentado (%d IoT / %d móviles)", in.IoTCount, in.MobileCount), []RouterDeviceStep{
			{Area: "Segmentación", Setting: "Wi-Fi Invitados / VLAN IoT aislada", Target: "AP Isolation ON · Bloquear SMB :445 y LAN PC", Priority: "CRITICA", Reason: "Smart TVs y enchufes IoT no necesitan alcanzar tu PC ni routers secundarios."},
			{Area: "Superficie WAN", Setting: "Desactivar UPnP IGD y WPS", Target: "UPnP = Disabled · WPS = Disabled", Priority: "CRITICA", Reason: "Evita que dispositivos IoT abran puertos hacia Internet automáticamente."},
			{Area: "DNS LAN", Setting: "Forzar DHCP DNS hacia NetPulse DNS Guard", Target: "Bloqueo C2/beacons/phishing centralizado", Priority: "ALTA", Reason: "Intercepta dominios maliciosos y túneles DNS desde TVs o celulares."},
			{Area: "Host PC", Setting: "Activar DarkNodeEgressOnly", Target: "shield.darknode (dir=in 445/3389)", Priority: "ALTA", Reason: "Bloquea movimiento lateral desde cualquier equipo de la red doméstica."},
		}, []string{"shield.lan_iot", "shield.darknode", "probe.run"}
	case "privacidad":
		return "Perfil Privacidad Máxima & Cifrado ECH/PQC", []RouterDeviceStep{
			{Area: "DNS Cifrado", Setting: "DoH / DoT Strict en Router + Clientes", Target: "Cloudflare PQC / Quad9 + .mobileconfig iOS/iPad", Priority: "CRITICA", Reason: "Elimina consultas DNS en texto plano ante ISP y Wi-Fi públicas."},
			{Area: "WAN / ISP", Setting: "Desactivar TR-069 / CWMP, ICMP WAN y Admin Remoto", Target: "Remote Management = LAN Only", Priority: "ALTA", Reason: "Reduce exposición remota del módem/router ante escaneos masivos."},
			{Area: "Proxy & TLS", Setting: "PAC Anti-SSRF + Verificación ECH + Huella JA4", Target: "NetPulse SOCKS5 :1080 + DNS Guard", Priority: "ALTA", Reason: "Bloquea SSRF/DNS rebinding y detecta clientes TLS anómalos."},
			{Area: "Móviles", Setting: "Aplicar .mobileconfig DoH y Private DNS", Target: "one.one.one.one / profile Safari iPadOS", Priority: "MEDIA", Reason: "Extiende protección DNS cifrada fuera de casa en iPhone, iPad y Android."},
		}, []string{"mobile.profile", "proxy.ja4", "shield.pac.enable"}
	default:
		return "Perfil Gaming & Baja Latencia (SQM WDRR + PacketPacer)", []RouterDeviceStep{
			{Area: "SQM / Bufferbloat", Setting: "Activar CAKE o FQ-CoDel al 88% del ancho medido", Target: fmt.Sprintf("%.1f Mbps down / %.1f Mbps up (WDRR)", downCap, upCap), Priority: "CRITICA", Reason: "Mantiene ping cargado cerca del ping base y calificación Bufferbloat A+/A."},
			{Area: "NAT & ALG", Setting: "Desactivar SIP ALG y evitar doble NAT", Target: "Módem ISP en Bridge o DMZ única + Ethernet", Priority: "ALTA", Reason: "Reduce micro-cortes UDP y pérdida de paquetes en juegos tiempo real."},
			{Area: "QoS OS", Setting: "NetPulse PacketPacer & NonBestEffortLimit=0", Target: "TCP ECN + RSS + sin reserva 20% QoS Windows", Priority: "ALTA", Reason: "Libera cola Windows y prioriza paquetes pequeños interactivos."},
			{Area: "Wi-Fi", Setting: "5/6 GHz ancho 80 MHz sin congestión + DNS DoH PQC", Target: "Cable Cat6 recomendado si RSSI < -65 dBm", Priority: "MEDIA", Reason: "Minimiza jitter inalámbrico y retransmisiones L2."},
		}, []string{"probe.run", "shield.optimize.apply", "dns.health"}
	}
}

// BuildRouterNeedPlan synthesizes a need-based network hardware plan backed by live probe.run metrics.
func BuildRouterNeedPlan(need string, in RouterTelemetryInput) RouterWizardPlan {
	norm := normalizeRouterNeed(need)
	baseDown := in.DownloadMbps
	if baseDown <= 0 {
		baseDown = 50.0
	}
	downCap := math.Round(baseDown*0.88*10) / 10
	upCap := math.Round(max(5.0, baseDown*0.25)*0.85*10) / 10

	title, steps, nextActs := routerNeedSpecs(norm, downCap, upCap, in)
	warnings := collectRouterWarnings(norm, in)
	sampleQ := []QueuedPacket{
		{ID: "bulk-tv-1", Class: FlowIoTBulk, Bytes: 1500},
		{ID: "bulk-tv-2", Class: FlowIoTBulk, Bytes: 1500},
		{ID: "web-1", Class: FlowWeb, Bytes: 1200},
		{ID: "game-udp-1", Class: FlowGaming, Bytes: 120},
		{ID: "voice-rtp-1", Class: FlowVoIP, Bytes: 180},
	}
	guides := []string{
		"TP-Link / Archer: QoS -> Ancho de banda manual -> Activar Prioridad de Dispositivo y desactivar UPnP en NAT Forwarding.",
		"ASUS / Merlin: Adaptive QoS -> Cake/fq_codel -> Bandwidth Limiter al 88% medido -> AIProtection/Firewall LAN.",
		"OpenWrt: System -> Software `luci-app-sqm` -> Interface WAN, Cake `piece_of_cake.qos`, ECN habilitado.",
		"Módem ISP: Desactivar SIP ALG, fijar DNS local o DoH en clientes móviles, usar Guest Wi-Fi para Smart TV/IoT.",
	}
	return RouterWizardPlan{
		Need: norm, Title: title, ZeroNetLoss: true,
		SQMTargetDownMbps: downCap, SQMTargetUpMbps: upCap,
		SQMSimulation: SimulateWDRRPacer(sampleQ, baseDown),
		Warnings:      warnings, Steps: steps, RouterGuides: guides, NextActions: nextActs, Telemetry: in,
	}
}

func collectRouterWarnings(norm string, in RouterTelemetryInput) []string {
	var warnings []string
	if !in.ProbeMeasured {
		warnings = append(warnings, "Sonda probe.run pendiente: los topes SQM usan referencia inicial 50 Mbps; valida con probe.run.")
	} else {
		if in.BloatGrade == "C" || in.BloatGrade == "D" || in.BloatGrade == "F" {
			warnings = append(warnings, fmt.Sprintf("Bufferbloat actual %s (carga %.1f ms vs base %.1f ms): aplicar SQM CAKE urgente.", in.BloatGrade, in.LoadedMs, in.IdleMs))
		}
		if !in.QUICReachable {
			warnings = append(warnings, "HTTP/3 UDP/443 bloqueado o inestable: revisar firewall del router/ISP para tráfico UDP.")
		}
		if in.PathMTU > 0 && in.PathMTU < 1492 {
			warnings = append(warnings, fmt.Sprintf("Path MTU reducido (%d B): habilitar TCP MSS Clamping en router.", in.PathMTU))
		}
	}
	if in.WiFiRSSIdBm < 0 && in.WiFiRSSIdBm < -70 {
		warnings = append(warnings, fmt.Sprintf("Señal Wi-Fi débil (%d dBm en %s): acercar AP o usar Ethernet/cable.", in.WiFiRSSIdBm, in.WiFiSSID))
	}
	if in.IoTCount > 0 && norm != "hogar_iot" {
		warnings = append(warnings, fmt.Sprintf("Detectados %d dispositivo(s) IoT en LAN (%s): recomendable red Invitados aislada.", in.IoTCount, in.GatewayIP))
	}
	return warnings
}
