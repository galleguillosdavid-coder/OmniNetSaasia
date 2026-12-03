package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"netpulse/internal/app"
	"netpulse/internal/core"
	"netpulse/internal/mesh"
	"netpulse/internal/probe"
	"netpulse/internal/shield"
)

const appVersion = "2.0.0"

type cmdSpec struct {
	desc string
	fn   func([]string) int
}

func main() {
	os.Exit(runCommand(os.Args[1:]))
}

func commands() map[string]cmdSpec {
	return map[string]cmdSpec{
		"tray":           {desc: "Iniciar bandeja Windows + servidor local (por defecto)", fn: func(a []string) int { return runDaemon(a, true) }},
		"serve":          {desc: "Iniciar demonio headless API/DNS/SOCKS5/Mesh", fn: func(a []string) int { return runDaemon(a, false) }},
		"status":         {desc: "Estado resumido de NetPulse y servicios", fn: cmdStatus},
		"diagnose":       {desc: "Sonda causal L1-L7 + Bufferbloat + QUIC + MTU", fn: cmdDiagnose},
		"optimize":       {desc: "Plan/aplicacion Zero NetLoss de TCP/ECN/QoS/AutoDoH", fn: func(a []string) int { return cmdOpt(a, false) }},
		"rollback":       {desc: "Revertir cambios TCP/QoS o todo (--all)", fn: func(a []string) int { return cmdOpt(a, true) }},
		"audit":          {desc: "Auditar sockets, ARP LAN, Wi-Fi o bloquear IP", fn: cmdAudit},
		"dns-health":     {desc: "Probar resolvers DoH/Strict-DoT PQC y DNS del SO", fn: cmdDNSHealth},
		"check":          {desc: "Evaluar dominio/URL en feeds y heuristicas", fn: cmdCheck},
		"rules":          {desc: "Gestionar allowlist/blocklist personalizadas", fn: cmdRules},
		"socks5-test":    {desc: "Evaluar politica Anti-SSRF SOCKS5 para destino", fn: cmdSocksTest},
		"system-dns":     {desc: "Enrutar DNS del SO a NetPulse (Zero NetLoss)", fn: cmdSystemDNS},
		"pac":            {desc: "Activar/restaurar proxy PAC WinINET", fn: cmdPAC},
		"autostart":      {desc: "Gestionar auto-inicio en HKCU Run", fn: cmdAutostart},
		"identity":       {desc: "Mostrar PeerCard Ed25519 + ML-KEM-768 local", fn: cmdIdentity},
		"pqc-health":     {desc: "Autotest criptografico ML-KEM-768 + Ed25519 + X25519", fn: cmdPQCHealth},
		"peers":          {desc: "Listar, agregar, quitar peers o exportar WireGuard", fn: cmdPeers},
		"stun":           {desc: "Descubrir endpoint publico via STUN RFC 5389", fn: cmdSTUN},
		"tunnel":         {desc: "Detectar/iniciar interfaz L3 Wintun (opcional)", fn: cmdTunnel},
		"lan-iot":        {desc: "Escanear LAN (ARP prewarm, SSDP/IoT y ADB Android)", fn: cmdLanIoT},
		"mobile-profile": {desc: "Generar perfiles DoH/DoT iOS/iPad, Android, ChromeOS y SAS", fn: cmdMobileProfile},
		"router-wizard":  {desc: "Asistente guiado de router/AP/SQM WDRR por necesidad", fn: cmdRouterWizard},
		"ja4":            {desc: "Inspeccionar huellas TLS ClientHello JA4 PQC", fn: cmdJA4},
		"snapshot":       {desc: "Autodisparadores de integridad y checkpoints SHA-256/Ed25519", fn: cmdSnapshot},
		"canary":         {desc: "Señuelos pasivos TCP CanaryShield y trampa DNS .canary.ipv7", fn: cmdCanary},
		"microseg":       {desc: "Microsegmentación por proceso y parcheo virtual P3 (Zero NetLoss)", fn: cmdMicroseg},
		"attack-graph":   {desc: "Correlacionar Grafo de Ataque P4 y triaje L1/L2/L3", fn: cmdAttackGraph},
		"kernel-oob":     {desc: "Auditar telemetría Kernel P5, Keystore DPAPI/TPM y aislamiento OOB", fn: cmdKernelOOB},
		"version":        {desc: "Mostrar version de NetPulse", fn: func([]string) int { fmt.Println("NetPulse", appVersion); return 0 }},
		"help":           {desc: "Mostrar ayuda CLI", fn: cmdHelp},
	}
}

func runCommand(args []string) int {
	sub := "tray"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	spec, ok := commands()[sub]
	if !ok {
		return printErr("subcomando desconocido: " + sub + " (usa 'netpulse help')")
	}
	return spec.fn(rest)
}

func initRuntime(stateDir string) (*app.Runtime, error) {
	cfg := app.DefaultConfig()
	if strings.TrimSpace(stateDir) != "" {
		cfg.StateDir = strings.TrimSpace(stateDir)
	}
	return app.NewRuntime(cfg)
}

func printJSON(v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return printErr(err.Error())
	}
	fmt.Println(string(b))
	return 0
}

func printErr(msg string) int {
	b, _ := json.Marshal(map[string]any{"ok": false, "error": msg})
	fmt.Fprintln(os.Stderr, string(b))
	return 1
}

func parseDaemonFlags(args []string) (app.Config, bool, bool, bool, bool, error) {
	cfg := app.DefaultConfig()
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	var noOpen, openUI, enableMesh, noFeeds bool
	fs.StringVar(&cfg.StateDir, "state-dir", cfg.StateDir, "Directorio de estado")
	fs.StringVar(&cfg.APIHost, "host", cfg.APIHost, "Host HTTP API/UI")
	fs.IntVar(&cfg.APIPort, "port", cfg.APIPort, "Puerto HTTP API/UI")
	fs.IntVar(&cfg.DNSPort, "dns-port", cfg.DNSPort, "Puerto DNS Guard")
	fs.IntVar(&cfg.SOCKS5Port, "socks5-port", cfg.SOCKS5Port, "Puerto SOCKS5")
	fs.IntVar(&cfg.MeshPort, "mesh-port", cfg.MeshPort, "Puerto Mesh UDP")
	fs.StringVar(&cfg.AuthToken, "token", cfg.AuthToken, "Token Bearer opcional")
	fs.BoolVar(&noOpen, "no-open", false, "No abrir navegador automaticamente")
	fs.BoolVar(&openUI, "open", false, "Abrir navegador al iniciar")
	fs.BoolVar(&enableMesh, "mesh", false, "Activar listener P2P Mesh")
	fs.BoolVar(&noFeeds, "no-feeds", false, "Omitir refresco inicial de feeds")
	fs.BoolVar(&cfg.AgentIsolated, "agent-isolated", false, "Modo Out-of-Band API aislado sin UI web y con Bearer token automático")
	return cfg, noOpen, openUI, enableMesh, noFeeds, fs.Parse(args)
}

func runDaemon(args []string, useTray bool) int {
	cfg, noOpen, openUI, enableMesh, noFeeds, err := parseDaemonFlags(args)
	if err != nil {
		return 2
	}
	rt, err := app.NewRuntime(cfg)
	if err != nil {
		return printErr(err.Error())
	}
	started := rt.StartServices(!noFeeds, enableMesh)
	srv, _, err := app.StartHTTPServer(rt)
	if err != nil {
		rt.StopServices()
		return printErr("http bind: " + err.Error())
	}
	defer app.ShutdownHTTPServer(srv, rt)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		_ = rt.RunCausalProbe(ctx)
	}()

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	if useTray && runTrayDaemonLoop(sigCtx, rt, !noOpen, func() { app.ShutdownHTTPServer(srv, rt) }) {
		return 0
	}
	if openUI && !noOpen {
		_ = app.OpenLocalBrowser(fmt.Sprintf("http://127.0.0.1:%d/", rt.Config.APIPort))
	}
	_ = printJSON(map[string]any{
		"status":        "running",
		"url":           fmt.Sprintf("http://127.0.0.1:%d/", rt.Config.APIPort),
		"oob_isolated":  rt.Config.AgentIsolated,
		"auth_enforced": rt.Config.AuthToken != "",
		"services":      started,
	})
	<-sigCtx.Done()
	return 0
}

func runTrayDaemonLoop(sigCtx context.Context, rt *app.Runtime, openOnTray bool, shutdownFn func()) bool {
	trayDone := make(chan struct{})
	go func() {
		select {
		case <-sigCtx.Done():
			shutdownFn()
			os.Exit(0)
		case <-trayDone:
		}
	}()
	err := app.RunTray(rt, openOnTray)
	close(trayDone)
	if err == nil {
		return true
	}
	fmt.Fprintf(os.Stderr, "tray fallback to headless: %v\n", err)
	return false
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	var stateDir string
	var full bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&full, "full", false, "Incluir sonda causal completa")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if full {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return printJSON(rt.RunCausalProbe(ctx))
	}
	return printJSON(rt.StatusPayload())
}

func cmdDiagnose(args []string) int {
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	var stateDir, dlURL string
	var timeoutSec int
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&dlURL, "download-url", "", "URL HTTPS opcional para prueba de bufferbloat")
	fs.IntVar(&timeoutSec, "timeout", 15, "Timeout en segundos")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	if dlURL == "" {
		return printJSON(rt.RunCausalProbe(ctx))
	}
	rep := probe.RunQuickDiagnostic(ctx, dlURL)
	diag := core.DiagnoseCausalBottleneck(core.TelemetrySnapshot{
		IdlePingMs: rep.Bufferbloat.IdleAvgMs, LoadedPingMs: rep.Bufferbloat.LoadedAvgMs,
		JitterMs: rep.Bufferbloat.JitterMs, PacketLossPct: rep.Bufferbloat.PacketLossPct,
		DNSLatencyMs: rep.FastestDNSMs, QUICReachable: rep.HTTP3QUIC.Reachable, PathMTUBytes: rep.PathMTU,
	})
	return printJSON(map[string]any{"probe": rep, "diagnosis": diag})
}

func cmdOpt(args []string, rollback bool) int {
	fs := flag.NewFlagSet("opt", flag.ContinueOnError)
	var stateDir string
	var execute, all bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&execute, "execute", false, "Aplicar mutacion real Zero NetLoss")
	fs.BoolVar(&all, "all", false, "En rollback, revertir tambien PAC, DNS y firewall")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if rollback {
		if all {
			return printJSON(rt.Shield.RollbackAll(execute))
		}
		return printJSON(rt.Shield.RollbackNetworkOptimizations(execute))
	}
	return printJSON(rt.Shield.ApplyNetworkOptimizations(execute))
}

func cmdAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	var stateDir, blockIP, unblockIP, reason string
	var execute, resetGwPin, persistence, defense, rebaselineSelf bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&blockIP, "block-ip", "", "IP a bloquear")
	fs.StringVar(&unblockIP, "unblock-ip", "", "IP a desbloquear")
	fs.StringVar(&reason, "reason", "cli-manual", "Motivo del bloqueo")
	fs.BoolVar(&resetGwPin, "reset-gateway-pin", false, "Reiniciar baseline MAC del gateway LAN")
	fs.BoolVar(&persistence, "persistence", false, "Auditar persistencia Windows (Run/RunOnce/Startup/Tareas), LOLBins y firma Authenticode")
	fs.BoolVar(&defense, "defense", false, "Auditar Antivirus, archivo hosts, Root CAs e integridad SHA-256")
	fs.BoolVar(&rebaselineSelf, "rebaseline-self", false, "Re-sellar baseline SHA-256 de NetPulse tras build/actualizacion (--execute)")
	fs.BoolVar(&execute, "execute", false, "Aplicar cambio real en firewall, gateway pin o self-baseline")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if rebaselineSelf {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return printJSON(rt.Watchdog.ResealSelfBaseline(ctx, execute))
	}
	if persistence {
		return printJSON(rt.Shield.InspectPersistence())
	}
	if defense {
		return printJSON(rt.Shield.RunDefenseAudit())
	}
	if resetGwPin {
		return printJSON(rt.Shield.ResetGatewayPin(execute))
	}
	if blockIP != "" {
		return printJSON(rt.Shield.BlockIP(blockIP, reason, execute))
	}
	if unblockIP != "" {
		return printJSON(rt.Shield.UnblockIP(unblockIP, execute))
	}
	return printJSON(rt.Shield.RunAudit(rt.Feeds.CollectiveBlockedIPs()))
}

func cmdDNSHealth(args []string) int {
	fs := flag.NewFlagSet("dns-health", flag.ContinueOnError)
	var stateDir, ddrIP string
	var offline bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&offline, "offline", false, "No realizar conexiones externas")
	fs.StringVar(&ddrIP, "ddr-ip", "", "Probar RFC 9462 DDR + IP-SAN TLS contra resolver IP")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ups := rt.DNS.ProbeEncryptedUpstreams(offline)
	if !offline && strings.TrimSpace(ddrIP) != "" {
		ups["ddr_probe"] = rt.DNS.VerifyResolverDDR(ddrIP, nil)
	}
	return printJSON(map[string]any{
		"upstreams":    ups,
		"os_readiness": rt.Shield.InspectEncryptedDNSReadiness(),
	})
}

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	var stateDir string
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := strings.TrimSpace(fs.Arg(0))
	if target == "" {
		return printErr("uso: netpulse check <dominio-o-url>")
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	return printJSON(map[string]any{
		"dns_guard":  rt.DNS.CheckDomain(target),
		"heuristics": core.InspectDomainHeuristics(target),
	})
}

func cmdRules(args []string) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	var stateDir, allow, block, remove string
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&allow, "allow", "", "Agregar a allowlist")
	fs.StringVar(&block, "block", "", "Agregar a blocklist")
	fs.StringVar(&remove, "remove", "", "Quitar de reglas personalizadas")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if allow != "" {
		if err := rt.Feeds.AddCustomAllow(allow); err != nil {
			return printErr(err.Error())
		}
	}
	if block != "" {
		if err := rt.Feeds.AddCustomBlock(block); err != nil {
			return printErr(err.Error())
		}
	}
	if remove != "" {
		if err := rt.Feeds.RemoveCustomRule(remove); err != nil {
			return printErr(err.Error())
		}
	}
	return printJSON(rt.Feeds.Stats())
}

func cmdSocksTest(args []string) int {
	fs := flag.NewFlagSet("socks5-test", flag.ContinueOnError)
	var stateDir string
	var port int
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.IntVar(&port, "port", 443, "Puerto destino")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := strings.TrimSpace(fs.Arg(0))
	if target == "" {
		return printErr("uso: netpulse socks5-test <host-o-ip> [puerto]")
	}
	if pArg := strings.TrimSpace(fs.Arg(1)); pArg != "" {
		if parsed, err := strconv.Atoi(pArg); err == nil {
			port = parsed
		}
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ok, reason, pinned := rt.Proxy.Policy.EvaluateCandidates(target, port)
	return printJSON(map[string]any{"target": target, "port": port, "allowed": ok, "reason": reason, "pinned": pinned})
}

func cmdSystemDNS(args []string) int {
	fs := flag.NewFlagSet("system-dns", flag.ContinueOnError)
	var stateDir, iface string
	var dnsPort int
	var enable, restore, execute bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&iface, "iface", "", "Interfaz de red (vacio = auto)")
	fs.IntVar(&dnsPort, "dns-port", 53553, "Puerto local DNS Guard")
	fs.BoolVar(&enable, "enable", false, "Enrutar DNS del SO a DNS Guard")
	fs.BoolVar(&restore, "restore", false, "Restaurar DNS original desde snapshot")
	fs.BoolVar(&execute, "execute", false, "Aplicar cambio real en SO")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if restore {
		return printJSON(rt.Shield.RestoreSystemDNS(execute))
	}
	if enable {
		return printJSON(rt.Shield.EnableSystemDNSGuard(iface, "127.0.0.1", dnsPort, execute))
	}
	return printJSON(rt.Shield.GetSystemDNSState())
}

func cmdPAC(args []string) int {
	fs := flag.NewFlagSet("pac", flag.ContinueOnError)
	var stateDir string
	var apiPort int
	var enable, restore, execute bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.IntVar(&apiPort, "api-port", 8770, "Puerto HTTP de /proxy.pac")
	fs.BoolVar(&enable, "enable", false, "Activar PAC en WinINET")
	fs.BoolVar(&restore, "restore", false, "Restaurar PAC desde snapshot")
	fs.BoolVar(&execute, "execute", false, "Aplicar cambio real en registro")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if restore {
		return printJSON(rt.Shield.RestoreSystemPACProxy(execute))
	}
	if enable {
		return printJSON(rt.Shield.EnableSystemPACProxy(fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", apiPort), execute))
	}
	on, cur := rt.Shield.GetSystemPACState()
	return printJSON(map[string]any{"enabled": on, "autoconfig_url": cur})
}

func cmdAutostart(args []string) int {
	fs := flag.NewFlagSet("autostart", flag.ContinueOnError)
	var stateDir string
	var enable, disable, execute bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&enable, "enable", false, "Activar auto-inicio HKCU Run")
	fs.BoolVar(&disable, "disable", false, "Desactivar auto-inicio HKCU Run")
	fs.BoolVar(&execute, "execute", false, "Aplicar cambio real en registro")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if enable || disable {
		return printJSON(rt.Shield.SetAutostart(enable && !disable, "", execute))
	}
	on, val := rt.Shield.GetAutostartState()
	return printJSON(map[string]any{"enabled": on, "command": val})
}

func cmdIdentity(args []string) int {
	fs := flag.NewFlagSet("identity", flag.ContinueOnError)
	var stateDir, endpoint string
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&endpoint, "endpoint", "127.0.0.1:51877", "Endpoint UDP anunciado")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	return printJSON(rt.Identity.ExportCard("", endpoint))
}

func cmdPQCHealth(_ []string) int {
	res := mesh.PQCSelfTest()
	code := printJSON(res)
	if ok, _ := res["ok"].(bool); !ok && code == 0 {
		return 1
	}
	return code
}

func decodePeerCardArg(addCard string) (mesh.PeerCard, error) {
	raw := []byte(addCard)
	if trimmed := strings.TrimSpace(addCard); len(trimmed) == 0 || trimmed[0] != 0x7b {
		if data, readErr := os.ReadFile(addCard); readErr == nil {
			raw = data
		}
	}
	var card mesh.PeerCard
	if err := json.Unmarshal(raw, &card); err != nil {
		return card, fmt.Errorf("PeerCard JSON invalido: %w", err)
	}
	return card, nil
}

func cmdPeers(args []string) int {
	fs := flag.NewFlagSet("peers", flag.ContinueOnError)
	var stateDir, addCard, removeID string
	var wgConf bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&addCard, "add", "", "JSON inline o ruta a archivo PeerCard")
	fs.StringVar(&removeID, "remove", "", "NodeID a eliminar")
	fs.BoolVar(&wgConf, "wg-conf", false, "Exportar configuracion WireGuard")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if removeID != "" {
		return printJSON(map[string]any{"removed": rt.Peers.Remove(removeID), "peers": rt.Peers.List()})
	}
	if addCard != "" {
		card, derr := decodePeerCardArg(addCard)
		if derr != nil {
			return printErr(derr.Error())
		}
		if err := rt.Peers.Add(card); err != nil {
			return printErr(err.Error())
		}
	}
	if wgConf {
		fmt.Println(mesh.GenerateWireGuardConfig(rt.Identity, rt.Config.MeshPort, rt.Peers.List()))
		return 0
	}
	return printJSON(map[string]any{"peers": rt.Peers.List()})
}

func cmdSTUN(args []string) int {
	fs := flag.NewFlagSet("stun", flag.ContinueOnError)
	var server string
	fs.StringVar(&server, "server", "stun.l.google.com:19302", "Servidor STUN host:port")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ep, err := mesh.DiscoverPublicEndpointSTUN(server, 4*time.Second)
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	code := printJSON(map[string]any{"server": server, "public_endpoint": ep, "error": errMsg})
	if err != nil {
		return 1
	}
	return code
}

func cmdTunnel(args []string) int {
	fs := flag.NewFlagSet("tunnel", flag.ContinueOnError)
	var stateDir string
	var start, execute bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&start, "start", false, "Evaluar/iniciar Wintun L3")
	fs.BoolVar(&execute, "execute", false, "Ejecutar creacion real del adaptador (requiere Admin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	isAdmin := rt.Shield.Bridge.IsAdmin()
	if start {
		return printJSON(mesh.StartWintunGate(execute, isAdmin))
	}
	return printJSON(mesh.DetectWintun(isAdmin))
}

func cmdLanIoT(args []string) int {
	fs := flag.NewFlagSet("lan-iot", flag.ContinueOnError)
	var stateDir string
	var prewarm, ssdp bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&prewarm, "prewarm", true, "Precalentar ARP /24 concurrentemente")
	fs.BoolVar(&ssdp, "ssdp", true, "Sondar servicios SSDP/UPnP multicast")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return printJSON(rt.Shield.ScanLANAndIoT(ctx, prewarm, ssdp))
}

func cmdMobileProfile(args []string) int {
	fs := flag.NewFlagSet("mobile-profile", flag.ContinueOnError)
	var stateDir, format string
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&format, "format", "json", "Formato de salida: json o mobileconfig")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	wgConf := mesh.GenerateWireGuardConfig(rt.Identity, rt.Config.MeshPort, rt.Peers.List())
	bundle := mesh.BuildMobileOnboardingBundle(rt.Identity, "https://cloudflare-dns.com/dns-query", "one.one.one.one", wgConf, "")
	if strings.EqualFold(format, "mobileconfig") {
		fmt.Println(bundle.AppleMobileCfg)
		return 0
	}
	return printJSON(map[string]any{"platform": shield.InspectHostPlatform(), "mobile": bundle})
}

func cmdRouterWizard(args []string) int {
	fs := flag.NewFlagSet("router-wizard", flag.ContinueOnError)
	var stateDir, need string
	var verify bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&need, "need", "gaming", "Necesidad: gaming, teletrabajo, hogar_iot o privacidad")
	fs.BoolVar(&verify, "verify", false, "Ejecutar probe.run real antes de validar SQM")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return printJSON(rt.BuildRouterWizard(ctx, need, verify))
}

func cmdJA4(args []string) int {
	fs := flag.NewFlagSet("ja4", flag.ContinueOnError)
	var stateDir, hexIn, host string
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&hexIn, "hex", "", "ClientHello TLS hexadecimal opcional")
	fs.StringVar(&host, "host", "cloudflare-dns.com", "Nombre SNI referencia")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	return printJSON(rt.InspectJA4Telemetry(hexIn, host, 443))
}

func cmdSnapshot(args []string) int {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	var stateDir, reason string
	var capture, check, rollback, execute bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&reason, "reason", "cli_manual", "Motivo del checkpoint")
	fs.BoolVar(&capture, "capture", false, "Capturar y firmar checkpoint SHA-256/Ed25519")
	fs.BoolVar(&check, "check", false, "Evaluar autodisparadores de integridad")
	fs.BoolVar(&rollback, "rollback", false, "Simular/ejecutar rollback anti-ataque desde ultimo snapshot")
	fs.BoolVar(&execute, "execute", false, "Confirmar mutacion OS Zero NetLoss")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if rollback {
		return printJSON(rt.Watchdog.RollbackFromLatestSnapshot(execute))
	}
	if capture || check {
		return printJSON(rt.Watchdog.RunCheck(ctx, reason, capture, true))
	}
	st := rt.Watchdog.Status()
	chain, _ := shield.LoadSnapshotChain(rt.Config.StateDir)
	st["chain"] = chain
	return printJSON(st)
}

func parsePortCSV(raw string) []int {
	var out []int
	for _, part := range strings.Split(raw, ",") {
		if p, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && p >= 0 {
			out = append(out, p)
		}
	}
	return out
}

func cmdCanary(args []string) int {
	fs := flag.NewFlagSet("canary", flag.ContinueOnError)
	var stateDir, host, portsCSV string
	var start, stop, execute bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&start, "start", false, "Previsualizar/iniciar señuelos TCP pasivos CanaryShield")
	fs.BoolVar(&stop, "stop", false, "Detener señuelos TCP pasivos")
	fs.StringVar(&host, "host", "127.0.0.1", "Host de escucha local")
	fs.StringVar(&portsCSV, "ports", "2222,4445,8443", "Puertos TCP señuelo separados por coma")
	fs.BoolVar(&execute, "execute", false, "Confirmar mutación Zero NetLoss")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ports := parsePortCSV(portsCSV)
	if start || stop {
		if !execute {
			var allow, block []int
			for _, p := range ports {
				if shield.CheckSafeCanaryPort(p) {
					allow = append(allow, p)
				} else {
					block = append(block, p)
				}
			}
			return printJSON(map[string]any{"simulated": true, "zero_netloss": true, "host": host, "allowed_ports": allow, "blocked_ports": block})
		}
		if stop {
			return printJSON(rt.Canary.Stop())
		}
		defer rt.Canary.Stop()
		return printJSON(rt.Canary.Start(host, ports))
	}
	dnsSt := rt.DNS.Status()
	return printJSON(map[string]any{"canary": rt.Canary.Status(), "dns_canary_hits": dnsSt["canary_hits"], "dns_recent_hits": dnsSt["recent_canary_hits"]})
}

func cmdMicroseg(args []string) int {
	fs := flag.NewFlagSet("microseg", flag.ContinueOnError)
	var stateDir, exePath, remoteIP, releaseID, reason string
	var vpatchPort int
	var execute bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.StringVar(&exePath, "quarantine-exe", "", "Ruta de ejecutable a aislar saliente (WFP Windows)")
	fs.StringVar(&remoteIP, "remote-ip", "", "IP pública remota a bloquear en cuarentena")
	fs.IntVar(&vpatchPort, "vpatch-port", 0, "Puerto entrante expuesto a parchar virtualmente (Zero NetLoss)")
	fs.StringVar(&releaseID, "release", "", "ID o nombre de regla NetPulse a liberar")
	fs.StringVar(&reason, "reason", "cli_microseg", "Motivo de la regla reversible")
	fs.BoolVar(&execute, "execute", false, "Confirmar mutación firewall OS Zero NetLoss")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	if strings.TrimSpace(releaseID) != "" {
		return printJSON(rt.Shield.ReleaseMicrosegRule(releaseID, execute))
	}
	if vpatchPort > 0 {
		return printJSON(rt.Shield.VirtualPatchPort(vpatchPort, reason, execute))
	}
	if strings.TrimSpace(exePath) != "" {
		return printJSON(rt.Shield.QuarantineProcessEgress(exePath, remoteIP, reason, execute))
	}
	audit := rt.Shield.RunAudit(rt.Feeds.CollectiveBlockedIPs())
	return printJSON(rt.Shield.InspectMicrosegState(audit, rt.Watchdog.ActiveAlertCodes()))
}

func cmdAttackGraph(args []string) int {
	fs := flag.NewFlagSet("attack-graph", flag.ContinueOnError)
	var stateDir string
	var l2, l3 bool
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	fs.BoolVar(&l2, "l2", false, "Invocar triaje edge local Ollama opcional")
	fs.BoolVar(&l3, "l3", false, "Invocar triaje forense DeepSeek L3 opcional")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return printJSON(rt.BuildLiveAttackGraph(ctx, l2, l3))
}

func cmdKernelOOB(args []string) int {
	fs := flag.NewFlagSet("kernel-oob", flag.ContinueOnError)
	var stateDir string
	fs.StringVar(&stateDir, "state-dir", "", "Directorio de estado")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rt, err := initRuntime(stateDir)
	if err != nil {
		return printErr(err.Error())
	}
	return printJSON(rt.InspectKernelAndKeystoreReport(60 * time.Millisecond))
}

func cmdHelp(_ []string) int {
	fmt.Println("NetPulse v" + appVersion + " — Latencia Causal + Zero NetLoss + Guardián PQC")
	fmt.Println("Uso: netpulse [subcomando] [flags]")
	specs := commands()
	for _, k := range []string{"tray", "serve", "status", "diagnose", "optimize", "rollback", "audit", "dns-health", "check", "rules", "socks5-test", "system-dns", "pac", "autostart", "identity", "pqc-health", "peers", "stun", "tunnel", "lan-iot", "mobile-profile", "router-wizard", "ja4", "snapshot", "canary", "microseg", "attack-graph", "kernel-oob", "version"} {
		fmt.Printf("  %-15s %s\n", k, specs[k].desc)
	}
	return 0
}
