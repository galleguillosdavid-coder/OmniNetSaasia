package shield

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memRegBridge struct {
	strs   map[string]string
	dwords map[string]uint32
	admin  bool
	calls  int
}

func newMemBridge() *memRegBridge {
	return &memRegBridge{strs: map[string]string{}, dwords: map[string]uint32{}}
}

func regKey(root uintptr, sub, name string) string { return fmt.Sprintf("%x|%s|%s", root, sub, name) }

func (m *memRegBridge) ReadRegString(r uintptr, s, n string) (string, bool, error) {
	v, ok := m.strs[regKey(r, s, n)]
	return v, ok, nil
}
func (m *memRegBridge) ReadRegDWORD(r uintptr, s, n string) (uint32, bool, error) {
	v, ok := m.dwords[regKey(r, s, n)]
	return v, ok, nil
}
func (m *memRegBridge) WriteRegString(r uintptr, s, n, val string) error {
	m.strs[regKey(r, s, n)] = val
	return nil
}
func (m *memRegBridge) WriteRegDWORD(r uintptr, s, n string, val uint32) error {
	m.dwords[regKey(r, s, n)] = val
	return nil
}
func (m *memRegBridge) DeleteRegValue(r uintptr, s, n string) error {
	delete(m.strs, regKey(r, s, n))
	delete(m.dwords, regKey(r, s, n))
	return nil
}
func (m *memRegBridge) RefreshWinINET() { m.calls++ }
func (m *memRegBridge) IsAdmin() bool   { return m.admin }
func (m *memRegBridge) LaunchElevated(exe, params, wd string) (int, error) {
	return 42, nil
}

func TestParsersARPFirewallWLANAndDNSEncryption(t *testing.T) {
	arp := ParseARPOutput("192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic\n192.168.1.99  aa-bb-cc-dd-ee-ff  dynamic\n192.168.1.255 ff-ff-ff-ff-ff-ff static")
	if arp.NeighborsCount != 2 || !arp.SpoofingSuspected || len(arp.Anomalies) != 1 {
		t.Fatalf("ParseARPOutput mismatch: %+v", arp)
	}
	fw := ParseWindowsFirewallProfiles("Perfil de dominio Configuracion:\nEstado ACTIVO\nPerfil privado:\nEstado DESACTIVADO\n")
	if !fw.Available || fw.AllEnabled || len(fw.DisabledProfiles) != 1 || fw.DisabledProfiles[0] != "private" {
		t.Fatalf("ParseWindowsFirewallProfiles mismatch: %+v", fw)
	}
	wlan := ParseWindowsWLANState("Nombre : Wi-Fi\nEstado : conectado\nSSID : TestNet\nTipo de radio : 802.11be\nAutenticacion : WPA2-Personal\nCifrado : TKIP\nBanda : 6\u00a0GHz + 5\u00a0GHz (MLO)\nSenal : 88%\n")
	if !wlan.Available || !wlan.WeakDetected || wlan.Primary == nil || wlan.Primary.WiFiGen != "Wi-Fi 7" || !wlan.Primary.MLOActive || strings.Contains(wlan.Primary.Band, "\u00a0") {
		t.Fatalf("ParseWindowsWLANState mismatch: %+v", wlan)
	}
	if decoded := DecodeConsoleBytes([]byte{'5', 0xff, 'G', 'H', 'z', ' ', 'S', 'e', 0xa4, 'a', 'l', ' ', 'm', 0xa1, 'n', 'i', 'm', 'a'}); decoded != "5 GHz Señal mínima" {
		t.Fatalf("DecodeConsoleBytes CP850 failed: got %q", decoded)
	}
	enc := ParseWindowsDNSEncryption("Encryption settings for 1.1.1.1\nDNS over HTTPS template: https://1.1.1.1/dns-query\nAuto-upgrade: yes\n")
	if p := enc["1.1.1.1"]; p.DoHTemplate == "" || !p.AutoUpgrade {
		t.Fatalf("ParseWindowsDNSEncryption mismatch: %+v", enc)
	}
	tcp := ParseWindowsTCPStack(
		"Estado de escalado de lado de recepcion: enabled\nNivel de ajuste automatico de ventana de recepcion: normal\nFuncionalidad de ECN: enabled\nMarcas de hora RFC 1323: enabled\nRTO inicial: 1000\nFast Open: enabled\n",
		"Proveedor de control de congestion : cubic\nHabilitar RACK : enabled\nHabilitar sondeo de perdida de cola : enabled\n",
	)
	if !tcp.Available || tcp.ECN != "enabled" || tcp.InitialRTOMs != 1000 || tcp.CongestionProvider != "cubic" || tcp.RACK != "enabled" {
		t.Fatalf("ParseWindowsTCPStack ES mismatch: %+v", tcp)
	}
}

func TestZeroNetLossBlockIPAndRollback(t *testing.T) {
	s := NewEndpointShield(t.TempDir())
	s.OSName = "windows"
	for _, prot := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "64:ff9b::1.1.1.1", "64:ff9b::192.168.1.1", "1.1.1.1"} {
		res := s.BlockIP(prot, "test", true)
		if res.Success || !res.Protected {
			t.Fatalf("expected protection for %s, got %+v", prot, res)
		}
	}
	sim := s.BlockIP("93.184.216.34", "bad", false)
	if !sim.Success || !sim.Simulated || sim.Blocked {
		t.Fatalf("expected dry-run simulation, got %+v", sim)
	}
	var cmds []string
	s.Runner = func(_ context.Context, name string, args ...string) CmdResult {
		cmds = append(cmds, name)
		return CmdResult{Code: 0}
	}
	probeOK := false
	s.ProbeConnectivity = func() bool { return probeOK }
	failRes := s.BlockIP("93.184.216.34", "bad", true)
	if failRes.Success || !failRes.RolledBack || len(cmds) != 2 {
		t.Fatalf("expected auto-rollback when connectivity probe fails: %+v cmds=%v", failRes, cmds)
	}
}

func TestSystemDNSAndPACAndOptimizerZeroNetLoss(t *testing.T) {
	dir := t.TempDir()
	s := NewEndpointShield(dir)
	s.OSName = "windows"
	mb := newMemBridge()
	s.Bridge = mb
	s.ActiveUpIfaces = func() []string { return []string{"Wi-Fi"} }
	s.ProbeLocalDNS = func(string, int) bool { return false }

	// Refuse port 5353 live OS switch
	rPort := s.EnableSystemDNSGuard("Wi-Fi", "127.0.0.1", 5353, true)
	if rPort.Success {
		t.Fatalf("expected refusal on non-53 DNS Guard port")
	}

	// Simulate, apply, auto-rollback on failed probe, then succeed with probeOK
	s.ProbeLocalDNS = func(string, int) bool { return true }
	var cmdLog []string
	s.Runner = func(_ context.Context, name string, args ...string) CmdResult {
		cmdLog = append(cmdLog, name)
		return CmdResult{Code: 0, Stdout: "Ok.\n"}
	}
	s.ProbeConnectivity = func() bool { return true }
	if okRes := s.EnableSystemDNSGuard("Wi-Fi", "127.0.0.1", 53, true); !okRes.Success || !okRes.Enabled {
		t.Fatalf("EnableSystemDNSGuard failed: %+v", okRes)
	}
	if _, err := os.Stat(filepath.Join(dir, "dns_snapshot.json")); err != nil {
		t.Fatalf("missing dns snapshot: %v", err)
	}
	if rb := s.RestoreSystemDNS(true); !rb.Success {
		t.Fatalf("RestoreSystemDNS failed: %+v", rb)
	}

	// PAC rejects non-loopback and snapshots HKCU
	if badPAC := s.EnableSystemPACProxy("https://evil.example/a.pac", true); badPAC.Success {
		t.Fatalf("expected non-loopback PAC refusal")
	}
	mb.WriteRegString(RegHKCU, internetSettingsSubkey, "AutoConfigURL", "http://127.0.0.1:9999/old.pac")
	if okPAC := s.EnableSystemPACProxy("http://127.0.0.1:8770/proxy.pac", true); !okPAC.Success {
		t.Fatalf("EnableSystemPACProxy failed: %+v", okPAC)
	}
	if restPAC := s.RestoreSystemPACProxy(true); !restPAC.Success {
		t.Fatalf("RestoreSystemPACProxy failed: %+v", restPAC)
	}
	if cur, _, _ := mb.ReadRegString(RegHKCU, internetSettingsSubkey, "AutoConfigURL"); cur != "http://127.0.0.1:9999/old.pac" {
		t.Fatalf("PAC restore mismatch: got %q", cur)
	}

	// Optimizer keeps already-fast InitialRTO<=2000ms untouched, applies tuning, and rolls back if connectivity drops
	s.Runner = func(_ context.Context, name string, args ...string) CmdResult {
		if len(args) >= 4 && args[0] == "int" && args[1] == "tcp" && args[2] == "show" {
			return CmdResult{Code: 0, Stdout: "Initial RTO: 1000\nECN Capability: enabled\n"}
		}
		return CmdResult{Code: 0, Stdout: "Ok.\n"}
	}
	optOK := s.ApplyNetworkOptimizations(true)
	if !optOK.Success || optOK.Applied < 5 {
		t.Fatalf("ApplyNetworkOptimizations failed: %+v", optOK)
	}
	keptRTO := false
	for _, lg := range optOK.Logs {
		if strings.Contains(lg, "tcp_rto: kept (1000ms") {
			keptRTO = true
		}
	}
	if !keptRTO {
		t.Fatalf("expected optimizer to preserve InitialRTO=1000ms, logs=%v", optOK.Logs)
	}
	if rbOpt := s.RollbackNetworkOptimizations(true); !rbOpt.Success {
		t.Fatalf("RollbackNetworkOptimizations failed: %+v", rbOpt)
	}
	s.ProbeConnectivity = func() bool { return false }
	optRB := s.ApplyNetworkOptimizations(true)
	if optRB.Success || !optRB.RolledBack {
		t.Fatalf("expected optimizer Zero NetLoss rollback: %+v", optRB)
	}
	_ = cmdLog
	_ = json.Marshal
}

func TestLiveSocketsAuditOnHost(t *testing.T) {
	if testing.Short() {
		t.Skip("auditoría de sockets/ARP del host real: omitida en modo -short")
	}
	s := NewEndpointShield(t.TempDir())
	rep := s.RunAudit(nil)
	if rep.ThreatLevel == "" || len(rep.ActiveSockets) == 0 && rep.EstablishedConns > 0 {
		t.Fatalf("unexpected live audit report: %+v", rep)
	}
	if socks, err := ListLiveSockets(); err != nil || len(socks) == 0 {
		t.Fatalf("expected live sockets on host, err=%v count=%d", err, len(socks))
	}
	if rep.TempProcesses == nil || rep.CollectiveIPHits == nil || rep.Findings == nil || rep.ARP.Anomalies == nil {
		t.Fatalf("expected non-nil JSON slices in AuditReport: %+v", rep)
	}
}

func TestAutostartAndRollbackAll(t *testing.T) {
	dir := t.TempDir()
	s := NewEndpointShield(dir)
	s.OSName = "windows"
	s.Bridge = newMemBridge()
	s.ProbeConnectivity = func() bool { return true }
	s.Runner = func(_ context.Context, _ string, _ ...string) CmdResult { return CmdResult{Code: 0} }

	if on, _ := s.GetAutostartState(); on {
		t.Fatal("expected autostart initially off")
	}
	if res := s.SetAutostart(true, `C:\NetPulse.exe tray`, true); !res.Success || !res.Enabled {
		t.Fatalf("SetAutostart(true) failed: %+v", res)
	}
	if on, cmd := s.GetAutostartState(); !on || cmd != `C:\NetPulse.exe tray` {
		t.Fatalf("unexpected GetAutostartState: %v %q", on, cmd)
	}
	if res := s.SetAutostart(false, "", true); !res.Success {
		t.Fatalf("SetAutostart(false) failed: %+v", res)
	}
	if pac := s.EnableSystemPACProxy("http://127.0.0.1:8770/proxy.pac", true); !pac.Success {
		t.Fatalf("EnableSystemPACProxy failed: %+v", pac)
	}
	if opt := s.ApplyNetworkOptimizations(true); !opt.Success {
		t.Fatalf("ApplyNetworkOptimizations failed: %+v", opt)
	}
	if sim := s.RollbackAll(false); !sim.Success || !sim.Simulated || len(sim.Commands) < 2 {
		t.Fatalf("expected simulated RollbackAll plan, got %+v", sim)
	}
	if rb := s.RollbackAll(true); !rb.Success || !rb.RolledBack || len(rb.Commands) < 2 {
		t.Fatalf("RollbackAll failed: %+v", rb)
	}
}

func TestZeroTrustGatewayARPPinning(t *testing.T) {
	s := NewEndpointShield(t.TempDir())
	s.OSName = "windows"
	s.ListSockets = func() ([]SocketEntry, error) { return nil, nil }
	curSSID := "CorpNet5G"
	curMAC := "74-24-9f-36-d4-77"
	s.Runner = func(_ context.Context, name string, args ...string) CmdResult {
		line := name + " " + strings.Join(args, " ")
		switch {
		case strings.HasPrefix(line, "route print"):
			return CmdResult{Code: 0, Stdout: "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     25\n"}
		case strings.HasPrefix(line, "arp -a"):
			return CmdResult{Code: 0, Stdout: "  192.168.1.1           " + curMAC + "     dynamic\n"}
		case strings.HasPrefix(line, "netsh wlan show interfaces"):
			return CmdResult{Code: 0, Stdout: "Nombre : Wi-Fi\nEstado : conectado\nSSID : " + curSSID + "\nAutenticacion : WPA3-Personal\nCifrado : CCMP\nBanda : 5 GHz\nSenal : 96%\n"}
		case strings.HasPrefix(line, "netsh advfirewall"):
			return CmdResult{Code: 0, Stdout: "Domain Profile:\nState ON\nPrivate Profile:\nState ON\nPublic Profile:\nState ON\n"}
		default:
			return CmdResult{Code: 0}
		}
	}

	r1 := s.RunAudit(nil)
	if r1.ARP.GatewayPinStatus != "PINNED_NEW" || r1.ARP.PinnedGatewayMAC != curMAC || r1.ARP.SpoofingSuspected {
		t.Fatalf("expected initial PINNED_NEW, got %+v", r1.ARP)
	}
	r2 := s.RunAudit(nil)
	if r2.ARP.GatewayPinStatus != "MATCH" || r2.ThreatLevel != "LOW" {
		t.Fatalf("expected stable MATCH on repeat audit, got arp=%+v threat=%s", r2.ARP, r2.ThreatLevel)
	}

	// Roaming to a different SSID with the same 192.168.1.1 LAN IP must not trigger false positive.
	curSSID = "TravelCafe"
	curMAC = "aa-bb-cc-11-22-33"
	rRoam := s.RunAudit(nil)
	if rRoam.ARP.GatewayPinStatus != "PINNED_NEW" || rRoam.ARP.SpoofingSuspected {
		t.Fatalf("expected clean PINNED_NEW on different SSID, got %+v", rRoam.ARP)
	}

	// Silent MAC swap back on CorpNet5G (without duplicate ARP entry) must raise MISMATCH + ARP anomaly.
	curSSID = "CorpNet5G"
	curMAC = "de-ad-be-ef-00-01"
	rSpoof := s.RunAudit(nil)
	if rSpoof.ARP.GatewayPinStatus != "MISMATCH" || !rSpoof.ARP.SpoofingSuspected || rSpoof.RiskScore < 45 {
		t.Fatalf("expected MISMATCH & spoofing alert on spoofed gateway MAC, got arp=%+v risk=%d", rSpoof.ARP, rSpoof.RiskScore)
	}

	// Dry-run reset keeps pin; execute reset re-pins new legitimate router MAC.
	if sim := s.ResetGatewayPin(false); !sim.Success || !sim.Simulated {
		t.Fatalf("expected simulated gateway pin reset, got %+v", sim)
	}
	if rAfterSim := s.RunAudit(nil); rAfterSim.ARP.GatewayPinStatus != "MISMATCH" {
		t.Fatalf("expected simulated reset not to mutate baseline, got %+v", rAfterSim.ARP)
	}
	if rst := s.ResetGatewayPin(true); !rst.Success || rst.Command != curMAC {
		t.Fatalf("expected ResetGatewayPin(true) to re-pin %s, got %+v", curMAC, rst)
	}
	if rMatch := s.RunAudit(nil); rMatch.ARP.GatewayPinStatus != "MATCH" || rMatch.ARP.SpoofingSuspected {
		t.Fatalf("expected MATCH after router re-pin, got %+v", rMatch.ARP)
	}
}

func TestWildcardListenerClassificationAndTempProcess(t *testing.T) {
	s := NewEndpointShield(t.TempDir())
	s.OSName = "windows"
	s.Runner = func(_ context.Context, _ string, _ ...string) CmdResult { return CmdResult{Code: 0} }
	s.ListSockets = func() ([]SocketEntry, error) {
		return []SocketEntry{
			{Proto: "TCP", State: "LISTEN", LocalIP: "0.0.0.0", LocalPort: 135, PID: 800, Process: "svchost.exe"},
			{Proto: "TCP", State: "LISTEN", LocalIP: "0.0.0.0", LocalPort: 445, PID: 4, Process: "System"},
			{Proto: "TCP", State: "LISTEN", LocalIP: "::", LocalPort: 9222, PID: 1200, Process: "chrome.exe"},
			{Proto: "TCP", State: "LISTEN", LocalIP: "0.0.0.0", LocalPort: 3000, PID: 1201, Process: "node.exe"},
			{Proto: "TCP", State: "LISTEN", LocalIP: "0.0.0.0", LocalPort: 4444, PID: 9999, Process: "evil.exe", IsTempExe: true},
			{Proto: "TCP", State: "ESTABLISHED", LocalIP: "192.168.1.50", LocalPort: 51000, RemoteIP: "1.1.1.1", RemotePort: 443, PID: 1200, Process: "chrome.exe"},
		}, nil
	}
	rep := s.RunAudit(nil)
	if rep.WildcardListeners != 5 || len(rep.WildcardSample) != 5 {
		t.Fatalf("expected 5 wildcard listeners & sample, got count=%d sample=%d", rep.WildcardListeners, len(rep.WildcardSample))
	}
	if rep.WildcardSample[0].Process != "evil.exe" || rep.WildcardSample[1].Process != "chrome.exe" {
		t.Fatalf("expected temp -> non-system ordering in WildcardSample, got: %+v", rep.WildcardSample)
	}
	if len(rep.TempProcesses) != 1 || rep.TempProcesses[0].Process != "evil.exe" {
		t.Fatalf("expected temp wildcard listener captured in TempProcesses, got: %+v", rep.TempProcesses)
	}
	foundWild := ""
	for _, f := range rep.Findings {
		if f.Type == "exposed_wildcard_ports" {
			foundWild = f.Detail
		}
	}
	if !strings.Contains(foundWild, "evil.exe:4444") || !strings.Contains(foundWild, "chrome.exe:9222") {
		t.Fatalf("expected actionable wildcard detail listing non-system ports, got: %q", foundWild)
	}
}

func TestMultiOSECNL4SReadinessClassification(t *testing.T) {
	win := ParseWindowsTCPStack("ECN Capability: enabled\nInitial RTO: 1000\n", "Congestion Control Provider: bbr2\nEnable RACK: enabled\n")
	if !win.Available || win.Platform != "windows" || win.L4SReadiness != "CLASSIC_ECN_BBR" {
		t.Fatalf("expected Windows CLASSIC_ECN_BBR posture, got %+v", win)
	}
	winDis := ParseWindowsTCPStack("ECN Capability: disabled\n", "")
	if winDis.L4SReadiness != "ECN_DISABLED" {
		t.Fatalf("expected ECN_DISABLED on Windows, got %+v", winDis)
	}

	s := NewEndpointShield(t.TempDir())
	s.OSName = "linux"
	s.Runner = func(_ context.Context, _ string, _ ...string) CmdResult {
		return CmdResult{Code: 0, Stdout: "net.ipv4.tcp_ecn = 3\nnet.ipv4.tcp_congestion_control = prague\nnet.core.default_qdisc = dualpi2\n"}
	}
	lin := s.InspectTCPStack()
	if !lin.Available || lin.Platform != "linux" || lin.L4SReadiness != "L4S_PRAGUE_READY" || lin.DefaultQdisc != "dualpi2" {
		t.Fatalf("expected Linux L4S_PRAGUE_READY posture, got %+v", lin)
	}

	s.OSName = "darwin"
	s.Runner = func(_ context.Context, _ string, _ ...string) CmdResult {
		return CmdResult{Code: 0, Stdout: "net.inet.tcp.ecn_initiate_out: 1\nnet.inet.tcp.l4s: 1\n"}
	}
	mac := s.InspectTCPStack()
	if !mac.Available || mac.Platform != "darwin" || mac.L4SReadiness != "L4S_PRAGUE_READY" {
		t.Fatalf("expected macOS L4S_PRAGUE_READY posture, got %+v", mac)
	}
}

func TestParseWindowsDNSGlobalAndDNRReadiness(t *testing.T) {
	doh, ddr := ParseWindowsDNSGlobal("Configuración de DoH                : enabled\nConfiguración de DDR                : yes\n")
	if doh != "enabled" || ddr != "yes" {
		t.Fatalf("ES ParseWindowsDNSGlobal mismatch: doh=%q ddr=%q", doh, ddr)
	}
	doh2, ddr2 := ParseWindowsDNSGlobal("DoH setting : auto\nDDR setting : enabled\n")
	if doh2 != "auto" || ddr2 != "enabled" {
		t.Fatalf("EN ParseWindowsDNSGlobal mismatch: doh=%q ddr=%q", doh2, ddr2)
	}

	s := NewEndpointShield(t.TempDir())
	s.OSName = "windows"
	mb := newMemBridge()
	mb.WriteRegDWORD(RegHKLM, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`, "EnableAutoDoh", 2)
	mb.WriteRegDWORD(RegHKLM, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`, "EnableDnr", 1)
	s.Bridge = mb
	s.ActiveUpIfaces = func() []string { return []string{"Wi-Fi"} }
	s.Runner = func(_ context.Context, _ string, args ...string) CmdResult {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "show dnsservers"):
			return CmdResult{Code: 0, Stdout: "Configuration for interface \"Wi-Fi\"\nStatically Configured DNS Servers: 1.1.1.1\n"}
		case strings.Contains(joined, "show encryption"):
			return CmdResult{Code: 0, Stdout: "Encryption settings for 1.1.1.1\nDNS over HTTPS template: https://1.1.1.1/dns-query\nAuto-upgrade: yes\n"}
		case strings.Contains(joined, "show global"):
			return CmdResult{Code: 0, Stdout: "Configuración de DoH : enabled\nConfiguración de DDR : enabled\n"}
		default:
			return CmdResult{Code: 0}
		}
	}
	rd := s.InspectEncryptedDNSReadiness()
	if rd.DNRStatus != "DNR_AND_DOH_READY" || !rd.ActiveDNSEncryptd || rd.WindowsGlobalDDR != "enabled" {
		t.Fatalf("expected DNR_AND_DOH_READY posture, got %+v", rd)
	}
}

func TestParseWindowsWLANDriversWiFi7MLOAndPMF(t *testing.T) {
	esAC := `Tipos de radio admitidos    : 802.11n 802.11g 802.11ac 802.11a
Protección de trama de administración de 802.11w habilitada: Sí
Número de bandas admitidas: 2
                            2,4 GHz [0 MHz]
                            5 GHz [0 MHz]`
	c1 := ParseWindowsWLANDrivers(esAC)
	if c1 == nil || c1.MaxWiFiGen != "Wi-Fi 5" || !c1.PMF80211wEnabled || c1.SupportsWiFi7MLO || len(c1.Bands) != 2 {
		t.Fatalf("unexpected ES AC driver caps: %+v", c1)
	}

	enBE := "Radio types supported : 802.11ax 802.11be\n802.11w Management Frame Protection supported: Yes\n2.4 GHz\n5 GHz\n6 GHz\n"
	c2 := ParseWindowsWLANDrivers(enBE)
	if c2 == nil || c2.MaxWiFiGen != "Wi-Fi 7" || !c2.Supports6GHz || !c2.SupportsWiFi7MLO || !c2.PMF80211wEnabled {
		t.Fatalf("expected Wi-Fi 7 MLO + 6 GHz + 802.11w PMF caps, got %+v", c2)
	}

	s := NewEndpointShield(t.TempDir())
	s.OSName = "windows"
	s.Runner = func(_ context.Context, _ string, args ...string) CmdResult {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "show interfaces"):
			return CmdResult{Code: 0, Stdout: "Name : Wi-Fi\nState : connected\nSSID : Test7\nRadio type : 802.11be\nAuthentication : WPA3-Personal\nCipher : GCMP\nSignal : 95%\n"}
		case strings.Contains(j, "show drivers"):
			return CmdResult{Code: 0, Stdout: enBE}
		default:
			return CmdResult{Code: 0}
		}
	}
	_, wifi := s.InspectHostPerimeter()
	if !wifi.Available || wifi.DriverCaps == nil || !wifi.DriverCaps.SupportsWiFi7MLO || !wifi.DriverCaps.PMF80211wEnabled {
		t.Fatalf("expected InspectHostPerimeter to attach WiFi7 MLO driver caps, got %+v", wifi)
	}
}

func TestNICOffloadUDPRSCAndEthtoolClassification(t *testing.T) {
	s := NewEndpointShield(t.TempDir())
	s.OSName = "windows"
	s.Runner = func(_ context.Context, _ string, args ...string) CmdResult {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "tcp show global"):
			return CmdResult{Code: 0, Stdout: "Funcionalidad de ECN: enabled\nFusión de segmento de recepción (RSC): enabled\nRTO inicial: 1000\n"}
		case strings.Contains(j, "tcp show supplemental"):
			return CmdResult{Code: 0, Stdout: "Proveedor de control de congestión: cubic\n"}
		case strings.Contains(j, "udp show global"):
			return CmdResult{Code: 0, Stdout: "Estado de descarga de recepción               : enabled\n"}
		default:
			return CmdResult{Code: 0}
		}
	}
	wSt := s.InspectTCPStack()
	if !wSt.Available || wSt.UDPRSC != "enabled" || !strings.Contains(wSt.OffloadAdvisory, "Coalescing NIC activo") {
		t.Fatalf("expected Windows UDP URO/RSC offload inspection, got %+v", wSt)
	}

	s.OSName = "linux"
	s.ActiveUpIfaces = func() []string { return []string{"eth0"} }
	s.HasBinary = func(n string) bool { return n == "ethtool" }
	s.Runner = func(_ context.Context, name string, _ ...string) CmdResult {
		if name == "ethtool" {
			return CmdResult{Code: 0, Stdout: "generic-receive-offload: off\ngeneric-segmentation-offload: on\n"}
		}
		return CmdResult{Code: 0, Stdout: "net.ipv4.tcp_ecn = 3\nnet.ipv4.tcp_congestion_control = prague\nnet.core.default_qdisc = dualpi2\n"}
	}
	lSt := s.InspectTCPStack()
	if !lSt.Available || lSt.UDPRSC != "gro:off" || lSt.UDPUSO != "gso:on" || !strings.Contains(lSt.OffloadAdvisory, "bajo jitter") {
		t.Fatalf("expected Linux ethtool offload inspection, got %+v", lSt)
	}
}

func TestMultiOSPacingAccECNAndL4SPlans(t *testing.T) {
	w := ParseWindowsTCPStack(
		"Funcionalidad de ECN: enabled\nHyStart: enabled\nReducción de tasa proporcional: enabled\nPerfil de velocidad: off\nRTO inicial: 1000\n",
		"Proveedor de control de congestión: cubic\n",
	)
	if !w.Available || w.PacingProfile != "off" || w.HyStart != "enabled" || w.PRR != "enabled" || !strings.Contains(w.L4SNote, "pacingprofile=slowstart") {
		t.Fatalf("expected Spanish Windows TCP pacing/PRR/HyStart parse, got %+v", w)
	}

	mac := ParseDarwinTCPStack("net.inet.tcp.ecn_initiate_out: 1\nnet.inet.tcp.l4s: 0\nnet.inet.tcp.accurate_ecn: 1\n")
	if !mac.Available || mac.L4SReadiness != "ACCECN_READY" || !strings.Contains(mac.ECNSysctl, "accecn=1") {
		t.Fatalf("expected macOS AccECN readiness, got %+v", mac)
	}

	shWin := NewEndpointShield(t.TempDir())
	shWin.OSName = "windows"
	if planW := shWin.GenerateOptimizationPlan(); len(planW.Steps) < 9 || planW.Steps[4].ID != "tcp_pacing" {
		t.Fatalf("expected tcp_pacing in Windows optimization plan, got %+v", planW.Steps)
	}
	shLin := NewEndpointShield(t.TempDir())
	shLin.OSName = "linux"
	if planL := shLin.GenerateOptimizationPlan(); len(planL.Steps) < 3 || planL.Steps[2].ID != "tcp_ecn_linux" {
		t.Fatalf("expected tcp_ecn_linux in Linux optimization plan, got %+v", planL.Steps)
	}
	shMac := NewEndpointShield(t.TempDir())
	shMac.OSName = "darwin"
	if planM := shMac.GenerateOptimizationPlan(); len(planM.Steps) != 2 || planM.Steps[1].ID != "darwin_accecn" {
		t.Fatalf("expected darwin_accecn in Darwin optimization plan, got %+v", planM.Steps)
	}
}
