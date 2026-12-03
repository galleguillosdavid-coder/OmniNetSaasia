package shield

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// SSDPDevice captures a LAN UPnP/SSDP service discovery response.
type SSDPDevice struct {
	IP           string `json:"ip"`
	Location     string `json:"location,omitempty"`
	Server       string `json:"server,omitempty"`
	ST           string `json:"st,omitempty"`
	USN          string `json:"usn,omitempty"`
	FriendlyHint string `json:"friendly_hint,omitempty"`
}

// LANDeviceClass summarizes vendor, category, and IoT isolation advice for one LAN endpoint.
type LANDeviceClass struct {
	IP         string   `json:"ip"`
	MAC        string   `json:"mac,omitempty"`
	Vendor     string   `json:"vendor"`
	Category   string   `json:"category"` // ROUTER, PHONE_TABLET, SMART_TV_IOT, PC_WORKSTATION, UNKNOWN
	Services   []string `json:"services,omitempty"`
	RiskNote   string   `json:"risk_note,omitempty"`
	IsolateIoT bool     `json:"isolate_iot"`
}

// ADBStatus reports read-only Android Debug Bridge presence and connected mobile devices without root.
type ADBStatus struct {
	Available bool     `json:"available"`
	Binary    string   `json:"binary,omitempty"`
	Status    string   `json:"status"`
	Devices   []string `json:"devices"`
	WiFiHint  string   `json:"wifi_hint,omitempty"`
}

// LANIotReport unifies concurrent ARP prewarm, SSDP discovery, vendor classification, IoT advice, and ADB state.
type LANIotReport struct {
	PrewarmedHosts  int              `json:"prewarmed_hosts"`
	GatewayIP       string           `json:"gateway_ip,omitempty"`
	DevicesCount    int              `json:"devices_count"`
	IoTCount        int              `json:"iot_count"`
	MobileCount     int              `json:"mobile_count"`
	Devices         []LANDeviceClass `json:"devices"`
	SSDPServices    []SSDPDevice     `json:"ssdp_services"`
	ADB             ADBStatus        `json:"adb"`
	SegmentationTip string           `json:"segmentation_tip"`
}

var ouiVendors = map[string]struct{ vendor, cat string }{
	"74-24-9f": {"TP-Link", "ROUTER"},
	"f4-f2-6d": {"TP-Link", "ROUTER"},
	"50-c7-bf": {"TP-Link", "SMART_TV_IOT"},
	"04-d4-c4": {"ASUS", "ROUTER"},
	"2c-fd-a1": {"ASUS", "PC_WORKSTATION"},
	"a4-77-33": {"Google / Nest", "SMART_TV_IOT"},
	"f8-ed-fc": {"Xiaomi / Mobile", "PHONE_TABLET"},
	"64-cc-2e": {"Xiaomi", "PHONE_TABLET"},
	"0c-79-55": {"Samsung", "PHONE_TABLET"},
	"cc-6e-a4": {"Samsung", "SMART_TV_IOT"},
	"f0-98-9d": {"Apple", "PHONE_TABLET"},
	"dc-a6-32": {"Raspberry Pi", "SMART_TV_IOT"},
	"24-0a-c4": {"Espressif IoT", "SMART_TV_IOT"},
	"b8-27-eb": {"Raspberry Pi", "SMART_TV_IOT"},
}

// DeriveSubnetSweepHosts builds the /24 unicast host list excluding localIP itself.
func DeriveSubnetSweepHosts(localIP string) []string {
	addr, err := netip.ParseAddr(strings.TrimSpace(localIP))
	if err != nil || !addr.Is4() || !addr.IsPrivate() {
		return nil
	}
	b := addr.As4()
	out := make([]string, 0, 253)
	for host := 1; host <= 254; host++ {
		if byte(host) == b[3] {
			continue
		}
		out = append(out, netip.AddrFrom4([4]byte{b[0], b[1], b[2], byte(host)}).String())
	}
	return out
}

func firstPrivateIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if in, ok := a.(*net.IPNet); ok && in.IP != nil {
			if ip4 := in.IP.To4(); ip4 != nil {
				na := netip.AddrFrom4([4]byte(ip4))
				if na.IsPrivate() && !na.IsLoopback() {
					return na.String()
				}
			}
		}
	}
	return ""
}

// PrewarmARPTable concurrently pokes /24 LAN hosts over UDP discard so the OS ARP cache populates quickly.
func PrewarmARPTable(ctx context.Context, localIP string) int {
	if strings.TrimSpace(localIP) == "" {
		localIP = firstPrivateIPv4()
	}
	hosts := DeriveSubnetSweepHosts(localIP)
	if len(hosts) == 0 {
		return 0
	}
	subCtx, cancel := context.WithTimeout(ctx, 420*time.Millisecond)
	defer cancel()
	jobs := make(chan string, len(hosts))
	for _, h := range hosts {
		jobs <- h
	}
	close(jobs)
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: 80 * time.Millisecond}
			for ip := range jobs {
				if subCtx.Err() != nil {
					return
				}
				if c, err := d.DialContext(subCtx, "udp", net.JoinHostPort(ip, "9")); err == nil {
					_, _ = c.Write([]byte{0})
					_ = c.Close()
				}
			}
		}()
	}
	wg.Wait()
	return len(hosts)
}

// ParseSSDPResponse parses one UPnP/SSDP M-SEARCH HTTP-like reply cleanly.
func ParseSSDPResponse(raw, srcIP string) (SSDPDevice, bool) {
	if !strings.Contains(strings.ToUpper(raw), "HTTP/1.") {
		return SSDPDevice{}, false
	}
	dev := SSDPDevice{IP: strings.TrimSpace(srcIP)}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val := strings.TrimSpace(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "LOCATION":
			dev.Location = val
		case "SERVER":
			dev.Server = val
		case "ST":
			dev.ST = val
		case "USN":
			dev.USN = val
		}
	}
	hint := strings.ToLower(dev.Server + " " + dev.ST)
	switch {
	case strings.Contains(hint, "internetgateway") || strings.Contains(hint, "wanipconnection") || strings.Contains(hint, "router"):
		dev.FriendlyHint = "ROUTER"
	case strings.Contains(hint, "mediarenderer") || strings.Contains(hint, "dial") || strings.Contains(hint, "chromecast") || strings.Contains(hint, "airplay") || strings.Contains(hint, "roku"):
		dev.FriendlyHint = "SMART_TV_IOT"
	case dev.Server != "" || dev.ST != "":
		dev.FriendlyHint = "UPNP_DEVICE"
	}
	return dev, dev.IP != "" && (dev.Server != "" || dev.ST != "" || dev.Location != "")
}

// DiscoverSSDPDevices sends one UDP multicast M-SEARCH (239.255.255.250:1900) and collects replies.
func DiscoverSSDPDevices(ctx context.Context, timeout time.Duration) []SSDPDevice {
	if timeout <= 0 {
		timeout = 700 * time.Millisecond
	}
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return []SSDPDevice{}
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(timeout))
	req := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
	mcast := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	_, _ = pc.WriteTo([]byte(req), mcast)

	out := []SSDPDevice{}
	seen := map[string]bool{}
	buf := make([]byte, 2048)
	for ctx.Err() == nil && len(out) < 32 {
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil {
			break
		}
		srcIP, _, _ := net.SplitHostPort(addr.String())
		if dev, ok := ParseSSDPResponse(string(buf[:n]), srcIP); ok {
			key := dev.IP + "|" + dev.ST
			if !seen[key] {
				seen[key] = true
				out = append(out, dev)
			}
		}
	}
	return out
}

func classifyLANDevice(n ARPNeighbor, ssdpRows []SSDPDevice, gatewayIP string) LANDeviceClass {
	vendor, cat := "Desconocido", "UNKNOWN"
	if len(n.MAC) >= 8 {
		if row, ok := ouiVendors[strings.ToLower(n.MAC[:8])]; ok {
			vendor, cat = row.vendor, row.cat
		}
	}
	var svcs []string
	for _, sd := range ssdpRows {
		if sd.ST != "" {
			svcs = append(svcs, sd.ST)
		}
		if sd.FriendlyHint == "SMART_TV_IOT" {
			cat = "SMART_TV_IOT"
		} else if cat == "UNKNOWN" && sd.FriendlyHint == "ROUTER" {
			cat = "ROUTER"
		}
	}
	if n.IP == gatewayIP && gatewayIP != "" {
		cat = "ROUTER"
	}
	isolate, note := cat == "SMART_TV_IOT", ""
	if isolate {
		note = "Aislar en Wi-Fi Invitados/VLAN IoT sin acceso a PC ni SMB :445."
	} else if cat == "PHONE_TABLET" {
		note = "Protegible vía DNS Guard / .mobileconfig (iOS/iPadOS) o Private DNS (Android)."
	}
	return LANDeviceClass{
		IP: n.IP, MAC: n.MAC, Vendor: vendor, Category: cat,
		Services: svcs, RiskNote: note, IsolateIoT: isolate,
	}
}

// ClassifyLANDevices merges ARP MAC vendors and SSDP fingerprints into IoT/Mobile/Router posture.
func ClassifyLANDevices(neighbors []ARPNeighbor, ssdp []SSDPDevice, gatewayIP string) LANIotReport {
	ssdpByIP := map[string][]SSDPDevice{}
	for _, s := range ssdp {
		ssdpByIP[s.IP] = append(ssdpByIP[s.IP], s)
	}
	devices := make([]LANDeviceClass, 0, len(neighbors))
	iotCount, mobileCount := 0, 0
	for _, n := range neighbors {
		dev := classifyLANDevice(n, ssdpByIP[n.IP], gatewayIP)
		if dev.IsolateIoT {
			iotCount++
		} else if dev.Category == "PHONE_TABLET" {
			mobileCount++
		}
		devices = append(devices, dev)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].IP < devices[j].IP })
	tip := fmt.Sprintf("Red LAN analizada (%d equipos, %d IoT, %d móvil/tablet).", len(devices), iotCount, mobileCount)
	if iotCount > 0 {
		tip += " Mueve TVs/IoT a red Invitados y activa DarkNode en tu PC."
	}
	return LANIotReport{
		GatewayIP: gatewayIP, DevicesCount: len(devices), IoTCount: iotCount, MobileCount: mobileCount,
		Devices: devices, SSDPServices: ssdp, SegmentationTip: tip,
	}
}

// ParseADBDevicesOutput extracts attached Android device serials/models from `adb devices -l`.
func ParseADBDevicesOutput(raw string) []string {
	var devs []string
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "List of devices") || strings.HasPrefix(t, "*") {
			continue
		}
		if fields := strings.Fields(t); len(fields) >= 2 && fields[1] == "device" {
			devs = append(devs, t)
		}
	}
	return devs
}

// InspectADBDevices checks read-only Android `adb` telemetry without root or device mutation.
func InspectADBDevices(ctx context.Context, runner CmdRunner, hasBinary func(string) bool) ADBStatus {
	bin := ""
	if hasBinary != nil && hasBinary("adb") {
		bin = "adb"
	} else {
		for _, cand := range []string{`platform-tools\adb.exe`, `..\platform-tools\adb.exe`, `C:\Users\Frondabrick\Desktop\dvd\platform-tools\adb.exe`} {
			if _, err := os.Stat(cand); err == nil {
				bin = cand
				break
			}
		}
	}
	if bin == "" {
		return ADBStatus{Available: false, Status: "ADB_NOT_FOUND", Devices: []string{}}
	}
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res := runner(subCtx, bin, "devices", "-l")
	devs := ParseADBDevicesOutput(res.Stdout)
	st := "NO_DEVICE"
	if len(devs) > 0 {
		st = "CONNECTED"
	}
	return ADBStatus{Available: true, Binary: filepath.Base(bin), Status: st, Devices: devs}
}

// ScanLANAndIoT executes ARP prewarm, ARP radar, SSDP/UPnP discovery, IoT classification, and optional ADB probe.
func (s *EndpointShield) ScanLANAndIoT(ctx context.Context, prewarm, withSSDP bool) LANIotReport {
	warmed := 0
	if prewarm {
		warmed = PrewarmARPTable(ctx, "")
	}
	arp := s.AuditARPTable()
	ssdp := []SSDPDevice{}
	if withSSDP {
		ssdp = DiscoverSSDPDevices(ctx, 650*time.Millisecond)
	}
	rep := ClassifyLANDevices(arp.Neighbors, ssdp, arp.GatewayIP)
	rep.PrewarmedHosts = warmed
	rep.ADB = InspectADBDevices(ctx, s.Runner, s.HasBinary)
	return rep
}
