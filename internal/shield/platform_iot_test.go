package shield

import (
	"context"
	"strings"
	"testing"
)

func TestMultiOSPlatformDetectionAndUnixParsers(t *testing.T) {
	cros := DetectPlatformFromInputs("linux", "amd64", "Debian", "Linux penguin ChromiumOS", true, true)
	if cros.Variant != "chromeos_crostini" || !cros.IsContainer {
		t.Fatalf("expected chromeos_crostini detection, got %+v", cros)
	}
	mac := DetectPlatformFromInputs("darwin", "arm64", "", "", false, false)
	if mac.Variant != "macos" || mac.SupportsWintun {
		t.Fatalf("expected macos variant, got %+v", mac)
	}

	if gw := ParseDefaultGatewayOutput("darwin", "   route to: default\n   gateway: 192.168.1.1\n interface: en0\n"); gw != "192.168.1.1" {
		t.Fatalf("expected darwin gateway 192.168.1.1, got %q", gw)
	}
	ipNeigh := "192.168.1.1 dev eth0 lladdr 74:24:9f:36:d4:77 REACHABLE\n192.168.1.55 dev eth0 lladdr f0:98:9d:11:22:33 STALE\n"
	arp := ParseARPOutput(ipNeigh)
	if arp.NeighborsCount != 2 || arp.Neighbors[0].MAC != "74-24-9f-36-d4-77" {
		t.Fatalf("expected Linux ip neigh parsed cleanly, got %+v", arp)
	}

	fwMac := ParseUnixFirewallOutput("darwin", "Status: Enabled for 10 seconds")
	fwLin := ParseUnixFirewallOutput("linux", "Status: active\n")
	if !fwMac.AllEnabled || !fwLin.AllEnabled {
		t.Fatalf("expected enabled Unix firewalls, mac=%+v linux=%+v", fwMac, fwLin)
	}
	wLin := ParseUnixWiFiOutput("linux", "no:OtherNet:40:WPA2\nyes:Home5G:88:WPA3\n")
	wMac := ParseUnixWiFiOutput("darwin", "     agrCtlRSSI: -48\n            SSID: OfficeAir\n       link auth: wpa2-psk\n         channel: 149,80\n")
	if !wLin.Connected || wLin.Primary.SSID != "Home5G" || !wMac.Connected || wMac.Primary.Band != "5 GHz" {
		t.Fatalf("unexpected Unix WiFi parse linux=%+v mac=%+v", wLin, wMac)
	}
}

func TestLANIoTClassificationSSDPAndADB(t *testing.T) {
	hosts := DeriveSubnetSweepHosts("192.168.1.50")
	if len(hosts) != 253 {
		t.Fatalf("expected 253 sweep hosts, got %d", len(hosts))
	}
	if bad := DeriveSubnetSweepHosts("8.8.8.8"); len(bad) != 0 {
		t.Fatalf("expected non-private IP excluded from sweep, got %d", len(bad))
	}

	rawSSDP := "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.77:8008/ssdp/device-desc.xml\r\nSERVER: Linux/3.14 UPnP/1.0 Chromecast/1.0\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n"
	sd, ok := ParseSSDPResponse(rawSSDP, "192.168.1.77")
	if !ok || sd.FriendlyHint != "SMART_TV_IOT" {
		t.Fatalf("expected SMART_TV_IOT SSDP parse, got ok=%v sd=%+v", ok, sd)
	}

	rep := ClassifyLANDevices([]ARPNeighbor{
		{IP: "192.168.1.1", MAC: "74-24-9f-36-d4-77"},
		{IP: "192.168.1.65", MAC: "f0-98-9d-11:22:33"},
		{IP: "192.168.1.77", MAC: "0c-79-55-dd-ee-ff"},
	}, []SSDPDevice{sd}, "192.168.1.1")
	if rep.DevicesCount != 3 || rep.IoTCount != 1 || rep.MobileCount != 1 {
		t.Fatalf("unexpected LAN classification counts: %+v", rep)
	}

	adbRaw := "List of devices attached\nemulator-5554          device product:sdk_gphone model:Pixel_8\nXYZ999                 unauthorized\n"
	devs := ParseADBDevicesOutput(adbRaw)
	if len(devs) != 1 || !strings.Contains(devs[0], "Pixel_8") {
		t.Fatalf("expected 1 authorized ADB device, got %+v", devs)
	}
	adb := InspectADBDevices(context.Background(), func(_ context.Context, name string, args ...string) CmdResult {
		return CmdResult{Code: 0, Stdout: adbRaw}
	}, func(n string) bool { return n == "adb" })
	if !adb.Available || adb.Status != "CONNECTED" || len(adb.Devices) != 1 {
		t.Fatalf("unexpected ADB status: %+v", adb)
	}
}

func TestUnixEncryptedDNSAndResolvectlScutilParsers(t *testing.T) {
	resStatus := `Link 2 (wlan0)
Current Scopes: DNS
Current DNS Server: 1.1.1.1
       DNS Servers: 1.1.1.1 9.9.9.9
DNSOverTLS setting: yes`
	srvs, st, enc := ParseLinuxResolvectlStatus(resStatus, "")
	if !enc || st != "LINUX_DOT_STRICT" || len(srvs) != 2 || srvs[0] != "1.1.1.1" {
		t.Fatalf("expected LINUX_DOT_STRICT parse, got srvs=%v st=%s enc=%v", srvs, st, enc)
	}
	srvsFb, stFb, encFb := ParseLinuxResolvectlStatus("", "nameserver 192.168.1.1\n")
	if encFb || stFb != "LINUX_PLAINTEXT" || len(srvsFb) != 1 {
		t.Fatalf("expected /etc/resolv.conf fallback parse, got srvs=%v st=%s enc=%v", srvsFb, stFb, encFb)
	}
	dSrvs, dSt := ParseDarwinScutilDNS("resolver #1\n  nameserver[0] : 1.1.1.1\n  nameserver[1] : 2606:4700:4700::1111\n")
	if dSt != "DARWIN_RESOLVER_ACTIVE" || len(dSrvs) != 2 {
		t.Fatalf("expected Darwin scutil parse, got srvs=%v st=%s", dSrvs, dSt)
	}

	s := NewEndpointShield(t.TempDir())
	s.OSName = "linux"
	s.HasBinary = func(n string) bool { return n == "resolvectl" }
	s.Runner = func(_ context.Context, _ string, _ ...string) CmdResult { return CmdResult{Code: 0, Stdout: resStatus} }
	linReady := s.InspectEncryptedDNSReadiness()
	if linReady.DNRStatus != "LINUX_DOT_STRICT" || !linReady.ActiveDNSEncryptd {
		t.Fatalf("expected Linux strict DoT readiness, got %+v", linReady)
	}

	s.OSName = "darwin"
	s.Runner = func(_ context.Context, _ string, _ ...string) CmdResult { return CmdResult{Code: 0, Stdout: "nameserver[0] : 9.9.9.9\n"} }
	macReady := s.InspectEncryptedDNSReadiness()
	if macReady.DNRStatus != "DARWIN_RESOLVER_ACTIVE" || len(macReady.ActiveDNSServers) != 1 {
		t.Fatalf("expected Darwin resolver readiness, got %+v", macReady)
	}
}
