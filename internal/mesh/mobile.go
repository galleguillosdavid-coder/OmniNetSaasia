package mesh

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strings"
)

// SASVerification provides human-verifiable 6-digit + 4-emoji out-of-band pairing codes (Ipv7/0.5).
type SASVerification struct {
	NumericCode string   `json:"numeric_code"`
	Emojis      []string `json:"emojis"`
	EmojiString string   `json:"emoji_string"`
}

// MobileOnboardingBundle carries ready-to-import profiles for iPhone/iPad/AirPad, Android, ChromeOS, and desktop.
type MobileOnboardingBundle struct {
	NodeID           string          `json:"node_id"`
	SAS              SASVerification `json:"sas"`
	AppleMobileCfg   string          `json:"apple_mobileconfig"`
	AndroidGuide     map[string]any  `json:"android"`
	ChromeOSGuide    map[string]any  `json:"chromeos"`
	WireGuardPQCConf string          `json:"wireguard_conf,omitempty"`
}

var sasEmojiPalette = [16]string{
	"🛡️", "⚡", "📡", "🔐", "🔑", "🌐", "🛰️", "💎",
	"🔥", "🌊", "🧭", "🛸", "🦅", "🔋", "🧬", "🪐",
}

// ComputeSASOOB derives a deterministic 6-digit + 4-emoji out-of-band pairing code for MitM-free verification.
func ComputeSASOOB(nodeID, peerPubHex, nonce string) SASVerification {
	sum := sha256.Sum256([]byte("netpulse-sas-v1|" + strings.TrimSpace(nodeID) + "|" + strings.TrimSpace(peerPubHex) + "|" + strings.TrimSpace(nonce)))
	num := binary.BigEndian.Uint32(sum[:4]) % 1000000
	code := fmt.Sprintf("%03d-%03d", num/1000, num%1000)
	emojis := make([]string, 4)
	for i := 0; i < 4; i++ {
		emojis[i] = sasEmojiPalette[sum[4+i]%16]
	}
	return SASVerification{NumericCode: code, Emojis: emojis, EmojiString: strings.Join(emojis, " ")}
}

func xmlEsc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(strings.TrimSpace(s)))
	return b.String()
}

const appleDoHConfigTpl = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>DNSSettings</key>
			<dict>
				<key>DNSProtocol</key>
				<string>HTTPS</string>
				<key>ServerAddresses</key>
				<array>%s
				</array>
				<key>ServerURL</key>
				<string>%s</string>
			</dict>
			<key>PayloadDescription</key>
			<string>DNS cifrado HTTPS DoH para iPhone, iPad, AirPad y macOS (NetPulse).</string>
			<key>PayloadDisplayName</key>
			<string>%s</string>
			<key>PayloadIdentifier</key>
			<string>org.netpulse.dns.managed</string>
			<key>PayloadType</key>
			<string>com.apple.dnsSettings.managed</string>
			<key>PayloadUUID</key>
			<string>9B2D7A41-6C5E-4F90-8E22-112233445566</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadIdentifier</key>
	<string>org.netpulse.profile</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>7C1E5F10-4D2A-4A31-9B11-AABBCCDDEEFF</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>`

// BuildAppleMobileConfig builds an iOS/iPadOS/AirPad/macOS DoH profile (`com.apple.dnsSettings.managed`).
func BuildAppleMobileConfig(profileName, dohURL string, serverIPs []string) string {
	if strings.TrimSpace(profileName) == "" {
		profileName = "NetPulse Cibersegurito DoH"
	}
	if strings.TrimSpace(dohURL) == "" {
		dohURL = "https://cloudflare-dns.com/dns-query"
	}
	if len(serverIPs) == 0 {
		serverIPs = []string{"1.1.1.1", "1.0.0.1"}
	}
	var ipItems strings.Builder
	for _, ip := range serverIPs {
		if clean := strings.TrimSpace(ip); clean != "" {
			ipItems.WriteString("\n\t\t\t\t\t<string>" + xmlEsc(clean) + "</string>")
		}
	}
	escName := xmlEsc(profileName)
	return fmt.Sprintf(appleDoHConfigTpl, ipItems.String(), xmlEsc(dohURL), escName, escName)
}

// BuildMobileOnboardingBundle builds multi-device setup data for iOS/iPadOS, Android, ChromeOS, and WireGuard PQC.
func BuildMobileOnboardingBundle(id *NodeIdentity, dohURL, dotHost, wgConf, nonce string) MobileOnboardingBundle {
	if strings.TrimSpace(dotHost) == "" {
		dotHost = "one.one.one.one"
	}
	nodeID, pubHex := "offline", ""
	if id != nil {
		nodeID, pubHex = id.NodeID, hex.EncodeToString(id.EdPub)
	}
	return MobileOnboardingBundle{
		NodeID:         nodeID,
		SAS:            ComputeSASOOB(nodeID, pubHex, nonce),
		AppleMobileCfg: BuildAppleMobileConfig("NetPulse Cibersegurito DoH", dohURL, nil),
		AndroidGuide: map[string]any{
			"private_dns_hostname": dotHost,
			"steps": []string{
				"Ajustes -> Red e internet -> DNS privado -> Nombre de host del proveedor: " + dotHost,
				"Opcional sin root por USB/ADB: adb reverse tcp:8770 tcp:8770 para abrir Dashboard en el teléfono.",
			},
		},
		ChromeOSGuide: map[string]any{
			"crostini_binary": "GOOS=linux GOARCH=amd64 netpulse serve",
			"steps": []string{
				"En Crostini (Linux en Chromebook): ejecutar ./netpulse serve y habilitar reenvío de puertos 8770/1080.",
				"En ChromeOS Ajustes -> Seguridad -> Usar DNS seguro (DoH).",
			},
		},
		WireGuardPQCConf: wgConf,
	}
}
