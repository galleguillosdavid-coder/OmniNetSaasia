package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

// TLSClientHelloInfo captures parsed ClientHello metadata required by FoxIO JA4.
type TLSClientHelloInfo struct {
	TLSVersion string   `json:"tls_version"` // "13", "12", "11", "10"
	SNI        string   `json:"sni,omitempty"`
	HasSNI     bool     `json:"has_sni"`
	ALPN       string   `json:"alpn,omitempty"`
	Ciphers    []uint16 `json:"ciphers"`
	Extensions []uint16 `json:"extensions"`
	SigAlgs    []uint16 `json:"sig_algs,omitempty"`
}

// JA4Observation stores a computed TLS ClientHello JA4 fingerprint and risk verdict.
type JA4Observation struct {
	Timestamp  int64  `json:"timestamp"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	SNI        string `json:"sni,omitempty"`
	ALPN       string `json:"alpn,omitempty"`
	TLSVersion string `json:"tls_version"`
	JA4        string `json:"ja4"`
	JA4A       string `json:"ja4_a"`
	JA4B       string `json:"ja4_b"`
	JA4C       string `json:"ja4_c"`
	Risk       string `json:"risk"` // LOW, MEDIUM, HIGH
	Summary    string `json:"summary"`
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && byte(v>>8) == byte(v)
}

func tlsVersionTag(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	default:
		return "00"
	}
}

func parseTLSExtensions(extBytes []byte, info *TLSClientHelloInfo) {
	var maxSupported uint16
	pos := 0
	for pos+4 <= len(extBytes) {
		etype := binary.BigEndian.Uint16(extBytes[pos : pos+2])
		elen := int(binary.BigEndian.Uint16(extBytes[pos+2 : pos+4]))
		pos += 4
		if pos+elen > len(extBytes) {
			break
		}
		val := extBytes[pos : pos+elen]
		pos += elen
		if !isGREASE(etype) {
			info.Extensions = append(info.Extensions, etype)
		}
		applyTLSExtValue(etype, val, info, &maxSupported)
	}
	if maxSupported != 0 {
		info.TLSVersion = tlsVersionTag(maxSupported)
	}
}

func applyTLSExtValue(etype uint16, val []byte, info *TLSClientHelloInfo, maxVer *uint16) {
	switch etype {
	case 0x0000:
		if len(val) >= 5 && int(binary.BigEndian.Uint16(val[0:2]))+2 <= len(val) && val[2] == 0x00 {
			nlen := int(binary.BigEndian.Uint16(val[3:5]))
			if 5+nlen <= len(val) && nlen > 0 {
				info.HasSNI, info.SNI = true, string(val[5:5+nlen])
			}
		}
	case 0x0010:
		if len(val) >= 3 && info.ALPN == "" {
			plen := int(val[2])
			if 3+plen <= len(val) && plen > 0 {
				info.ALPN = string(val[3 : 3+plen])
			}
		}
	case 0x002b:
		for i := 1; len(val) >= 3 && i+1 <= int(val[0]) && i+1 < len(val); i += 2 {
			if ver := binary.BigEndian.Uint16(val[i : i+2]); !isGREASE(ver) && ver > *maxVer {
				*maxVer = ver
			}
		}
	case 0x000d:
		for i := 2; len(val) >= 4 && i+1 < 2+int(binary.BigEndian.Uint16(val[0:2])) && i+1 < len(val); i += 2 {
			if sa := binary.BigEndian.Uint16(val[i : i+2]); !isGREASE(sa) {
				info.SigAlgs = append(info.SigAlgs, sa)
			}
		}
	}
}

// ParseTLSClientHello parses a TLS ClientHello record or handshake payload safely.
func ParseTLSClientHello(raw []byte) (TLSClientHelloInfo, bool) {
	var out TLSClientHelloInfo
	if len(raw) < 42 {
		return out, false
	}
	hs := raw
	if raw[0] == 0x16 {
		if len(raw) < 9 || raw[1] != 0x03 {
			return out, false
		}
		hs = raw[5:]
	}
	if len(hs) < 38 || hs[0] != 0x01 {
		return out, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 34 || len(hs) < 4+34 {
		return out, false
	}
	limit := min(len(hs), 4+hsLen)
	out.TLSVersion = tlsVersionTag(binary.BigEndian.Uint16(hs[4:6]))
	return parseTLSClientHelloBody(hs, limit, &out)
}

func parseTLSClientHelloBody(hs []byte, limit int, out *TLSClientHelloInfo) (TLSClientHelloInfo, bool) {
	pos := 4 + 2 + 32
	if pos >= limit {
		return *out, false
	}
	pos += 1 + int(hs[pos])
	if pos+2 > limit {
		return *out, false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+csLen > limit || csLen < 2 {
		return *out, false
	}
	for i := 0; i+1 < csLen; i += 2 {
		if cs := binary.BigEndian.Uint16(hs[pos+i : pos+i+2]); !isGREASE(cs) {
			out.Ciphers = append(out.Ciphers, cs)
		}
	}
	pos += csLen
	if pos >= limit {
		return *out, false
	}
	pos += 1 + int(hs[pos])
	if pos+2 <= limit {
		extEnd := min(limit, pos+2+int(binary.BigEndian.Uint16(hs[pos:pos+2])))
		if extEnd > pos+2 {
			parseTLSExtensions(hs[pos+2:extEnd], out)
		}
	}
	return *out, len(out.Ciphers) > 0
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func formatJA4ALPN(alpn string) string {
	if alpn == "" {
		return "00"
	}
	first, last := alpn[0], alpn[len(alpn)-1]
	if isASCIIAlphaNum(first) && isASCIIAlphaNum(last) {
		return string([]byte{first, last})
	}
	hx := hex.EncodeToString([]byte(alpn))
	return string([]byte{hx[0], hx[len(hx)-1]})
}

func sha256Prefix12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// ComputeJA4 produces FoxIO JA4 fingerprint segments (full, ja4_a, ja4_b, ja4_c).
func ComputeJA4(info TLSClientHelloInfo) (string, string, string, string) {
	sniFlag := "i"
	if info.HasSNI {
		sniFlag = "d"
	}
	ver := info.TLSVersion
	if ver == "" {
		ver = "00"
	}
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", ver, sniFlag, min(len(info.Ciphers), 99), min(len(info.Extensions), 99), formatJA4ALPN(info.ALPN))

	cHex := make([]string, 0, len(info.Ciphers))
	for _, c := range info.Ciphers {
		if !isGREASE(c) {
			cHex = append(cHex, fmt.Sprintf("%04x", c))
		}
	}
	sort.Strings(cHex)
	ja4b := sha256Prefix12(strings.Join(cHex, ","))

	eHex := make([]string, 0, len(info.Extensions))
	for _, e := range info.Extensions {
		if !isGREASE(e) && e != 0x0000 && e != 0x0010 {
			eHex = append(eHex, fmt.Sprintf("%04x", e))
		}
	}
	sort.Strings(eHex)
	cInput := strings.Join(eHex, ",")
	if len(info.SigAlgs) > 0 {
		sHex := make([]string, 0, len(info.SigAlgs))
		for _, sa := range info.SigAlgs {
			sHex = append(sHex, fmt.Sprintf("%04x", sa))
		}
		if cInput != "" {
			cInput += "_"
		}
		cInput += strings.Join(sHex, ",")
	}
	ja4c := sha256Prefix12(cInput)
	return ja4a + "_" + ja4b + "_" + ja4c, ja4a, ja4b, ja4c
}

// ClassifyTLSClientHello parses raw ClientHello bytes into a scored JA4Observation.
func ClassifyTLSClientHello(host string, port int, raw []byte) (JA4Observation, bool) {
	info, ok := ParseTLSClientHello(raw)
	if !ok {
		return JA4Observation{}, false
	}
	ja4, ja4a, ja4b, ja4c := ComputeJA4(info)
	risk, summary := "LOW", "Cliente TLS moderno ("+ja4a+") con extensiones y SNI estándar."
	switch {
	case info.TLSVersion == "10" || info.TLSVersion == "11":
		risk = "HIGH"
		summary = "TLS obsoleto (" + info.TLSVersion + "): posible herramienta antigua, bot o downgrade."
	case !info.HasSNI && len(info.Extensions) <= 4:
		risk = "HIGH"
		summary = "ClientHello sin SNI y muy pocas extensiones (" + fmt.Sprintf("%d", len(info.Extensions)) + "): patrón típico de C2/implant."
	case !info.HasSNI:
		risk = "MEDIUM"
		summary = "Conexión TLS sin SNI hacia IP directa; verificar si es DNS/VPN legítimo o beacon."
	case len(info.Extensions) <= 3:
		risk = "MEDIUM"
		summary = "ClientHello minimalista (" + fmt.Sprintf("%d", len(info.Extensions)) + " ext): script o librería no estándar."
	}
	return JA4Observation{
		Timestamp:  time.Now().Unix(),
		Host:       host,
		Port:       port,
		SNI:        info.SNI,
		ALPN:       info.ALPN,
		TLSVersion: info.TLSVersion,
		JA4:        ja4,
		JA4A:       ja4a,
		JA4B:       ja4b,
		JA4C:       ja4c,
		Risk:       risk,
		Summary:    summary,
	}, true
}

func appendTLSExt(buf []byte, t uint16, v []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], t)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(v)))
	buf = append(buf, hdr[:]...)
	return append(buf, v...)
}

func buildJA4Extensions(sni, alpn string, exts, sigAlgs []uint16) []byte {
	var extData []byte
	if sni != "" {
		sb := make([]byte, 5+len(sni))
		binary.BigEndian.PutUint16(sb[0:2], uint16(3+len(sni)))
		sb[2] = 0x00
		binary.BigEndian.PutUint16(sb[3:5], uint16(len(sni)))
		copy(sb[5:], sni)
		extData = appendTLSExt(extData, 0x0000, sb)
	}
	if alpn != "" {
		ab := make([]byte, 3+len(alpn))
		binary.BigEndian.PutUint16(ab[0:2], uint16(1+len(alpn)))
		ab[2] = byte(len(alpn))
		copy(ab[3:], alpn)
		extData = appendTLSExt(extData, 0x0010, ab)
	}
	if len(sigAlgs) > 0 {
		sb := make([]byte, 2+len(sigAlgs)*2)
		binary.BigEndian.PutUint16(sb[0:2], uint16(len(sigAlgs)*2))
		for i, sa := range sigAlgs {
			binary.BigEndian.PutUint16(sb[2+i*2:4+i*2], sa)
		}
		extData = appendTLSExt(extData, 0x000d, sb)
	}
	for _, et := range exts {
		if et == 0x002b {
			extData = appendTLSExt(extData, 0x002b, []byte{0x02, 0x03, 0x04})
		} else if et != 0x0000 && et != 0x0010 && et != 0x000d {
			extData = appendTLSExt(extData, et, nil)
		}
	}
	return extData
}

// BuildSyntheticClientHello constructs a deterministic TLS ClientHello packet for tests and self-checks.
func BuildSyntheticClientHello(sni, alpn string, ciphers, exts, sigAlgs []uint16) []byte {
	body := append([]byte{0x03, 0x03}, make([]byte, 32)...)
	body = append(body, 0x00)
	csBuf := make([]byte, 2+len(ciphers)*2)
	binary.BigEndian.PutUint16(csBuf[0:2], uint16(len(ciphers)*2))
	for i, c := range ciphers {
		binary.BigEndian.PutUint16(csBuf[2+i*2:4+i*2], c)
	}
	body = append(append(body, csBuf...), 0x01, 0x00)
	extData := buildJA4Extensions(sni, alpn, exts, sigAlgs)
	body = binary.BigEndian.AppendUint16(body, uint16(len(extData)))
	body = append(body, extData...)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1], hs[2], hs[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(hs[4:], body)
	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

// InspectRuntimeTLSJA4 captures the live Go 1.26 X25519MLKEM768 ClientHello in memory and returns its JA4.
func InspectRuntimeTLSJA4(serverName string) (JA4Observation, error) {
	if strings.TrimSpace(serverName) == "" {
		serverName = "cloudflare-dns.com"
	}
	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tc := tls.Client(cConn, &tls.Config{
			ServerName:       serverName,
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		})
		_ = tc.SetDeadline(time.Now().Add(400 * time.Millisecond))
		_ = tc.Handshake()
		_ = tc.Close()
	}()
	_ = sConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	var hdr [5]byte
	if _, err := io.ReadFull(sConn, hdr[:]); err != nil {
		_ = sConn.Close()
		<-done
		return JA4Observation{}, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		_ = sConn.Close()
		<-done
		return JA4Observation{}, fmt.Errorf("unexpected TLS ClientHello record size %d", recLen)
	}
	rec := make([]byte, 5+recLen)
	copy(rec[:5], hdr[:])
	_, err := io.ReadFull(sConn, rec[5:])
	_ = sConn.Close()
	<-done
	if err != nil && err != io.EOF {
		return JA4Observation{}, err
	}
	obs, ok := ClassifyTLSClientHello(serverName, 443, rec)
	if !ok {
		return JA4Observation{}, fmt.Errorf("failed parsing Go TLS ClientHello")
	}
	return obs, nil
}
