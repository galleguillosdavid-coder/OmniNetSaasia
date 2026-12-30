package core

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
)

var riskyTLDs = map[string]struct{}{
	"top": {}, "xyz": {}, "click": {}, "tk": {}, "ml": {}, "ga": {}, "cf": {},
	"gq": {}, "zip": {}, "mov": {}, "work": {}, "buzz": {}, "icu": {}, "loan": {}, "support": {},
}

var targetBrands = []string{"paypal", "microsoft", "google", "apple", "amazon", "cloudflare", "binance", "coinbase"}
var officialBrandHosts = map[string]struct{}{
	"githubusercontent.com": {}, "googleusercontent.com": {}, "microsoftonline.com": {}, "cloudflareinsights.com": {},
}

var leetReplacer = strings.NewReplacer("0", "o", "1", "l", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a")

// HeuristicsReport captures zero-day phishing, DGA entropy, DNS tunneling, and spoofing risk scoring.
type HeuristicsReport struct {
	Host        string   `json:"host"`
	RiskScore   int      `json:"risk_score"`
	Verdict     string   `json:"verdict"`
	Reasons     []string `json:"reasons"`
	Explanation string   `json:"explanation,omitempty"`
}

// NormalizeDomain trims whitespace, leading wildcards, trailing dots, and folds ASCII lowercase.
func NormalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimRight(d, ".")
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") || strings.Contains(d, "..") {
		return ""
	}
	for _, lbl := range strings.Split(d, ".") {
		if len(lbl) < 1 || len(lbl) > 63 {
			return ""
		}
		if !isAlphaNum(lbl[0]) || !isAlphaNum(lbl[len(lbl)-1]) {
			return ""
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !isAlphaNum(c) && c != '-' && c != '_' {
				return ""
			}
		}
	}
	return d
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// IsProtectedDomain reports whether domain is on ProtectedCoreDomains or a subdomain thereof.
func IsProtectedDomain(domain string) bool {
	norm := strings.TrimRight(strings.ToLower(strings.TrimSpace(domain)), ".")
	if _, ok := ProtectedCoreDomains[norm]; ok {
		return true
	}
	for coreDom := range ProtectedCoreDomains {
		if strings.HasSuffix(norm, "."+coreDom) {
			return true
		}
	}
	return false
}

// ShannonEntropy returns the Shannon entropy in bits/symbol for text.
func ShannonEntropy(text string) float64 {
	if len(text) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(text); i++ {
		counts[text[i]]++
	}
	n := float64(len(text))
	var h float64
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

func levenshtein1(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 || len(b) == 0 {
		return len(a) + len(b)
	}
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr := make([]int, len(b)+1)
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			m := curr[j-1] + 1
			if prev[j]+1 < m {
				m = prev[j] + 1
			}
			if prev[j-1]+cost < m {
				m = prev[j-1] + cost
			}
			curr[j] = m
		}
		prev = curr
	}
	return prev[len(b)]
}

func extractURLHostAndTrap(raw string) (string, bool, bool) {
	s := strings.TrimSpace(raw)
	plainHTTP := strings.HasPrefix(strings.ToLower(s), "http://")
	hasAt := false
	if idx := strings.Index(s, "://"); idx != -1 {
		s = s[idx+3:]
	}
	if slash := strings.IndexAny(s, "/?#"); slash != -1 {
		s = s[:slash]
	}
	if at := strings.LastIndexByte(s, '@'); at != -1 {
		hasAt = true
		s = s[at+1:]
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end != -1 {
			return strings.ToLower(s[1:end]), hasAt, plainHTTP
		}
	}
	if strings.Count(s, ":") == 1 {
		s = strings.SplitN(s, ":", 2)[0]
	}
	return strings.TrimRight(strings.ToLower(s), "."), hasAt, plainHTTP
}

func scoreBrandImpersonation(host, sld string, labels []string, add func(int, string)) {
	reg := host
	if len(labels) >= 2 {
		reg = strings.Join(labels[len(labels)-2:], ".")
	}
	if _, isOfficial := officialBrandHosts[reg]; isOfficial || IsProtectedDomain(host) {
		return
	}
	if len(labels) >= 3 {
		for _, sub := range labels[:len(labels)-2] {
			subNorm := leetReplacer.Replace(sub)
			for _, brand := range targetBrands {
				if strings.Contains(sub, brand) || strings.Contains(subNorm, brand) {
					add(50, "brand_impersonated_in_subdomain")
					goto checkSLD
				}
			}
		}
	}
checkSLD:
	sldNorm := leetReplacer.Replace(sld)
	for _, brand := range targetBrands {
		if sld != brand && (levenshtein1(sld, brand) == 1 || levenshtein1(sldNorm, brand) <= 1 || strings.Contains(sld, brand) || strings.Contains(sldNorm, brand)) {
			add(45, "brand_homograph_or_spoof")
			break
		}
	}
}

func scoreDomainHost(host string, add func(int, string)) {
	labels := strings.Split(host, ".")
	sld := labels[0]
	if len(labels) >= 2 {
		sld = labels[len(labels)-2]
	}
	if _, risky := riskyTLDs[labels[len(labels)-1]]; risky && len(labels) >= 2 {
		add(20, "risky_tld")
	}
	if len(labels) >= 5 {
		add(20, "excessive_subdomain_depth")
	}
	for _, lbl := range labels {
		if strings.HasPrefix(lbl, "xn--") {
			add(45, "punycode_idn_label")
			break
		}
	}
	scoreBrandImpersonation(host, sld, labels, add)
	if len(sld) >= 14 && !strings.Contains(sld, "-") && ShannonEntropy(sld) >= 3.75 {
		add(50, "high_dga_entropy")
	}
}

func gradeHeuristicsVerdict(score int) (int, string) {
	if score > 100 {
		score = 100
	}
	verdict := "SAFE"
	if score >= 50 {
		verdict = "DANGEROUS"
	} else if score >= 20 {
		verdict = "SUSPICIOUS"
	}
	return score, verdict
}

// InspectDomainHeuristics scores a URL or domain for @-traps, non-canonical IPs, Punycode, brand spoofing, and DGA.
func InspectDomainHeuristics(rawInput string) HeuristicsReport {
	host, hasAtTrap, plainHTTP := extractURLHostAndTrap(rawInput)
	score := 0
	var reasons []string
	add := func(pts int, msg string) {
		score += pts
		reasons = append(reasons, msg)
	}
	if hasAtTrap {
		add(55, "userinfo_at_trap")
	}
	if _, ok := MetadataHosts[host]; ok {
		add(80, "cloud_metadata_host")
	}
	if ipAddr, nonCanon, ok := ParseIPLiteral(host, true); ok {
		if nonCanon {
			add(65, "noncanonical_obfuscated_ip")
		} else if IsSSRFIP(ipAddr, false) {
			add(75, "private_or_ssrf_ip_host")
		} else {
			add(40, "raw_ip_host")
		}
	} else if host != "" {
		scoreDomainHost(host, add)
		if tunScore, tunReasons := InspectDNSTunneling(host); tunScore > 0 {
			score += tunScore
			reasons = append(reasons, tunReasons...)
		}
	}
	if plainHTTP {
		add(15, "unencrypted_http")
	}
	finalScore, verdict := gradeHeuristicsVerdict(score)
	return HeuristicsReport{
		Host: host, RiskScore: finalScore, Verdict: verdict, Reasons: reasons,
		Explanation: ExplainDomainReasons(verdict, reasons),
	}
}

// DNS constants for pure RFC 1035 / 5452 / 7766 wire handling.
const (
	DNSTypeA     uint16 = 1
	DNSTypeCNAME uint16 = 5
	DNSTypeSOA   uint16 = 6
	DNSTypeAAAA  uint16 = 28
	DNSTypeDNAME uint16 = 39
	DNSTypeOPT   uint16 = 41
	DNSTypeRRSIG uint16 = 46
	DNSTypeSVCB  uint16 = 64
	DNSTypeHTTPS uint16 = 65

	RCodeNoError  uint16 = 0
	RCodeFormErr  uint16 = 1
	RCodeServFail uint16 = 2
	RCodeNXDomain uint16 = 3
	RCodeRefused  uint16 = 5
)

// DNSQuestion represents a single DNS question entry.
type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// DNSRR represents a parsed DNS resource record with decoded target, IP hints, ECH, or SVCB/DDR parameters.
type DNSRR struct {
	Name        string
	Type        uint16
	Class       uint16
	TTL         uint32
	RData       []byte
	Target      string
	IPHints     []netip.Addr
	ECHConfig   []byte
	SvcPriority uint16
	ALPN        []string
	SvcPort     uint16
	DoHPath     string
	SOAMin      uint32
}

// DDRRecord summarizes an RFC 9462 Discovery of Designated Resolvers SVCB endpoint.
type DDRRecord struct {
	Priority   uint16       `json:"priority"`
	Target     string       `json:"target"`
	Protocol   string       `json:"protocol"`
	Port       uint16       `json:"port"`
	ALPN       []string     `json:"alpn"`
	DoHPath    string       `json:"doh_path,omitempty"`
	IPHints    []netip.Addr `json:"ip_hints,omitempty"`
	ECHPresent bool         `json:"ech_present"`
}

// DNSMessage represents a decoded RFC 1035/8484 message.
type DNSMessage struct {
	ID         uint16
	Flags      uint16
	Questions  []DNSQuestion
	Answers    []DNSRR
	Authority  []DNSRR
	Additional []DNSRR
}

func (m *DNSMessage) IsResponse() bool { return m.Flags&0x8000 != 0 }
func (m *DNSMessage) RCode() uint16    { return m.Flags & 0x000F }
func (m *DNSMessage) AD() bool         { return m.Flags&0x0020 != 0 }

func readDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	origNext, jumped := off, false
	cur := off
	for hops := 0; hops < 32; hops++ {
		if cur >= len(msg) {
			return "", 0, fmt.Errorf("dns name out of bounds")
		}
		ln := msg[cur]
		if ln == 0 {
			if !jumped {
				origNext = cur + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), origNext, nil
		}
		if ln&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, fmt.Errorf("truncated dns pointer")
			}
			if !jumped {
				origNext = cur + 2
				jumped = true
			}
			cur = int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			continue
		}
		if ln&0xC0 != 0 || cur+1+int(ln) > len(msg) {
			return "", 0, fmt.Errorf("invalid dns label length")
		}
		labels = append(labels, string(msg[cur+1:cur+1+int(ln)]))
		cur += 1 + int(ln)
	}
	return "", 0, fmt.Errorf("dns compression loop")
}

func parseSVCBALPN(val []byte) []string {
	var out []string
	for i := 0; i < len(val); {
		ln := int(val[i])
		if ln <= 0 || i+1+ln > len(val) {
			break
		}
		out = append(out, strings.ToLower(string(val[i+1:i+1+ln])))
		i += 1 + ln
	}
	return out
}

func applySVCBParam(key uint16, val []byte, rr *DNSRR) {
	plen := len(val)
	switch key {
	case 1:
		rr.ALPN = parseSVCBALPN(val)
	case 3:
		if plen == 2 {
			rr.SvcPort = binary.BigEndian.Uint16(val)
		}
	case 4:
		for i := 0; i+4 <= plen; i += 4 {
			rr.IPHints = append(rr.IPHints, netip.AddrFrom4([4]byte(val[i:i+4])))
		}
	case 5:
		if plen >= 4 && len(rr.ECHConfig) == 0 {
			rr.ECHConfig = append([]byte(nil), val...)
		}
	case 6:
		for i := 0; i+16 <= plen; i += 16 {
			rr.IPHints = append(rr.IPHints, netip.AddrFrom16([16]byte(val[i:i+16])))
		}
	case 7:
		if plen > 0 {
			rr.DoHPath = strings.TrimSpace(string(val))
		}
	}
}

func parseSVCBFields(rdata, wire []byte, rdataOff int, rr *DNSRR) {
	if len(rdata) < 3 {
		return
	}
	rr.SvcPriority = binary.BigEndian.Uint16(rdata[0:2])
	target, next, err := readDNSName(wire, rdataOff+2)
	if err != nil {
		return
	}
	rr.Target = target
	pos, end := next, rdataOff+len(rdata)
	for pos+4 <= end {
		key := binary.BigEndian.Uint16(wire[pos : pos+2])
		plen := int(binary.BigEndian.Uint16(wire[pos+2 : pos+4]))
		pos += 4
		if pos+plen > end {
			break
		}
		applySVCBParam(key, wire[pos:pos+plen], rr)
		pos += plen
	}
}

func parseRRSection(wire []byte, off, count int) ([]DNSRR, int, error) {
	out := make([]DNSRR, 0, count)
	for i := 0; i < count; i++ {
		name, next, err := readDNSName(wire, off)
		if err != nil || next+10 > len(wire) {
			return nil, 0, fmt.Errorf("truncated rr header")
		}
		rtype := binary.BigEndian.Uint16(wire[next : next+2])
		rclass := binary.BigEndian.Uint16(wire[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(wire[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(wire) {
			return nil, 0, fmt.Errorf("truncated rr rdata")
		}
		rdata := wire[rdataStart : rdataStart+rdlen]
		rr := DNSRR{Name: name, Type: rtype, Class: rclass, TTL: ttl, RData: rdata}
		switch rtype {
		case DNSTypeA:
			if rdlen == 4 {
				rr.IPHints = []netip.Addr{netip.AddrFrom4([4]byte(rdata))}
			}
		case DNSTypeAAAA:
			if rdlen == 16 {
				rr.IPHints = []netip.Addr{netip.AddrFrom16([16]byte(rdata))}
			}
		case DNSTypeCNAME, DNSTypeDNAME:
			if tgt, _, err := readDNSName(wire, rdataStart); err == nil {
				rr.Target = tgt
			}
		case DNSTypeSVCB, DNSTypeHTTPS:
			parseSVCBFields(rdata, wire, rdataStart, &rr)
		case DNSTypeSOA:
			_, off1, e1 := readDNSName(wire, rdataStart)
			if e1 == nil {
				if _, off2, e2 := readDNSName(wire, off1); e2 == nil && off2+20 <= rdataStart+rdlen {
					rr.SOAMin = binary.BigEndian.Uint32(wire[off2+16 : off2+20])
				}
			}
		}
		out = append(out, rr)
		off = rdataStart + rdlen
	}
	return out, off, nil
}

// ParseDNSMessage parses a raw RFC 1035 wire packet safely.
func ParseDNSMessage(wire []byte) (*DNSMessage, error) {
	if len(wire) < 12 {
		return nil, fmt.Errorf("short dns header")
	}
	msg := &DNSMessage{
		ID:    binary.BigEndian.Uint16(wire[0:2]),
		Flags: binary.BigEndian.Uint16(wire[2:4]),
	}
	qd := int(binary.BigEndian.Uint16(wire[4:6]))
	an := int(binary.BigEndian.Uint16(wire[6:8]))
	ns := int(binary.BigEndian.Uint16(wire[8:10]))
	ar := int(binary.BigEndian.Uint16(wire[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		qname, next, err := readDNSName(wire, off)
		if err != nil || next+4 > len(wire) {
			return nil, fmt.Errorf("truncated question")
		}
		msg.Questions = append(msg.Questions, DNSQuestion{
			Name:  qname,
			Type:  binary.BigEndian.Uint16(wire[next : next+2]),
			Class: binary.BigEndian.Uint16(wire[next+2 : next+4]),
		})
		off = next + 4
	}
	var err error
	if msg.Answers, off, err = parseRRSection(wire, off, an); err != nil {
		return nil, err
	}
	if msg.Authority, off, err = parseRRSection(wire, off, ns); err != nil {
		return nil, err
	}
	if msg.Additional, _, err = parseRRSection(wire, off, ar); err != nil {
		return nil, err
	}
	return msg, nil
}

func encodeDNSName(name string) []byte {
	clean := strings.TrimRight(strings.TrimSpace(name), ".")
	if clean == "" {
		return []byte{0}
	}
	var buf []byte
	for _, lbl := range strings.Split(clean, ".") {
		if len(lbl) > 63 {
			lbl = lbl[:63]
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	return append(buf, 0)
}

// BuildDNSQuery constructs a standard recursion-desired RFC 1035 DNS query packet.
func BuildDNSQuery(id uint16, name string, qtype uint16) []byte {
	qname := encodeDNSName(name)
	buf := make([]byte, 12, 12+len(qname)+4)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	buf = append(buf, qname...)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	return binary.BigEndian.AppendUint16(buf, 1)
}

// BuildDNSResponse constructs an RFC 1035 wire reply matching req's ID/question and optional IPv4/IPv6 answers.
func BuildDNSResponse(req []byte, rcode uint16, answers []netip.Addr, ttl uint32) ([]byte, error) {
	parsed, err := ParseDNSMessage(req)
	if err != nil || len(parsed.Questions) == 0 {
		return nil, fmt.Errorf("invalid dns query")
	}
	q := parsed.Questions[0]
	qnameWire := encodeDNSName(q.Name)
	rd := parsed.Flags & 0x0100
	flags := uint16(0x8000) | rd | 0x0080 | (rcode & 0x000F)

	var matching []netip.Addr
	for _, a := range answers {
		if (q.Type == DNSTypeA && a.Is4()) || (q.Type == DNSTypeAAAA && a.Is6()) {
			matching = append(matching, a)
		}
	}
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], parsed.ID)
	binary.BigEndian.PutUint16(buf[2:4], flags)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(matching)))
	buf = append(buf, qnameWire...)
	buf = binary.BigEndian.AppendUint16(buf, q.Type)
	buf = binary.BigEndian.AppendUint16(buf, q.Class)
	for _, addr := range matching {
		buf = append(buf, qnameWire...)
		if addr.Is4() {
			buf = binary.BigEndian.AppendUint16(buf, DNSTypeA)
			buf = binary.BigEndian.AppendUint16(buf, 1)
			buf = binary.BigEndian.AppendUint32(buf, ttl)
			buf = binary.BigEndian.AppendUint16(buf, 4)
			b := addr.As4()
			buf = append(buf, b[:]...)
		} else {
			buf = binary.BigEndian.AppendUint16(buf, DNSTypeAAAA)
			buf = binary.BigEndian.AppendUint16(buf, 1)
			buf = binary.BigEndian.AppendUint32(buf, ttl)
			buf = binary.BigEndian.AppendUint16(buf, 16)
			b := addr.As16()
			buf = append(buf, b[:]...)
		}
	}
	return buf, nil
}

// ExtractReplyIPs collects all IPs from A, AAAA, HTTPS, and SVCB sections of msg.
func ExtractReplyIPs(msg *DNSMessage) []netip.Addr {
	if msg == nil {
		return nil
	}
	var out []netip.Addr
	for _, rr := range msg.Answers {
		out = append(out, rr.IPHints...)
	}
	for _, rr := range msg.Additional {
		out = append(out, rr.IPHints...)
	}
	return out
}

// ExtractECHConfigs collects RFC 9848 SvcParamKey=5 ECHConfigLists from HTTPS/SVCB DNS answers.
func ExtractECHConfigs(msg *DNSMessage) [][]byte {
	if msg == nil {
		return nil
	}
	var out [][]byte
	for _, rr := range msg.Answers {
		if (rr.Type == DNSTypeHTTPS || rr.Type == DNSTypeSVCB) && len(rr.ECHConfig) > 0 {
			out = append(out, append([]byte(nil), rr.ECHConfig...))
		}
	}
	return out
}

// ECHConfigMeta summarizes decoded RFC 9848/9849 HPKE KEM and outer cover SNI fields.
type ECHConfigMeta struct {
	Valid        bool   `json:"valid"`
	ConfigsCount int    `json:"configs_count"`
	Version      string `json:"version,omitempty"`
	ConfigID     uint8  `json:"config_id,omitempty"`
	KEMID        uint16 `json:"kem_id,omitempty"`
	KEMName      string `json:"kem_name,omitempty"`
	PublicName   string `json:"public_name,omitempty"`
}

func decodeSingleECHBody(body []byte, meta *ECHConfigMeta) {
	if len(body) < 8 || meta.Valid {
		return
	}
	meta.ConfigID = body[0]
	meta.KEMID = binary.BigEndian.Uint16(body[1:3])
	meta.KEMName = fmt.Sprintf("0x%04x", meta.KEMID)
	if meta.KEMID == 0x0020 {
		meta.KEMName = "DHKEM(X25519,HKDF-SHA256)"
	} else if meta.KEMID == 0x0010 {
		meta.KEMName = "DHKEM(P-256,HKDF-SHA256)"
	}
	pos := 3
	pkLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + pkLen
	if pos+2 > len(body) {
		return
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos+2 > len(body) {
		return
	}
	pubNameLen := int(body[pos+1])
	pos += 2
	if pos+pubNameLen > len(body) {
		return
	}
	meta.PublicName = string(body[pos : pos+pubNameLen])
	meta.Valid = true
}

// DecodeECHConfigMeta decodes an RFC 9848 SvcParamKey=5 ECHConfigList wire payload into readable metadata.
func DecodeECHConfigMeta(raw []byte) ECHConfigMeta {
	var meta ECHConfigMeta
	if len(raw) < 6 {
		return meta
	}
	totalLen := int(binary.BigEndian.Uint16(raw[0:2]))
	end := min(len(raw), 2+totalLen)
	for pos := 2; pos+4 <= end; {
		ver := binary.BigEndian.Uint16(raw[pos : pos+2])
		cfgLen := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
		pos += 4
		if cfgLen <= 0 || pos+cfgLen > end {
			break
		}
		meta.ConfigsCount++
		if ver == 0xfe0d && !meta.Valid {
			meta.Version = "RFC 9849 (0xfe0d)"
			decodeSingleECHBody(raw[pos:pos+cfgLen], &meta)
		}
		pos += cfgLen
	}
	return meta
}

func classifyDDRProtoPort(alpns []string, dohPath string, svcPort uint16) (string, uint16) {
	has := func(want string) bool {
		for _, a := range alpns {
			if a == want {
				return true
			}
		}
		return false
	}
	proto, defPort := "dot", uint16(853)
	if has("h2") || has("h3") || dohPath != "" {
		proto, defPort = "doh", 443
	} else if has("doq") {
		proto, defPort = "doq", 853
	}
	if svcPort > 0 {
		return proto, svcPort
	}
	return proto, defPort
}

// ExtractDDRRecords extracts RFC 9462 ServiceMode SVCB designated resolver records ordered by priority.
func ExtractDDRRecords(msg *DNSMessage) []DDRRecord {
	if msg == nil {
		return nil
	}
	var out []DDRRecord
	for _, rr := range msg.Answers {
		if rr.Type != DNSTypeSVCB || rr.SvcPriority == 0 || rr.Target == "" || len(rr.ALPN) == 0 {
			continue
		}
		proto, port := classifyDDRProtoPort(rr.ALPN, rr.DoHPath, rr.SvcPort)
		out = append(out, DDRRecord{
			Priority:   rr.SvcPriority,
			Target:     rr.Target,
			Protocol:   proto,
			Port:       port,
			ALPN:       append([]string(nil), rr.ALPN...),
			DoHPath:    rr.DoHPath,
			IPHints:    append([]netip.Addr(nil), rr.IPHints...),
			ECHPresent: len(rr.ECHConfig) > 0,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}

func resolveDNAMESynth(normQ, rrName, rrTarget string) string {
	if rrName == "" {
		if rrTarget != "" {
			return normQ + "." + rrTarget
		}
		return normQ
	}
	if rrName != normQ {
		pref := strings.TrimSuffix(normQ, "."+rrName)
		if rrTarget != "" {
			return pref + "." + rrTarget
		}
		return pref
	}
	return rrTarget
}

func collectBailiwickOwners(normQ string, msg *DNSMessage, validOwners, dnameOwners map[string]bool, addTarget func(string)) {
	for pass := 0; pass < 16; pass++ {
		progressed := false
		for _, rr := range msg.Answers {
			if rr.Type == DNSTypeCNAME && validOwners[rr.Name] && rr.Target != "" {
				addTarget(rr.Target)
				if !validOwners[rr.Target] {
					validOwners[rr.Target], progressed = true, true
				}
			} else if rr.Type == DNSTypeDNAME && (rr.Name == normQ || rr.Name == "" || strings.HasSuffix(normQ, "."+rr.Name)) {
				if !dnameOwners[rr.Name] {
					dnameOwners[rr.Name], progressed = true, true
				}
				addTarget(rr.Target)
				if synth := resolveDNAMESynth(normQ, rr.Name, rr.Target); synth != "" && !validOwners[synth] {
					validOwners[synth], progressed = true, true
				}
			}
		}
		if !progressed {
			return
		}
	}
}

// ValidateAnswerBailiwick checks RFC 5452 question matching and CNAME/DNAME/SVCB answer chain integrity.
func ValidateAnswerBailiwick(qname string, msg *DNSMessage) (bool, []string, []string) {
	normQ := strings.TrimRight(strings.ToLower(strings.TrimSpace(qname)), ".")
	if msg == nil {
		return false, nil, nil
	}
	if len(msg.Questions) > 0 && msg.Questions[0].Name != normQ {
		return false, nil, []string{msg.Questions[0].Name}
	}
	validOwners, dnameOwners, seen := map[string]bool{normQ: true}, map[string]bool{}, map[string]bool{}
	var targets []string
	addTarget := func(t string) {
		if c := strings.TrimRight(strings.ToLower(strings.TrimSpace(t)), "."); c != "" && !seen[c] {
			seen[c] = true
			targets = append(targets, c)
		}
	}
	collectBailiwickOwners(normQ, msg, validOwners, dnameOwners, addTarget)
	var outOfBailiwick []string
	for _, rr := range msg.Answers {
		if !validOwners[rr.Name] && !(dnameOwners[rr.Name] && (rr.Type == DNSTypeDNAME || rr.Type == DNSTypeRRSIG)) {
			outOfBailiwick = append(outOfBailiwick, rr.Name)
			continue
		}
		if (rr.Type == DNSTypeSVCB || rr.Type == DNSTypeHTTPS) && rr.Target != "" && rr.Target != rr.Name {
			addTarget(rr.Target)
		}
	}
	return len(outOfBailiwick) == 0, targets, outOfBailiwick
}

// ComputePositiveTTL derives a clamped cache TTL from Answer RRs (RFC 1035), or SOA negative TTL on NODATA.
func ComputePositiveTTL(msg *DNSMessage, defaultTTL int) int {
	if msg == nil {
		return ClampInt(defaultTTL, 60, 5, 3600)
	}
	minTTL := -1
	for _, rr := range msg.Answers {
		if rr.Type == DNSTypeOPT {
			continue
		}
		if rr.TTL == 0 {
			return 0
		}
		if minTTL < 0 || int(rr.TTL) < minTTL {
			minTTL = int(rr.TTL)
		}
	}
	if minTTL > 0 {
		return ClampInt(minTTL, defaultTTL, 5, 3600)
	}
	return ComputeNegativeTTL(msg, defaultTTL)
}

func rewriteDNSRecordTTL(out []byte, off int, elapsedSec, forceClamp uint32) (int, bool) {
	_, next, err := readDNSName(out, off)
	if err != nil || next+10 > len(out) {
		return 0, false
	}
	rtype := binary.BigEndian.Uint16(out[next : next+2])
	rdlen := int(binary.BigEndian.Uint16(out[next+8 : next+10]))
	rdataEnd := next + 10 + rdlen
	if rdataEnd > len(out) {
		return 0, false
	}
	if rtype != DNSTypeOPT {
		orig := binary.BigEndian.Uint32(out[next+4 : next+8])
		ttl := orig
		if forceClamp > 0 {
			ttl = forceClamp
		} else if elapsedSec > 0 && orig > 0 {
			if orig > elapsedSec {
				ttl = orig - elapsedSec
			} else {
				ttl = 1
			}
		}
		binary.BigEndian.PutUint32(out[next+4:next+8], ttl)
	}
	return rdataEnd, true
}

// UpdateCachedDNSWire clones a cached DNS packet, rewrites query ID, and adjusts non-OPT RR TTLs (RFC 6891/8767).
func UpdateCachedDNSWire(wire []byte, queryID uint16, elapsedSec, forceClamp uint32) []byte {
	out := append([]byte(nil), wire...)
	if len(out) < 12 {
		return out
	}
	binary.BigEndian.PutUint16(out[0:2], queryID)
	qd := int(binary.BigEndian.Uint16(out[4:6]))
	totalRRs := int(binary.BigEndian.Uint16(out[6:8])) + int(binary.BigEndian.Uint16(out[8:10])) + int(binary.BigEndian.Uint16(out[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := readDNSName(out, off)
		if err != nil || next+4 > len(out) {
			return out
		}
		off = next + 4
	}
	for i := 0; i < totalRRs; i++ {
		nextOff, ok := rewriteDNSRecordTTL(out, off, elapsedSec, forceClamp)
		if !ok {
			return out
		}
		off = nextOff
	}
	return out
}

// ComputeNegativeTTL derives a clamped RFC 9520 negative cache TTL from SOA authority records.
func ComputeNegativeTTL(msg *DNSMessage, defaultTTL int) int {
	if msg != nil {
		for _, rr := range msg.Authority {
			if rr.Type == DNSTypeSOA {
				ttl := int(rr.TTL)
				if int(rr.SOAMin) < ttl {
					ttl = int(rr.SOAMin)
				}
				return ClampInt(ttl, defaultTTL, 5, 300)
			}
		}
	}
	return ClampInt(defaultTTL, 60, 5, 300)
}
