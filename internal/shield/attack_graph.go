package shield

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// AttackNode represents a correlated host, network, identity, or containment artifact in an AttackGraph.
type AttackNode struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"` // process, domain, ja4, external_ip, exposure, canary, rule_or_snap
	Label    string         `json:"label"`
	Severity string         `json:"severity"` // LOW, MEDIUM, HIGH, CRITICAL
	Meta     map[string]any `json:"meta,omitempty"`
}

// AttackEdge links two correlated AttackNodes in temporal or causal chain order.
type AttackEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
}

// TriageSignal records deduplicated L1 telemetry findings with anti-poisoning confirmation tracking.
type TriageSignal struct {
	ID          string `json:"id"`
	Code        string `json:"code"`
	Severity    string `json:"severity"`
	Source      string `json:"source"`
	Detail      string `json:"detail"`
	Occurrences int    `json:"occurrences"`
	Confirmed   bool   `json:"confirmed"`
}

// AttackGraph reconstructs incident chains (PID -> DNS Domain -> JA4 -> Remote IP -> Rule/Snapshot).
type AttackGraph struct {
	GeneratedAt         int64          `json:"generated_at"`
	Verdict             string         `json:"verdict"` // CLEAN, ELEVATED, CRITICAL
	RiskScore           int            `json:"risk_score"`
	Nodes               []AttackNode   `json:"nodes"`
	Edges               []AttackEdge   `json:"edges"`
	L1Signals           []TriageSignal `json:"l1_signals"`
	RecommendedPlaybook []string       `json:"recommended_playbook"`
	EdgeSummary         string         `json:"edge_summary"`
	AntiPoisoningNote   string         `json:"anti_poisoning_note"`
}

// AttackGraphInput aggregates deterministic multi-subsystem telemetry cleanly without external dependencies.
type AttackGraphInput struct {
	NowUnix         int64
	Audit           AuditReport
	DNSBeacons      []string
	DNSRecentBlocks []map[string]any
	JA4Samples      []JA4Sample
	CanaryHits      []CanaryHit
	MicrosegRules   []MicrosegRule
	LatestSnapID    string
	ActiveAlerts    []IntegrityTriggerEvent
	SignalHistory   map[string]int
}

// JA4Sample decouples JA4 telemetry input from proxy internals without package cycles.
type JA4Sample struct {
	Timestamp int64
	Host      string
	Port      int
	SNI       string
	JA4       string
	TLS       string
	ALPN      string
}

type graphAcc struct {
	nodes    []AttackNode
	nodeIdx  map[string]int
	edges    []AttackEdge
	edgeSeen map[string]bool
}

func newGraphAcc() *graphAcc {
	return &graphAcc{nodeIdx: map[string]int{}, edgeSeen: map[string]bool{}}
}

func (g *graphAcc) addNode(id, kind, label, sev string, meta map[string]any) {
	if idx, ok := g.nodeIdx[id]; ok {
		if sevRank(sev) > sevRank(g.nodes[idx].Severity) {
			g.nodes[idx].Severity = sev
		}
		return
	}
	g.nodeIdx[id] = len(g.nodes)
	g.nodes = append(g.nodes, AttackNode{ID: id, Kind: kind, Label: label, Severity: sev, Meta: meta})
}

func (g *graphAcc) addEdge(from, to, rel string) {
	key := from + "->" + rel + "->" + to
	if from == "" || to == "" || g.edgeSeen[key] {
		return
	}
	g.edgeSeen[key] = true
	g.edges = append(g.edges, AttackEdge{From: from, To: to, Relation: rel})
}

func sevRank(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM", "WARN":
		return 2
	default:
		return 1
	}
}

func addSocketNodesAndEdges(acc *graphAcc, in AttackGraphInput, badIPs map[string]bool) {
	for _, sk := range in.Audit.ActiveSockets {
		pName := sk.Process
		if pName == "" {
			pName = fmt.Sprintf("pid:%d", sk.PID)
		}
		pID := fmt.Sprintf("proc:%s:%d", strings.ToLower(pName), sk.PID)
		sev := "LOW"
		if sk.IsTempExe && sk.SignedStatus != "SIGNED" {
			sev = "CRITICAL"
		} else if badIPs[sk.RemoteIP] {
			sev = "HIGH"
		}
		if sev == "LOW" {
			continue
		}
		acc.addNode(pID, "process", fmt.Sprintf("%s (PID %d)", pName, sk.PID), sev, map[string]any{
			"exe_path": sk.ExePath, "temp": sk.IsTempExe, "signed": sk.SignedStatus,
		})
		if sk.RemoteIP != "" {
			ipID := "ip:" + sk.RemoteIP
			acc.addNode(ipID, "external_ip", fmt.Sprintf("%s:%d", sk.RemoteIP, sk.RemotePort), sev, map[string]any{"port": sk.RemotePort})
			acc.addEdge(pID, ipID, "connects_to")
		}
	}
}

func addDNSJA4AndCanaryNodes(acc *graphAcc, in AttackGraphInput) {
	for _, b := range in.DNSBeacons {
		dom := strings.TrimSpace(b)
		if dom == "" {
			continue
		}
		acc.addNode("dom:"+dom, "domain", dom, "HIGH", map[string]any{"reason": "c2_beacon"})
	}
	for _, blk := range in.DNSRecentBlocks {
		dom, _ := blk["domain"].(string)
		rsn, _ := blk["reason"].(string)
		if dom != "" {
			sev := "MEDIUM"
			if strings.Contains(strings.ToUpper(rsn), "TUNNEL") || strings.Contains(strings.ToUpper(rsn), "CANARY") {
				sev = "HIGH"
			}
			acc.addNode("dom:"+dom, "domain", dom, sev, map[string]any{"reason": rsn})
		}
	}
	for _, j := range in.JA4Samples {
		if j.JA4 == "" {
			continue
		}
		jID := "ja4:" + j.JA4
		acc.addNode(jID, "ja4", j.JA4, "MEDIUM", map[string]any{"sni": j.SNI, "tls": j.TLS, "alpn": j.ALPN})
		if j.SNI != "" {
			dID := "dom:" + strings.ToLower(j.SNI)
			acc.addNode(dID, "domain", j.SNI, "LOW", nil)
			acc.addEdge(jID, dID, "targets_sni")
		}
		if j.Host != "" {
			acc.addEdge(jID, "ip:"+j.Host, "observed_to")
		}
	}
	for _, c := range in.CanaryHits {
		cID := fmt.Sprintf("canary:%s:%d", c.DecoyKind, c.TargetPort)
		acc.addNode(cID, "canary", fmt.Sprintf("%s :%d", c.DecoyKind, c.TargetPort), "CRITICAL", map[string]any{"reason": c.Reason})
		if c.RemoteIP != "" {
			ipID := "ip:" + c.RemoteIP
			acc.addNode(ipID, "external_ip", c.RemoteIP, "CRITICAL", nil)
			acc.addEdge(ipID, cID, "probed_canary")
		}
	}
}

func attachControlPlaneNodes(acc *graphAcc, in AttackGraphInput) {
	for _, r := range in.MicrosegRules {
		rID := "rule:" + r.RuleName
		acc.addNode(rID, "rule_or_snap", r.RuleName, "HIGH", map[string]any{"kind": r.Kind, "exe": r.ExePath})
		if r.RemoteIP != "" {
			acc.addEdge(rID, "ip:"+r.RemoteIP, "contains_ip")
		}
	}
	if in.LatestSnapID != "" {
		sID := "snap:" + in.LatestSnapID
		acc.addNode(sID, "rule_or_snap", "Checkpoint "+in.LatestSnapID, "LOW", nil)
		for _, n := range acc.nodes {
			if n.Kind == "canary" || n.Severity == "CRITICAL" {
				acc.addEdge(n.ID, sID, "sealed_in")
			}
		}
	}
}

func buildL1Signals(in AttackGraphInput) []TriageSignal {
	sigMap := map[string]TriageSignal{}
	addSig := func(code, sev, detail string, immediate bool) {
		hits := 1
		if in.SignalHistory != nil && in.SignalHistory[code] > 0 {
			hits = in.SignalHistory[code]
		}
		confirmed := immediate || hits >= 2
		sigMap[code] = TriageSignal{
			ID: "l1:" + code, Code: code, Severity: sev, Source: "L1_DETERMINISTIC",
			Detail: detail, Occurrences: hits, Confirmed: confirmed,
		}
	}
	for _, al := range in.ActiveAlerts {
		imm := al.Severity == "CRITICAL"
		addSig(al.Code, al.Severity, al.Detail, imm)
	}
	if len(in.Audit.TempProcesses) > 0 {
		addSig("TEMP_NETWORK_PROCESS", "CRITICAL", fmt.Sprintf("%d proceso(s) en Temp con red activa", len(in.Audit.TempProcesses)), true)
	}
	if len(in.DNSBeacons) > 0 {
		addSig("C2_DNS_BEACON", "HIGH", fmt.Sprintf("%d dominio(s) en patrón beacon rítmico", len(in.DNSBeacons)), len(in.DNSBeacons) >= 2)
	}
	if len(in.CanaryHits) > 0 {
		addSig("DECEPTION_CANARY_HIT", "CRITICAL", fmt.Sprintf("%d impacto(s) sobre señuelos CanaryShield", len(in.CanaryHits)), true)
	}
	out := make([]TriageSignal, 0, len(sigMap))
	for _, s := range sigMap {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

func summarizeAttackVerdict(in AttackGraphInput, signals []TriageSignal) (string, int, []string) {
	risk := in.Audit.RiskScore
	confirmedCrit, confirmedHigh := false, false
	for _, s := range signals {
		if s.Confirmed && s.Severity == "CRITICAL" {
			confirmedCrit = true
			risk = max(risk, 80)
		} else if s.Confirmed && s.Severity == "HIGH" {
			confirmedHigh = true
			risk = max(risk, 55)
		}
	}
	verdict := "CLEAN"
	var pb []string
	switch {
	case confirmedCrit || risk >= 75:
		verdict = "CRITICAL"
		pb = []string{"shield.microseg.status", "shield.microseg.contain", "snapshot.rollback"}
	case confirmedHigh || risk >= 30:
		verdict = "ELEVATED"
		pb = []string{"shield.audit", "shield.persistence", "snapshot.capture"}
	default:
		pb = []string{"shield.audit"}
	}
	return verdict, min(100, risk), pb
}

// BuildAttackGraph deterministically correlates processes, DNS, JA4, remote IPs, and snapshots at L1 (0ms).
func BuildAttackGraph(in AttackGraphInput) AttackGraph {
	now := in.NowUnix
	if now <= 0 {
		now = time.Now().Unix()
	}
	badIPs := make(map[string]bool, len(in.Audit.CollectiveIPHits))
	for _, hit := range in.Audit.CollectiveIPHits {
		if hit.RemoteIP != "" {
			badIPs[hit.RemoteIP] = true
		}
	}
	acc := newGraphAcc()
	addSocketNodesAndEdges(acc, in, badIPs)
	addDNSJA4AndCanaryNodes(acc, in)
	attachControlPlaneNodes(acc, in)
	signals := buildL1Signals(in)
	verdict, risk, playbook := summarizeAttackVerdict(in, signals)
	return AttackGraph{
		GeneratedAt: now, Verdict: verdict, RiskScore: risk,
		Nodes: acc.nodes, Edges: acc.edges, L1Signals: signals,
		RecommendedPlaybook: playbook,
		EdgeSummary:         fmt.Sprintf("%d nodo(s), %d arista(s), %d señal(es) L1", len(acc.nodes), len(acc.edges), len(signals)),
		AntiPoisoningNote:   "Señales volátiles exigen persistencia >=2 ciclos o corroboración multi-sensor antes de elevar a CRITICAL.",
	}
}
