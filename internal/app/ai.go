package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"netpulse/internal/core"
	"netpulse/internal/mesh"
)

const (
	defaultDeepSeekURL   = "https://api.deepseek.com/chat/completions"
	defaultDeepSeekModel = "deepseek-chat"
)

// AICommandMeta describes one allowlisted NetPulse action exposed to the DeepSeek AI skill.
type AICommandMeta struct {
	Cmd         string `json:"cmd"`
	Mutating    bool   `json:"mutating"`
	ArgsSchema  string `json:"args_schema"`
	Description string `json:"description"`
}

// AIAction represents a structured command proposed by DeepSeek or confirmed by the user.
type AIAction struct {
	Cmd    string         `json:"cmd"`
	Args   map[string]any `json:"args,omitempty"`
	Reason string         `json:"reason,omitempty"`
}

// AIExecResult records one allowlisted command execution outcome.
type AIExecResult struct {
	Cmd      string `json:"cmd"`
	OK       bool   `json:"ok"`
	Mutating bool   `json:"mutating"`
	Result   any    `json:"result,omitempty"`
	Error    string `json:"error,omitempty"`
}

type aiChatMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type aiPlanResponse struct {
	Explanation string     `json:"explanation"`
	Actions     []AIAction `json:"actions"`
}

// AIAssistant manages encrypted DeepSeek credentials, skill prompts, and Zero NetLoss execution.
type AIAssistant struct {
	StateDir   string
	HTTPClient *http.Client

	mu       sync.RWMutex
	Endpoint string
	Model    string
	apiKey   string
	source   string // "keystore", "env", "none"
}

var aiCommandCatalog = []AICommandMeta{
	{Cmd: "probe.run", Mutating: false, ArgsSchema: "{}", Description: "Ejecutar diagnóstico causal real (Bufferbloat, ping, DNS, HTTP/3, DoQ, Path MTU)"},
	{Cmd: "shield.audit", Mutating: false, ArgsSchema: "{}", Description: "Auditar sockets Win32 PID->EXE, firma Authenticode, ARP + Gateway Pin, Wi-Fi, Firewall y TCP stack"},
	{Cmd: "shield.persistence", Mutating: false, ArgsSchema: "{}", Description: "Cazar persistencia Windows (Run/RunOnce, Startup, Tareas), LOLBins y firmas Authenticode"},
	{Cmd: "dns.health", Mutating: false, ArgsSchema: "{}", Description: "Probar DoH/Strict-DoT X25519MLKEM768, ECH RFC 9849 y Windows AutoDoH"},
	{Cmd: "dns.check", Mutating: false, ArgsSchema: "{\"target\":\"dominio-o-url\"}", Description: "Evaluar riesgo phishing/DGA/blocklist de un dominio o URL"},
	{Cmd: "dns.rules.allow", Mutating: false, ArgsSchema: "{\"domain\":\"ejemplo.com\"}", Description: "Permitir dominio en allowlist local y limpiar caché DNS"},
	{Cmd: "dns.rules.block", Mutating: false, ArgsSchema: "{\"domain\":\"malo.top\"}", Description: "Bloquear dominio en blocklist local y limpiar caché DNS"},
	{Cmd: "dns.rules.remove", Mutating: false, ArgsSchema: "{\"domain\":\"ejemplo.com\"}", Description: "Eliminar regla allow/block personalizada"},
	{Cmd: "dns.cache.clear", Mutating: false, ArgsSchema: "{}", Description: "Vaciar caché DNS positivo/negativo local"},
	{Cmd: "dns.refresh", Mutating: false, ArgsSchema: "{}", Description: "Descargar y actualizar feeds públicos de amenazas"},
	{Cmd: "socks5.evaluate", Mutating: false, ArgsSchema: "{\"target\":\"host\",\"port\":443}", Description: "Evaluar política Anti-SSRF SOCKS5 y candidatos Happy Eyeballs"},
	{Cmd: "shield.optimize.preview", Mutating: false, ArgsSchema: "{}", Description: "Simular plan TCP/ECN/QoS/AutoDoH sin tocar el sistema operativo"},
	{Cmd: "mesh.pqc_health", Mutating: false, ArgsSchema: "{}", Description: "Ejecutar autotest PQC ML-KEM-768 + Ed25519 + X25519"},
	{Cmd: "shield.optimize.apply", Mutating: true, ArgsSchema: "{}", Description: "MUTACIÓN OS: Aplicar tuning TCP/ECN/QoS/AutoDoH con snapshot y rollback automático"},
	{Cmd: "shield.optimize.rollback", Mutating: true, ArgsSchema: "{}", Description: "MUTACIÓN OS: Revertir optimizaciones TCP/QoS aplicadas previamente"},
	{Cmd: "shield.pac.enable", Mutating: true, ArgsSchema: "{}", Description: "MUTACIÓN OS: Activar proxy PAC WinINET local (Anti-SSRF + .ipv7)"},
	{Cmd: "shield.pac.disable", Mutating: true, ArgsSchema: "{}", Description: "MUTACIÓN OS: Restaurar proxy PAC WinINET previo"},
	{Cmd: "shield.system_dns.enable", Mutating: true, ArgsSchema: "{\"iface\":\"\"}", Description: "MUTACIÓN OS: Enrutar DNS del SO a NetPulse (requiere Admin y DNS en :53)"},
	{Cmd: "shield.system_dns.restore", Mutating: true, ArgsSchema: "{}", Description: "MUTACIÓN OS: Restaurar DNS del SO desde snapshot"},
	{Cmd: "shield.block_ip", Mutating: true, ArgsSchema: "{\"ip\":\"1.2.3.4\",\"reason\":\"...\"}", Description: "MUTACIÓN OS: Bloquear IP pública en firewall OS bajo Zero NetLoss"},
	{Cmd: "shield.unblock_ip", Mutating: true, ArgsSchema: "{\"ip\":\"1.2.3.4\"}", Description: "MUTACIÓN OS: Quitar regla firewall NetPulse para una IP"},
	{Cmd: "shield.gateway_pin.reset", Mutating: true, ArgsSchema: "{}", Description: "MUTACIÓN OS: Limpiar y re-fijar MAC confiable del router en gateway_arp_pin.json"},
}

var aiCommandIndex = func() map[string]AICommandMeta {
	m := make(map[string]AICommandMeta, len(aiCommandCatalog))
	for _, c := range aiCommandCatalog {
		m[c.Cmd] = c
	}
	return m
}()

// NewAIAssistant initializes DeepSeek configuration and sealed key loading under stateDir.
func NewAIAssistant(stateDir string) *AIAssistant {
	a := &AIAssistant{
		StateDir:   stateDir,
		HTTPClient: &http.Client{Timeout: 45 * time.Second},
		Endpoint:   defaultDeepSeekURL,
		Model:      defaultDeepSeekModel,
		source:     "none",
	}
	if envURL := strings.TrimSpace(os.Getenv("DEEPSEEK_BASE_URL")); envURL != "" {
		a.Endpoint = envURL
	}
	if envModel := strings.TrimSpace(os.Getenv("DEEPSEEK_MODEL")); envModel != "" {
		a.Model = envModel
	}
	a.loadPersisted()
	return a
}

func (a *AIAssistant) cfgPath() string { return filepath.Join(a.StateDir, "ai_config.json") }
func (a *AIAssistant) keyPath() string { return filepath.Join(a.StateDir, "deepseek_key.enc.json") }

func (a *AIAssistant) loadPersisted() {
	if raw, err := os.ReadFile(a.cfgPath()); err == nil {
		var cfg struct {
			Endpoint string `json:"endpoint"`
			Model    string `json:"model"`
		}
		if json.Unmarshal(raw, &cfg) == nil {
			if strings.TrimSpace(cfg.Endpoint) != "" {
				a.Endpoint = strings.TrimSpace(cfg.Endpoint)
			}
			if strings.TrimSpace(cfg.Model) != "" {
				a.Model = strings.TrimSpace(cfg.Model)
			}
		}
	}
	if rawKey, err := os.ReadFile(a.keyPath()); err == nil {
		if plain, oerr := mesh.OpenSecret(rawKey, ""); oerr == nil && strings.TrimSpace(string(plain)) != "" {
			a.apiKey = strings.TrimSpace(string(plain))
			a.source = "keystore"
			return
		}
	}
	if envKey := strings.TrimSpace(os.Getenv("DEEPSEEK_API_KEY")); envKey != "" {
		a.apiKey = envKey
		a.source = "env"
	}
}

func maskSecretKey(k string) string {
	s := strings.TrimSpace(k)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:3] + "..." + s[len(s)-4:]
}

func validateAIEndpoint(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("invalid DeepSeek endpoint URL")
	}
	return strings.TrimSpace(raw), nil
}

// ConfigSummary exposes safe non-secret DeepSeek metadata and allowlisted skill commands.
func (a *AIAssistant) ConfigSummary() map[string]any {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return map[string]any{
		"configured": a.apiKey != "",
		"masked_key": maskSecretKey(a.apiKey),
		"source":     a.source,
		"model":      a.Model,
		"endpoint":   a.Endpoint,
		"commands":   aiCommandCatalog,
	}
}

// UpdateConfig validates and stores DeepSeek settings, sealing the API key with DPAPI/AES-GCM.
func (a *AIAssistant) UpdateConfig(apiKey, model, endpoint string, clearKey bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.TrimSpace(endpoint) != "" {
		cleanURL, err := validateAIEndpoint(endpoint)
		if err != nil {
			return err
		}
		a.Endpoint = cleanURL
	}
	if strings.TrimSpace(model) != "" {
		a.Model = strings.TrimSpace(model)
	}
	if clearKey {
		_ = os.Remove(a.keyPath())
		a.apiKey = strings.TrimSpace(os.Getenv("DEEPSEEK_API_KEY"))
		if a.apiKey != "" {
			a.source = "env"
		} else {
			a.source = "none"
		}
	} else if k := strings.TrimSpace(apiKey); k != "" {
		sealed, err := mesh.SealSecret([]byte(k), "")
		if err != nil {
			return err
		}
		if err := core.AtomicWriteFile(a.keyPath(), sealed); err != nil {
			return err
		}
		a.apiKey = k
		a.source = "keystore"
	}
	cfgBytes, _ := json.MarshalIndent(map[string]string{"endpoint": a.Endpoint, "model": a.Model}, "", "  ")
	return core.AtomicWriteFile(a.cfgPath(), cfgBytes)
}

func (r *Runtime) buildAISkillPrompt() string {
	st := r.StatusPayload()
	audit := r.Shield.RunAudit(r.Feeds.CollectiveBlockedIPs())
	snap := map[string]any{
		"status":        st,
		"threat_level":  audit.ThreatLevel,
		"risk_score":    audit.RiskScore,
		"wifi":          audit.WiFi.Primary,
		"arp_gateway":   map[string]any{"ip": audit.ARP.GatewayIP, "mac": audit.ARP.GatewayMAC, "pin_status": audit.ARP.GatewayPinStatus, "anomalies": audit.ARP.Anomalies},
		"tcp_stack":       audit.TCPStack,
		"wildcard_sample": audit.WildcardSample,
		"findings":        audit.Findings,
		"firewall_all":  audit.Firewall.AllEnabled,
	}
	snapJSON, _ := json.Marshal(snap)
	catJSON, _ := json.Marshal(aiCommandCatalog)
	return "Eres el Asistente IA experto de NetPulse (Go 1.26, Zero NetLoss). " +
		"Tu misión es traducir métricas técnicas de red a lenguaje claro, certero y visualmente dinámico en español, operando NetPulse EXCLUSIVAMENTE mediante el catálogo cerrado de comandos.\n" +
		"REGLAS DE OPERACIÓN:\n" +
		"1) Responde SIEMPRE en JSON estricto: {\"explanation\":\"...\",\"actions\":[{\"cmd\":\"...\",\"args\":{},\"reason\":\"...\"}]}.\n" +
		"2) Usa únicamente comandos de ALLOWED_COMMANDS con sus argumentos válidos. NUNCA inventes comandos de shell/PowerShell.\n" +
		"3) Si necesitas medir latencia/bufferbloat, sockets, ARP o DNS actualizado antes de concluir, propón acciones mutating=false (ej. probe.run, shield.audit, dns.health).\n" +
		"4) Las acciones mutating=true requieren confirmación del usuario en UI; inclúyelas en actions con reason clara solo si realmente ayudan.\n" +
		"5) Precisión absoluta: nunca inventes cifras, procesos, IPs ni estados ausentes en LIVE_NETPULSE_SNAPSHOT o resultados ejecutados.\n" +
		"FORMATO VISUAL OBLIGATORIO DE \"explanation\" (Markdown rico dentro del string JSON usando \\n):\n" +
		"- Estructura con título principal (## 📡 ...) y subtítulos breves (### ⚡ ..., ### 🛡️ ..., ### 🔧 ...); evita párrafos largos separados solo por comas.\n" +
		"- Destaca valores exactos, puertos, dominios y comandos con código inline (`12.4 ms`, `A+`, `:53553`, `probe.run`) y conclusiones clave en **negrita**.\n" +
		"- Usa listas cortas (`- ` o `1. `), tablas Markdown compactas (`| Métrica | Valor | Estado |`) o micro-esquemas visuales (`PC → DNS Guard → DoH PQC`, barras `████░░ 75%`) para aclarar comparativas.\n" +
		"- Incluye emojis semánticos aclarativos (`🟢` óptimo, `🟡` aviso, `🔴` riesgo, `⚡` velocidad, `🛡️` seguridad, `📡` señal, `🔍` hallazgo, `✅` OK, `⚠️` precaución).\n" +
		"- Cierra con una nota destacada (`> 💡 **Siguiente paso:** ...` o `> ⚠️ **Recomendación:** ...`).\n" +
		"ALLOWED_COMMANDS=" + string(catJSON) + "\nLIVE_NETPULSE_SNAPSHOT=" + string(snapJSON)
}

func parseAIPlanJSON(raw string) (aiPlanResponse, error) {
	txt := strings.TrimSpace(raw)
	if strings.HasPrefix(txt, "```") {
		txt = strings.TrimPrefix(txt, "```json")
		txt = strings.TrimPrefix(txt, "```")
		txt = strings.TrimSuffix(txt, "```")
		txt = strings.TrimSpace(txt)
	}
	var out aiPlanResponse
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		if l, r := strings.IndexByte(txt, '{'), strings.LastIndexByte(txt, '}'); l >= 0 && r > l {
			if err2 := json.Unmarshal([]byte(txt[l:r+1]), &out); err2 == nil {
				return normalizeAIPlan(out), nil
			}
		}
		return aiPlanResponse{Explanation: txt, Actions: []AIAction{}}, nil
	}
	return normalizeAIPlan(out), nil
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func normalizeAIPlan(p aiPlanResponse) aiPlanResponse {
	p.Explanation = strings.TrimSpace(p.Explanation)
	if !strings.Contains(p.Explanation, "\n") && strings.Contains(p.Explanation, "\\n") {
		p.Explanation = strings.ReplaceAll(p.Explanation, "\\n", "\n")
		p.Explanation = strings.ReplaceAll(p.Explanation, "\\t", "  ")
	}
	if p.Actions == nil {
		p.Actions = []AIAction{}
	}
	if len(p.Actions) > 5 {
		p.Actions = p.Actions[:5]
	}
	return p
}

func argStr(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func argInt(args map[string]any, key string, def int) int {
	if args == nil {
		return def
	}
	if f, ok := args[key].(float64); ok {
		return int(f)
	}
	return def
}

func (r *Runtime) dispatchAICommand(ctx context.Context, act AIAction, allowMutate bool) AIExecResult {
	spec, ok := aiCommandIndex[act.Cmd]
	if !ok {
		return AIExecResult{Cmd: act.Cmd, OK: false, Error: "unknown_or_disallowed_command"}
	}
	if spec.Mutating && !allowMutate {
		return AIExecResult{Cmd: act.Cmd, OK: false, Mutating: true, Error: "mutation_requires_confirmation"}
	}
	var res any
	var err error
	switch act.Cmd {
	case "probe.run":
		res = r.RunCausalProbe(ctx)
	case "shield.audit":
		res = r.Shield.RunAudit(r.Feeds.CollectiveBlockedIPs())
	case "shield.persistence":
		res = r.Shield.InspectPersistence()
	case "dns.health":
		res = map[string]any{"upstreams": r.DNS.ProbeEncryptedUpstreams(false), "os_readiness": r.Shield.InspectEncryptedDNSReadiness()}
	case "dns.check":
		res = r.DNS.CheckDomain(argStr(act.Args, "target"))
	case "dns.rules.allow":
		err = r.Feeds.AddCustomAllow(argStr(act.Args, "domain"))
	case "dns.rules.block":
		err = r.Feeds.AddCustomBlock(argStr(act.Args, "domain"))
	case "dns.rules.remove":
		err = r.Feeds.RemoveCustomRule(argStr(act.Args, "domain"))
	case "dns.cache.clear":
		r.DNS.ClearCache(true)
		res = map[string]any{"cleared": true, "dns": r.DNS.Status()}
	case "dns.refresh":
		res = r.Feeds.Refresh(ctx, nil)
		r.DNS.ClearCache(true)
	case "socks5.evaluate":
		okEval, reason, cands := r.Proxy.Policy.EvaluateCandidates(argStr(act.Args, "target"), argInt(act.Args, "port", 443))
		res = map[string]any{"allowed": okEval, "reason": reason, "candidates": cands}
	case "shield.optimize.preview":
		res = r.Shield.GenerateOptimizationPlan()
	case "mesh.pqc_health":
		res = mesh.PQCSelfTest()
	case "shield.optimize.apply":
		res = r.Shield.ApplyNetworkOptimizations(true)
	case "shield.optimize.rollback":
		res = r.Shield.RollbackNetworkOptimizations(true)
	case "shield.pac.enable":
		res = r.Shield.EnableSystemPACProxy(fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", r.Config.APIPort), true)
	case "shield.pac.disable":
		res = r.Shield.RestoreSystemPACProxy(true)
	case "shield.system_dns.enable":
		port, _ := r.DNS.Status()["port"].(int)
		res = r.Shield.EnableSystemDNSGuard(argStr(act.Args, "iface"), "127.0.0.1", port, true)
	case "shield.system_dns.restore":
		res = r.Shield.RestoreSystemDNS(true)
	case "shield.block_ip":
		reason := argStr(act.Args, "reason")
		if reason == "" {
			reason = "deepseek-ai-guard"
		}
		res = r.Shield.BlockIP(argStr(act.Args, "ip"), reason, true)
	case "shield.unblock_ip":
		res = r.Shield.UnblockIP(argStr(act.Args, "ip"), true)
	case "shield.gateway_pin.reset":
		res = r.Shield.ResetGatewayPin(true)
	}
	if err != nil {
		return AIExecResult{Cmd: act.Cmd, OK: false, Mutating: spec.Mutating, Error: err.Error()}
	}
	if strings.HasPrefix(act.Cmd, "dns.rules.") {
		r.DNS.ClearCache(true)
		res = map[string]any{"updated": true, "domain": argStr(act.Args, "domain")}
	}
	return AIExecResult{Cmd: act.Cmd, OK: true, Mutating: spec.Mutating, Result: res}
}

func (a *AIAssistant) callDeepSeek(ctx context.Context, messages []aiChatMsg) (aiPlanResponse, error) {
	a.mu.RLock()
	apiKey, endpoint, model := a.apiKey, a.Endpoint, a.Model
	a.mu.RUnlock()
	if apiKey == "" {
		return aiPlanResponse{}, fmt.Errorf("deepseek_api_key_not_configured")
	}
	reqBody, _ := json.Marshal(map[string]any{
		"model":           model,
		"messages":        messages,
		"temperature":     0.2,
		"max_tokens":      1500,
		"response_format": map[string]string{"type": "json_object"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return aiPlanResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		return aiPlanResponse{}, fmt.Errorf("deepseek request error: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode != http.StatusOK {
		return aiPlanResponse{}, fmt.Errorf("deepseek HTTP %d: %s", resp.StatusCode, strings.TrimSpace(truncateUTF8(string(raw), 240)))
	}
	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &completion); err != nil || len(completion.Choices) == 0 {
		return aiPlanResponse{}, fmt.Errorf("invalid deepseek completion payload")
	}
	return parseAIPlanJSON(completion.Choices[0].Message.Content)
}

func sanitizeAIHistory(history []aiChatMsg) []aiChatMsg {
	var out []aiChatMsg
	if len(history) > 6 {
		history = history[len(history)-6:]
	}
	for _, h := range history {
		role := strings.ToLower(strings.TrimSpace(h.Role))
		if role != "user" && role != "assistant" {
			continue
		}
		txt := strings.TrimSpace(truncateUTF8(h.Content, 1500))
		if txt != "" {
			out = append(out, aiChatMsg{Role: role, Content: txt})
		}
	}
	return out
}

func partitionAIActions(actions []AIAction) (safe []AIAction, pending []AIAction, rejected []string) {
	safe, pending, rejected = []AIAction{}, []AIAction{}, []string{}
	for _, act := range actions {
		spec, ok := aiCommandIndex[act.Cmd]
		if !ok {
			rejected = append(rejected, act.Cmd)
			continue
		}
		if spec.Mutating {
			pending = append(pending, act)
		} else {
			safe = append(safe, act)
		}
	}
	return safe, pending, rejected
}

// ChatWithAI runs DeepSeek skill orchestration, auto-executes safe reads, and queues OS mutations safely.
func (r *Runtime) ChatWithAI(ctx context.Context, prompt string, history []aiChatMsg, autoRead bool) map[string]any {
	cleanPrompt := strings.TrimSpace(truncateUTF8(prompt, 4096))
	msgs := []aiChatMsg{{Role: "system", Content: r.buildAISkillPrompt()}}
	msgs = append(msgs, sanitizeAIHistory(history)...)
	msgs = append(msgs, aiChatMsg{Role: "user", Content: cleanPrompt})

	plan, err := r.AI.callDeepSeek(ctx, msgs)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	safe, pending, rejected := partitionAIActions(plan.Actions)
	executed := []AIExecResult{}
	if autoRead && len(safe) > 0 {
		for _, act := range safe {
			executed = append(executed, r.dispatchAICommand(ctx, act, false))
		}
		execJSON, _ := json.Marshal(executed)
		followMsgs := append(msgs,
			aiChatMsg{Role: "assistant", Content: plan.Explanation},
			aiChatMsg{Role: "user", Content: "Resultados reales recién ejecutados por NetPulse. Tradúcelos con precisión usando Markdown enriquecido (títulos ##, subtítulos ###, **negritas**, métricas en `código`, viñetas/tabla, emojis 🟢/🟡/🔴 y cierre > 💡) y propón mutaciones Zero NetLoss solo si hacen falta:\n" + string(execJSON)},
		)
		if plan2, ferr := r.AI.callDeepSeek(ctx, followMsgs); ferr == nil && strings.TrimSpace(plan2.Explanation) != "" {
			plan.Explanation = plan2.Explanation
			_, pending2, rej2 := partitionAIActions(plan2.Actions)
			if len(pending2) > 0 {
				pending = pending2
			}
			rejected = append(rejected, rej2...)
		}
	} else {
		pending = append(safe, pending...)
	}
	return map[string]any{
		"ok":                true,
		"explanation":       plan.Explanation,
		"executed":          executed,
		"pending_mutations": pending,
		"rejected":          rejected,
		"status":            r.StatusPayload(),
	}
}
