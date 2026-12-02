package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func newMockDeepSeekServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test-netpulse-123456" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Model    string      `json:"model"`
			Messages []aiChatMsg `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) < 2 {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		sys := req.Messages[0].Content
		if !strings.Contains(sys, "ALLOWED_COMMANDS=") || !strings.Contains(sys, "LIVE_NETPULSE_SNAPSHOT=") || !strings.Contains(sys, "FORMATO VISUAL OBLIGATORIO") {
			http.Error(w, "missing skill prompt", http.StatusBadRequest)
			return
		}
		n := calls.Add(1)
		reply := `{"explanation":"Diagnóstico inicial listo.","actions":[{"cmd":"dns.check","args":{"target":"cloudflare.com"}},{"cmd":"shell.exec","args":{"cmd":"whoami"}},{"cmd":"shield.gateway_pin.reset","reason":"Re-fijar MAC confiable"}]}`
		if n >= 2 {
			last := req.Messages[len(req.Messages)-1].Content
			if !strings.Contains(last, "cloudflare.com") {
				http.Error(w, "missing executed command output", http.StatusBadRequest)
				return
			}
			reply = `{"explanation":"## 🛡️ Diagnóstico DNS\n\n- 🟢 **Estado:** Tu DNS es seguro para ` + "`cloudflare.com`" + `.\n\n> 💡 **Siguiente paso:** Confirma si quieres re-fijar la MAC del router.","actions":[{"cmd":"shield.gateway_pin.reset","reason":"Re-fijar MAC confiable"}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": reply}}},
		})
	}))
	return srv, &calls
}

func TestDeepSeekAIAssistantConfigChatAndZeroNetLoss(t *testing.T) {
	mockDS, calls := newMockDeepSeekServer(t)
	defer mockDS.Close()

	rt := newTestRuntime(t, "ai-test-token")
	srv, _, err := StartHTTPServer(rt)
	if err != nil {
		t.Fatalf("StartHTTPServer failed: %v", err)
	}
	defer ShutdownHTTPServer(srv, rt)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", rt.Config.APIPort)
	client := &http.Client{Timeout: 8 * time.Second}
	tok := "ai-test-token"

	code, cfg, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/ai/config", tok, map[string]any{
		"api_key":  "sk-test-netpulse-123456",
		"model":    "deepseek-chat",
		"endpoint": mockDS.URL,
	})
	if code != http.StatusOK || cfg["configured"] != true || cfg["masked_key"] != "sk-...3456" || cfg["source"] != "keystore" {
		t.Fatalf("unexpected /api/ai/config save (%d): %+v", code, cfg)
	}

	reqRaw, _ := http.NewRequest(http.MethodGet, baseURL+"/api/ai/config", nil)
	reqRaw.Header.Set("Authorization", "Bearer "+tok)
	respRaw, err := client.Do(reqRaw)
	if err != nil {
		t.Fatalf("GET /api/ai/config failed: %v", err)
	}
	rawCfgBytes, _ := io.ReadAll(respRaw.Body)
	_ = respRaw.Body.Close()
	if strings.Contains(string(rawCfgBytes), "sk-test-netpulse-123456") {
		t.Fatalf("API key leaked in GET /api/ai/config")
	}

	sealedDisk, err := os.ReadFile(filepath.Join(rt.Config.StateDir, "deepseek_key.enc.json"))
	if err != nil || strings.Contains(string(sealedDisk), "sk-test-netpulse-123456") {
		t.Fatalf("sealed key file invalid or unencrypted (err=%v)", err)
	}

	code, chatRes, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/ai/chat", tok, map[string]any{
		"prompt":    "Analiza cloudflare.com y re-fija mi router",
		"auto_read": true,
	})
	expl, _ := chatRes["explanation"].(string)
	execList, _ := chatRes["executed"].([]any)
	rejList, _ := chatRes["rejected"].([]any)
	pendList, _ := chatRes["pending_mutations"].([]any)
	if code != http.StatusOK || chatRes["ok"] != true || !strings.Contains(expl, "Tu DNS es seguro") || calls.Load() != 2 {
		t.Fatalf("unexpected /api/ai/chat response (%d, calls=%d): %+v", code, calls.Load(), chatRes)
	}
	if len(execList) != 1 || len(rejList) != 1 || len(pendList) != 1 {
		t.Fatalf("expected 1 executed, 1 rejected, 1 pending; got exec=%d rej=%d pend=%d", len(execList), len(rejList), len(pendList))
	}

	code, deniedMut, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/ai/execute", tok, map[string]any{
		"actions":           []map[string]any{{"cmd": "shield.gateway_pin.reset"}},
		"execute_mutations": false,
	})
	denResults, _ := deniedMut["results"].([]any)
	if code != http.StatusOK || deniedMut["success"] != false || len(denResults) != 1 {
		t.Fatalf("expected denied mutation without explicit confirmation (%d): %+v", code, deniedMut)
	}
	if first, _ := denResults[0].(map[string]any); first["error"] != "mutation_requires_confirmation" {
		t.Fatalf("expected mutation_requires_confirmation error, got: %+v", first)
	}

	code, okMut, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/ai/execute", tok, map[string]any{
		"actions": []map[string]any{
			{"cmd": "shield.gateway_pin.reset"},
			{"cmd": "shield.block_ip", "args": map[string]any{"ip": "127.0.0.1"}},
		},
		"execute_mutations": true,
	})
	mutResults, _ := okMut["results"].([]any)
	if code != http.StatusOK || okMut["success"] != true || len(mutResults) != 2 {
		t.Fatalf("expected confirmed mutations to dispatch (%d): %+v", code, okMut)
	}
	if sec, _ := mutResults[1].(map[string]any); sec != nil {
		if blkRes, _ := sec["result"].(map[string]any); blkRes["protected"] != true || blkRes["success"] != false {
			t.Fatalf("expected Zero NetLoss to protect loopback IP, got: %+v", blkRes)
		}
	}

	code, cleared, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/ai/config", tok, map[string]any{"clear_key": true})
	if code != http.StatusOK || cleared["configured"] != false || cleared["masked_key"] != "" {
		t.Fatalf("expected cleared DeepSeek config (%d): %+v", code, cleared)
	}
}

func TestAIPromptFormattingAndUTF8Safety(t *testing.T) {
	rt := newTestRuntime(t, "")
	sysPrompt := rt.buildAISkillPrompt()
	for _, want := range []string{"FORMATO VISUAL OBLIGATORIO", "## 📡", "**negrita**", "🟢", "🔴"} {
		if !strings.Contains(sysPrompt, want) {
			t.Fatalf("buildAISkillPrompt missing formatting rule %q", want)
		}
	}

	plan, err := parseAIPlanJSON(`{"explanation":"## 📡 Estado\\n- 🟢 **OK**","actions":[]}`)
	if err != nil || !strings.Contains(plan.Explanation, "\n- 🟢 **OK**") {
		t.Fatalf("expected double-escaped newline normalization, got err=%v expl=%q", err, plan.Explanation)
	}

	emojiBurst := strings.Repeat("🟢🛡️📡", 40)
	cut := truncateUTF8(emojiBurst, 17)
	if !utf8.ValidString(cut) || len(cut) > 17 {
		t.Fatalf("truncateUTF8 broke UTF-8 rune boundary: valid=%v len=%d", utf8.ValidString(cut), len(cut))
	}
}

func TestAIRetry429OllamaFallbackHistoryCompressionAndPlaybooks(t *testing.T) {
	var dsHits atomic.Int32
	dsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := dsHits.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "rate limit", http.StatusTooManyRequests)
			return
		}
		if n == 2 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Messages []aiChatMsg `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Messages) < 3 || !strings.Contains(req.Messages[1].Content, "RESUMEN_HISTORIAL_COMPRIMIDO") {
			http.Error(w, "missing compressed history", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{
				"content": `{"explanation":"## 🎮 Plan Gaming\n- **SQM activo**","actions":[{"cmd":"router.wizard","args":{"need":"gaming","verify_probe":false}}]}`,
			}}},
		})
	}))
	defer dsSrv.Close()

	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"explanation":"## 🦙 Ollama Local\n- 🟢 **Auditoría AV lista**","actions":[{"cmd":"av.audit"}]}`,
			},
		})
	}))
	defer ollamaSrv.Close()

	rt := newTestRuntime(t, "")
	if err := rt.AI.UpdateConfig("sk-retry-test-key", "deepseek-chat", dsSrv.URL, false); err != nil {
		t.Fatal(err)
	}
	on := true
	if err := rt.AI.UpdateOllamaConfig(&on, ollamaSrv.URL, "llama3.2"); err != nil {
		t.Fatal(err)
	}
	var longHist []aiChatMsg
	for i := 0; i < 6; i++ {
		longHist = append(longHist, aiChatMsg{Role: "user", Content: fmt.Sprintf("turno previo %d sobre ping y bufferbloat", i)})
	}
	res := rt.ChatWithAI(t.Context(), "Configura router para gaming", longHist, true)
	if res["ok"] != true || res["provider"] != "deepseek" || res["history_compressed"] != true || dsHits.Load() < 3 {
		t.Fatalf("expected DeepSeek retry recovery + compressed history, hits=%d res=%+v", dsHits.Load(), res)
	}
	execRes, _ := res["executed"].([]AIExecResult)
	if len(execRes) != 1 || execRes[0].Cmd != "router.wizard" || !execRes[0].OK {
		t.Fatalf("expected router.wizard playbook execution, got %+v", execRes)
	}

	// Clear DeepSeek key -> Ollama local fallback takes over transparently + av.audit playbook
	_ = rt.AI.UpdateConfig("", "", "", true)
	resO := rt.ChatWithAI(t.Context(), "Audita mi antivirus local", nil, true)
	if resO["ok"] != true || resO["provider"] != "ollama" {
		t.Fatalf("expected Ollama fallback when DeepSeek key missing, got %+v", resO)
	}
	execO, _ := resO["executed"].([]AIExecResult)
	if len(execO) != 1 || execO[0].Cmd != "av.audit" || !execO[0].OK {
		t.Fatalf("expected av.audit playbook via Ollama fallback, got %+v", execO)
	}
	// Verify snapshot.capture (safe) and snapshot.rollback Zero NetLoss gating
	snapCap := rt.dispatchAICommand(t.Context(), AIAction{Cmd: "snapshot.capture", Args: map[string]any{"reason": "ai_test"}}, false)
	if !snapCap.OK || snapCap.Mutating {
		t.Fatalf("expected safe snapshot.capture execution, got %+v", snapCap)
	}
	snapDenied := rt.dispatchAICommand(t.Context(), AIAction{Cmd: "snapshot.rollback"}, false)
	if snapDenied.OK || snapDenied.Error != "mutation_requires_confirmation" {
		t.Fatalf("expected snapshot.rollback blocked without confirmation, got %+v", snapDenied)
	}
	baseDenied := rt.dispatchAICommand(t.Context(), AIAction{Cmd: "shield.self_baseline.reseal"}, false)
	if baseDenied.OK || !baseDenied.Mutating || baseDenied.Error != "mutation_requires_confirmation" {
		t.Fatalf("expected shield.self_baseline.reseal gated by Zero NetLoss confirmation, got %+v", baseDenied)
	}
	baseExec := rt.dispatchAICommand(t.Context(), AIAction{Cmd: "shield.self_baseline.reseal"}, true)
	if !baseExec.OK {
		t.Fatalf("expected shield.self_baseline.reseal execute=true success, got %+v", baseExec)
	}
}
