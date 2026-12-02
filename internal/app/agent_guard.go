package app

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"netpulse/internal/core"
)

type aiConfirmGrant struct {
	DigestSHA256 string
	ExpiresAt    int64
}

func sanitizeUntrustedValue(v any, seen map[string]bool) any {
	switch tv := v.(type) {
	case string:
		cleaned, reasons := core.SanitizeUntrustedPromptText(tv)
		for _, r := range reasons {
			seen[r] = true
		}
		return cleaned
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = sanitizeUntrustedValue(item, seen)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			cleanKey, _ := core.SanitizeUntrustedPromptText(k)
			out[cleanKey] = sanitizeUntrustedValue(val, seen)
		}
		return out
	default:
		return v
	}
}

// SanitizeTelemetryJSON sanitizes string leaves inside JSON telemetry and reports detected IPI markers.
func SanitizeTelemetryJSON(raw []byte) ([]byte, []string) {
	seen := map[string]bool{}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		cleaned, reasons := core.SanitizeUntrustedPromptText(string(raw))
		return []byte(cleaned), reasons
	}
	clean := sanitizeUntrustedValue(doc, seen)
	b, err := json.Marshal(clean)
	if err != nil {
		return raw, sortedGuardKeys(seen)
	}
	return b, sortedGuardKeys(seen)
}

func sortedGuardKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RandomBoundaryNonce generates a cryptographic lowercase hex nonce for untrusted fences and confirmation tokens.
func RandomBoundaryNonce(nBytes int) string {
	if nBytes <= 0 {
		nBytes = 8
	}
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// CanonicalActionsDigest hashes cmd and args deterministically so nonces bind strictly to exact mutations.
func CanonicalActionsDigest(actions []AIAction) string {
	norm := make([]map[string]any, 0, len(actions))
	for _, a := range actions {
		args := a.Args
		if args == nil {
			args = map[string]any{}
		}
		norm = append(norm, map[string]any{
			"cmd":  strings.TrimSpace(a.Cmd),
			"args": args,
		})
	}
	raw, _ := json.Marshal(norm)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func filterPlan2Mutations(plan1Pending, plan2Pending []AIAction, injSignals []string) ([]AIAction, []string) {
	if len(injSignals) == 0 {
		if len(plan2Pending) > 0 {
			return plan2Pending, nil
		}
		return plan1Pending, nil
	}
	allowed := make(map[string]bool, len(plan1Pending))
	for _, a := range plan1Pending {
		allowed[CanonicalActionsDigest([]AIAction{a})] = true
	}
	var kept []AIAction
	var blocked []string
	for _, a := range plan2Pending {
		if allowed[CanonicalActionsDigest([]AIAction{a})] {
			kept = append(kept, a)
		} else {
			blocked = append(blocked, "agentguard_ipi_blocked:"+a.Cmd)
		}
	}
	if len(kept) == 0 && len(plan1Pending) > 0 {
		kept = plan1Pending
	}
	return kept, blocked
}

func filterInjectedActions(actions []AIAction) ([]AIAction, []string) {
	safe := make([]AIAction, 0, len(actions))
	var blocked []string
	for _, act := range actions {
		raw, _ := json.Marshal(map[string]any{"reason": act.Reason, "args": act.Args})
		if hitCmd, _ := core.InspectPromptInjection(act.Cmd); hitCmd {
			blocked = append(blocked, "agentguard_ipi_blocked:"+act.Cmd)
			continue
		}
		if hitArgs, _ := core.InspectPromptInjection(string(raw)); hitArgs {
			blocked = append(blocked, "agentguard_ipi_blocked:"+act.Cmd)
			continue
		}
		safe = append(safe, act)
	}
	return safe, blocked
}

// IssueConfirmNonce creates a single-use cryptographic confirmation token bound to exact pending mutations.
func (a *AIAssistant) IssueConfirmNonce(actions []AIAction) string {
	if len(actions) == 0 {
		return ""
	}
	nonce := RandomBoundaryNonce(16)
	now := time.Now().Unix()
	grant := aiConfirmGrant{
		DigestSHA256: CanonicalActionsDigest(actions),
		ExpiresAt:    now + 600,
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.confirmNonces == nil {
		a.confirmNonces = map[string]aiConfirmGrant{}
	}
	for k, g := range a.confirmNonces {
		if g.ExpiresAt < now || len(a.confirmNonces) >= 64 {
			delete(a.confirmNonces, k)
		}
	}
	a.confirmNonces[nonce] = grant
	return nonce
}

// ValidateAndConsumeConfirmNonce verifies and consumes a single-use nonce bound to the exact mutation payload.
func (a *AIAssistant) ValidateAndConsumeConfirmNonce(nonce string, actions []AIAction) error {
	tok := strings.TrimSpace(nonce)
	if tok == "" {
		return fmt.Errorf("missing_confirm_nonce")
	}
	want := CanonicalActionsDigest(actions)
	now := time.Now().Unix()
	a.mu.Lock()
	grant, ok := a.confirmNonces[tok]
	if ok {
		delete(a.confirmNonces, tok)
	}
	a.mu.Unlock()
	if !ok {
		return fmt.Errorf("invalid_or_replayed_confirm_nonce")
	}
	if now > grant.ExpiresAt {
		return fmt.Errorf("expired_confirm_nonce")
	}
	if subtle.ConstantTimeCompare([]byte(grant.DigestSHA256), []byte(want)) != 1 {
		return fmt.Errorf("confirm_nonce_action_mismatch")
	}
	return nil
}

// IsStrictNonce reports whether cryptographic confirm_nonce verification is mandatory for mutations.
func (a *AIAssistant) IsStrictNonce() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.StrictNonce
}

func (a *AIAssistant) recordGuardEvent(sanitized, blocked int, reasons []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.guardSanitized += int64(sanitized)
	a.guardBlocked += int64(blocked)
	if len(reasons) > 0 {
		a.lastGuardReason = strings.Join(reasons, ",")
	}
}

// GuardSummary returns AgentGuard runtime telemetry for UI and health checks.
func (a *AIAssistant) GuardSummary() map[string]any {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.guardSummaryLocked()
}

func (a *AIAssistant) guardSummaryLocked() map[string]any {
	return map[string]any{
		"fence_isolated":   true,
		"strict_nonce":     a.StrictNonce,
		"sanitized_events": a.guardSanitized,
		"blocked_events":   a.guardBlocked,
		"pending_nonces":   len(a.confirmNonces),
		"last_reason":      a.lastGuardReason,
	}
}
