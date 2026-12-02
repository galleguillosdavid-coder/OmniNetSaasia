//go:build !windows

package mesh

// FindWintunDLL returns empty outside Windows.
func FindWintunDLL() string { return "" }

// DetectWintun reports non-Windows status cleanly.
func DetectWintun(isAdmin bool) map[string]any {
	return map[string]any{
		"platform":        "non-windows",
		"dll_found":       false,
		"driver_loadable": false,
		"is_admin":        isAdmin,
	}
}

// StartWintunGate safely refuses Wintun on non-Windows.
func StartWintunGate(execute, isAdmin bool) map[string]any {
	out := DetectWintun(isAdmin)
	out["success"] = false
	out["simulated"] = !execute
	out["error"] = "Wintun kernel tunnel only runs on Windows"
	return out
}
