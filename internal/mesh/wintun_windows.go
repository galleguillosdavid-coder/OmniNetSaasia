//go:build windows

package mesh

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// FindWintunDLL locates bundled or system wintun.dll on Windows.
func FindWintunDLL() string {
	var cands []string
	if exe, err := os.Executable(); err == nil {
		ed := filepath.Dir(exe)
		cands = append(cands, filepath.Join(ed, "wintun.dll"), filepath.Join(ed, "dist", "wintun.dll"))
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(wd, "dist", "wintun.dll"), filepath.Join(wd, "wintun.dll"))
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	cands = append(cands, filepath.Join(sysRoot, "System32", "wintun.dll"))
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// DetectWintun probes wintun.dll loadability and elevation without mutating OS state.
func DetectWintun(isAdmin bool) map[string]any {
	dllPath := FindWintunDLL()
	loadable := false
	var loadErr string
	if dllPath != "" {
		dll, err := syscall.LoadDLL(dllPath)
		if err != nil {
			loadErr = err.Error()
		} else {
			_, e1 := dll.FindProc("WintunCreateAdapter")
			_, e2 := dll.FindProc("WintunStartSession")
			loadable = e1 == nil && e2 == nil
			_ = dll.Release()
		}
	}
	return map[string]any{
		"platform":        "windows",
		"dll_found":       dllPath != "",
		"dll_path":        dllPath,
		"driver_loadable": loadable,
		"is_admin":        isAdmin,
		"load_error":      loadErr,
	}
}

// StartWintunGate enforces Zero NetLoss preconditions before opening a kernel adapter.
func StartWintunGate(execute, isAdmin bool) map[string]any {
	probe := DetectWintun(isAdmin)
	if !execute {
		probe["success"] = false
		probe["simulated"] = true
		probe["reason"] = "Zero NetLoss requires execute=true and Administrator privileges"
		return probe
	}
	if found, _ := probe["dll_found"].(bool); !found {
		probe["success"] = false
		probe["error"] = "wintun.dll not found"
		return probe
	}
	if !isAdmin {
		probe["success"] = false
		probe["error"] = "Administrator privileges required for Wintun"
		return probe
	}
	probe["success"] = false
	probe["ready"] = true
	probe["message"] = fmt.Sprintf("Wintun verified at %v", probe["dll_path"])
	return probe
}
