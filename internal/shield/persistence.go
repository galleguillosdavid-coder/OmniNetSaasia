package shield

import (
	"context"
	"encoding/csv"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// PersistenceEntry describes one OS startup, registry autorun, or scheduled task item and risk score.
type PersistenceEntry struct {
	Source       string   `json:"source"`
	Name         string   `json:"name"`
	Command      string   `json:"command"`
	ExePath      string   `json:"exe_path,omitempty"`
	SignedStatus string   `json:"signed_status,omitempty"`
	Suspicious   bool     `json:"suspicious"`
	Severity     string   `json:"severity"`
	Reasons      []string `json:"reasons,omitempty"`
}

// PersistenceReport summarizes Windows autorun persistence, LOLBins, and Authenticode posture.
type PersistenceReport struct {
	Available       bool               `json:"available"`
	EntriesCount    int                `json:"entries_count"`
	SuspiciousCount int                `json:"suspicious_count"`
	UnsignedCount   int                `json:"unsigned_count"`
	Entries         []PersistenceEntry `json:"entries"`
	Suspicious      []PersistenceEntry `json:"suspicious"`
	Error           string             `json:"error,omitempty"`
}

type sigCacheItem struct {
	signed bool
	status string
	ts     time.Time
}

var (
	sigCacheMu sync.Mutex
	sigCache   = map[string]sigCacheItem{}

	lolbinNames = []string{
		"powershell.exe", "powershell", "pwsh.exe", "pwsh", "mshta.exe", "mshta",
		"rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32", "certutil.exe", "certutil",
		"bitsadmin.exe", "wscript.exe", "cscript.exe", "cmd.exe", "forfiles.exe", "wmic.exe",
	}
	obfuscatedMarkers = []string{
		"-enc ", "-encodedcommand", "frombase64string", "invoke-expression", "iex(", "iex ",
		"downloadstring", "downloadfile", "hidden", "http://", "https://", "vbscript:", "javascript:",
	}
	regLineRe = regexp.MustCompile(`^\s*(\S.*?)\s{2,}(REG_\w+)\s{2,}(.+)$`)
)

func verifyCachedAuthenticode(exePath string) (bool, string) {
	key := strings.ToLower(strings.TrimSpace(exePath))
	if key == "" {
		return false, "N/A"
	}
	sigCacheMu.Lock()
	if item, ok := sigCache[key]; ok && time.Since(item.ts) < 10*time.Minute {
		sigCacheMu.Unlock()
		return item.signed, item.status
	}
	sigCacheMu.Unlock()

	signed, status := VerifyFileAuthenticode(exePath)
	sigCacheMu.Lock()
	if len(sigCache) > 256 {
		sigCache = map[string]sigCacheItem{}
	}
	sigCache[key] = sigCacheItem{signed: signed, status: status, ts: time.Now()}
	sigCacheMu.Unlock()
	return signed, status
}

func expandWindowsEnvPath(p string) string {
	repl := []string{
		"%systemroot%", os.Getenv("SystemRoot"),
		"%windir%", os.Getenv("WINDIR"),
		"%localappdata%", os.Getenv("LOCALAPPDATA"),
		"%appdata%", os.Getenv("APPDATA"),
		"%temp%", os.Getenv("TEMP"),
		"%programfiles%", os.Getenv("ProgramFiles"),
	}
	out := p
	low := strings.ToLower(out)
	for i := 0; i < len(repl); i += 2 {
		if repl[i+1] == "" {
			continue
		}
		if idx := strings.Index(low, repl[i]); idx >= 0 {
			out = out[:idx] + repl[i+1] + out[idx+len(repl[i]):]
			low = strings.ToLower(out)
		}
	}
	return out
}

// ExtractCommandBinary resolves the executable binary path from a Windows startup command line.
func ExtractCommandBinary(cmd string) string {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	var raw string
	if strings.HasPrefix(s, "\"") {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			raw = s[1 : 1+end]
		}
	} else {
		raw = s
		for _, ext := range []string{".exe ", ".dll ", ".bat ", ".cmd ", ".ps1 ", ".vbs "} {
			if idx := strings.Index(strings.ToLower(s), ext); idx >= 0 {
				raw = s[:idx+len(ext)-1]
				break
			}
		}
		if raw == s {
			if sp := strings.IndexAny(s, " \t"); sp > 0 {
				raw = s[:sp]
			}
		}
	}
	return strings.TrimSpace(expandWindowsEnvPath(raw))
}

// EvaluateLOLBinAndRisk detects LOLBin abuse, temp paths, encoded arguments, and unsigned binaries.
func EvaluateLOLBinAndRisk(cmd, exePath, signedStatus string) (bool, string, []string) {
	lowCmd := strings.ToLower(cmd)
	base := strings.ToLower(filepath.Base(strings.TrimSpace(exePath)))
	var reasons []string
	high := false

	for _, lol := range lolbinNames {
		if base == lol || strings.Contains(lowCmd, lol) {
			reasons = append(reasons, "lolbin:"+lol)
			break
		}
	}
	for _, mk := range obfuscatedMarkers {
		if strings.Contains(lowCmd, mk) {
			reasons = append(reasons, "pattern:"+strings.TrimSpace(mk))
			high = true
		}
	}
	lowPath := strings.ToLower(exePath)
	for _, tp := range []string{`\temp\`, `\tmp\`, `\users\public\`, `\programdata\`} {
		if strings.Contains(lowPath, tp) && !strings.Contains(lowPath, `\microsoft\`) {
			reasons = append(reasons, "risky_path:"+strings.Trim(tp, `\`))
			high = true
		}
	}
	if signedStatus == "UNSIGNED" || signedStatus == "UNTRUSTED" {
		reasons = append(reasons, "signature:"+signedStatus)
		if high || len(reasons) >= 2 {
			high = true
		}
	}
	if len(reasons) == 0 {
		return false, "INFO", nil
	}
	sev := "MEDIUM"
	if high || (signedStatus == "UNTRUSTED") {
		sev = "HIGH"
	}
	return true, sev, reasons
}

// ParseRegRunOutput parses `reg query` autorun output into PersistenceEntry values.
func ParseRegRunOutput(source, raw string) []PersistenceEntry {
	var out []PersistenceEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		m := regLineRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		name, cmd := strings.TrimSpace(m[1]), strings.TrimSpace(m[3])
		if name == "" || cmd == "" {
			continue
		}
		out = append(out, PersistenceEntry{
			Source: source, Name: name, Command: cmd, ExePath: ExtractCommandBinary(cmd), Severity: "INFO",
		})
	}
	return out
}

// ParseSchtasksCSV parses `schtasks /query /fo CSV /v` keeping non-Microsoft tasks or risky Windows tasks.
func ParseSchtasksCSV(raw string) []PersistenceEntry {
	r := csv.NewReader(strings.NewReader(raw))
	r.FieldsPerRecord = -1
	hdr, err := r.Read()
	if err != nil || len(hdr) < 2 {
		return nil
	}
	nameCol, cmdCol, authorCol := findSchtaskCols(hdr)
	var out []PersistenceEntry
	seen := map[string]bool{}
	for {
		rec, rerr := r.Read()
		if rerr == io.EOF {
			break
		}
		if rerr != nil || len(rec) <= max(nameCol, cmdCol) {
			continue
		}
		tName := strings.TrimSpace(rec[nameCol])
		tCmd := strings.TrimSpace(rec[cmdCol])
		author := ""
		if authorCol >= 0 && authorCol < len(rec) {
			author = strings.ToLower(strings.TrimSpace(rec[authorCol]))
		}
		if tName == "" || tCmd == "" || tName == hdr[nameCol] || seen[tName] {
			continue
		}
		seen[tName] = true
		exe := ExtractCommandBinary(tCmd)
		_, sev, _ := EvaluateLOLBinAndRisk(tCmd, exe, "")
		if strings.HasPrefix(strings.ToLower(tName), `\microsoft\`) && strings.Contains(author, "microsoft") && sev != "HIGH" {
			continue
		}
		out = append(out, PersistenceEntry{
			Source: "SCHEDULED_TASK", Name: tName, Command: tCmd, ExePath: exe, Severity: "INFO",
		})
		if len(out) >= 40 {
			break
		}
	}
	return out
}

func findSchtaskCols(hdr []string) (int, int, int) {
	nameIdx, cmdIdx, authIdx := 1, 8, -1
	for i, h := range hdr {
		lh := StripAccentsFold(strings.TrimSpace(h))
		switch {
		case lh == "taskname" || strings.Contains(lh, "nombre de tarea"):
			nameIdx = i
		case lh == "task to run" || strings.Contains(lh, "tarea que se ejecutara"):
			cmdIdx = i
		case lh == "author" || lh == "autor":
			authIdx = i
		}
	}
	return nameIdx, cmdIdx, authIdx
}

func scanStartupDir(source, dir string) []PersistenceEntry {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []PersistenceEntry
	for _, it := range items {
		if it.IsDir() || strings.EqualFold(it.Name(), "desktop.ini") {
			continue
		}
		full := filepath.Join(dir, it.Name())
		out = append(out, PersistenceEntry{
			Source: source, Name: it.Name(), Command: full, ExePath: full, Severity: "INFO",
		})
	}
	return out
}

// InspectPersistence audits Windows autoruns, Startup folders, scheduled tasks, LOLBins, and Authenticode.
func (s *EndpointShield) InspectPersistence() PersistenceReport {
	rep := PersistenceReport{Entries: []PersistenceEntry{}, Suspicious: []PersistenceEntry{}}
	if s.OSName != "windows" {
		return rep
	}
	rep.Available = true
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	regSources := [][2]string{
		{"HKCU_RUN", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`},
		{"HKCU_RUNONCE", `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`},
		{"HKLM_RUN", `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`},
	}
	for _, rs := range regSources {
		res := s.Runner(ctx, "reg", "query", rs[1])
		rep.Entries = append(rep.Entries, ParseRegRunOutput(rs[0], res.Stdout)...)
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		rep.Entries = append(rep.Entries, scanStartupDir("STARTUP_USER", filepath.Join(appData, `Microsoft\Windows\Start Menu\Programs\Startup`))...)
	}
	if progData := os.Getenv("ProgramData"); progData != "" {
		rep.Entries = append(rep.Entries, scanStartupDir("STARTUP_COMMON", filepath.Join(progData, `Microsoft\Windows\Start Menu\Programs\Startup`))...)
	}
	tasksRes := s.Runner(ctx, "schtasks", "/query", "/fo", "CSV", "/v")
	rep.Entries = append(rep.Entries, ParseSchtasksCSV(tasksRes.Stdout)...)

	for i := range rep.Entries {
		e := &rep.Entries[i]
		_, st := verifyCachedAuthenticode(e.ExePath)
		e.SignedStatus = st
		if st == "UNSIGNED" || st == "UNTRUSTED" {
			rep.UnsignedCount++
		}
		e.Suspicious, e.Severity, e.Reasons = EvaluateLOLBinAndRisk(e.Command, e.ExePath, st)
		if e.Suspicious {
			rep.Suspicious = append(rep.Suspicious, *e)
		}
	}
	rep.EntriesCount = len(rep.Entries)
	rep.SuspiciousCount = len(rep.Suspicious)
	return rep
}
