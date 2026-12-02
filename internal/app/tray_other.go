//go:build !windows

package app

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// RunTray on headless/Unix systems returns an error so the daemon falls through to headless signal wait.
func RunTray(rt *Runtime, openBrowser bool) error {
	url := fmt.Sprintf("http://127.0.0.1:%d/", rt.Config.APIPort)
	if openBrowser {
		_ = OpenLocalBrowser(url)
	}
	return fmt.Errorf("native tray unavailable on %s; serving %s", runtime.GOOS, url)
}

// OpenLocalBrowser opens a safe localhost URL on Unix systems when xdg-open exists.
func OpenLocalBrowser(targetURL string) error {
	if !strings.HasPrefix(targetURL, "http://127.0.0.1:") && !strings.HasPrefix(targetURL, "http://localhost:") {
		return fmt.Errorf("refusing non-local URL: %s", targetURL)
	}
	return exec.Command("xdg-open", targetURL).Start()
}
