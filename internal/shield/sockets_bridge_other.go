//go:build !windows

package shield

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	RegHKCU uintptr = 0x80000001
	RegHKLM uintptr = 0x80000002
)

// OSBridge abstracts platform-specific registry, WinINET, UAC, and elevation calls.
type OSBridge interface {
	ReadRegString(root uintptr, subkey, name string) (string, bool, error)
	ReadRegDWORD(root uintptr, subkey, name string) (uint32, bool, error)
	WriteRegString(root uintptr, subkey, name, val string) error
	WriteRegDWORD(root uintptr, subkey, name string, val uint32) error
	DeleteRegValue(root uintptr, subkey, name string) error
	RefreshWinINET()
	IsAdmin() bool
	LaunchElevated(exe, params, workDir string) (int, error)
}

type unixBridge struct{}

func NewDefaultOSBridge() OSBridge { return unixBridge{} }

func (unixBridge) ReadRegString(uintptr, string, string) (string, bool, error) { return "", false, nil }
func (unixBridge) ReadRegDWORD(uintptr, string, string) (uint32, bool, error)  { return 0, false, nil }
func (unixBridge) WriteRegString(uintptr, string, string, string) error        { return fmt.Errorf("registry unsupported") }
func (unixBridge) WriteRegDWORD(uintptr, string, string, uint32) error         { return fmt.Errorf("registry unsupported") }
func (unixBridge) DeleteRegValue(uintptr, string, string) error                { return fmt.Errorf("registry unsupported") }
func (unixBridge) RefreshWinINET()                                             {}
func (unixBridge) IsAdmin() bool                                               { return os.Geteuid() == 0 }
func (unixBridge) LaunchElevated(string, string, string) (int, error) {
	return 0, fmt.Errorf("UAC unsupported on non-Windows")
}

func defaultSafeWorkDir(exe string) string { return filepath.Dir(exe) }
