//go:build windows

package shield

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	RegHKCU uintptr = 0x80000001
	RegHKLM uintptr = 0x80000002

	keyRead     uint32 = 0x20019
	keySetValue uint32 = 0x0002
	regSZ       uint32 = 1
	regDword    uint32 = 4
)

var (
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modWininet  = syscall.NewLazyDLL("wininet.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")

	procRegOpenKeyExW     = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegCreateKeyExW   = modAdvapi32.NewProc("RegCreateKeyExW")
	procRegQueryValueExW  = modAdvapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW    = modAdvapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW   = modAdvapi32.NewProc("RegDeleteValueW")
	procRegCloseKey       = modAdvapi32.NewProc("RegCloseKey")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")
	procIsUserAnAdmin     = modShell32.NewProc("IsUserAnAdmin")
	procShellExecuteW     = modShell32.NewProc("ShellExecuteW")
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

type win32Bridge struct{}

func NewDefaultOSBridge() OSBridge { return win32Bridge{} }

func (win32Bridge) ReadRegString(root uintptr, subkey, name string) (string, bool, error) {
	sk, _ := syscall.UTF16PtrFromString(subkey)
	vn, _ := syscall.UTF16PtrFromString(name)
	var h uintptr
	r1, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(sk)), 0, uintptr(keyRead), uintptr(unsafe.Pointer(&h)))
	if r1 != 0 {
		if r1 == 2 {
			return "", false, nil
		}
		return "", false, syscall.Errno(r1)
	}
	defer procRegCloseKey.Call(h)

	buf := make([]uint16, 512)
	sz := uint32(len(buf) * 2)
	var typ uint32
	r2, _, _ := procRegQueryValueExW.Call(h, uintptr(unsafe.Pointer(vn)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if r2 == 234 { // ERROR_MORE_DATA
		buf = make([]uint16, (sz/2)+2)
		r2, _, _ = procRegQueryValueExW.Call(h, uintptr(unsafe.Pointer(vn)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	}
	if r2 != 0 {
		if r2 == 2 {
			return "", false, nil
		}
		return "", false, syscall.Errno(r2)
	}
	return syscall.UTF16ToString(buf[:sz/2]), true, nil
}

func (win32Bridge) ReadRegDWORD(root uintptr, subkey, name string) (uint32, bool, error) {
	sk, _ := syscall.UTF16PtrFromString(subkey)
	vn, _ := syscall.UTF16PtrFromString(name)
	var h uintptr
	r1, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(sk)), 0, uintptr(keyRead), uintptr(unsafe.Pointer(&h)))
	if r1 != 0 {
		if r1 == 2 {
			return 0, false, nil
		}
		return 0, false, syscall.Errno(r1)
	}
	defer procRegCloseKey.Call(h)
	var raw [4]byte
	sz := uint32(4)
	var typ uint32
	r2, _, _ := procRegQueryValueExW.Call(h, uintptr(unsafe.Pointer(vn)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&raw[0])), uintptr(unsafe.Pointer(&sz)))
	if r2 != 0 {
		if r2 == 2 {
			return 0, false, nil
		}
		return 0, false, syscall.Errno(r2)
	}
	return binary.LittleEndian.Uint32(raw[:]), true, nil
}

func (win32Bridge) WriteRegString(root uintptr, subkey, name, val string) error {
	sk, _ := syscall.UTF16PtrFromString(subkey)
	vn, _ := syscall.UTF16PtrFromString(name)
	var h uintptr
	r1, _, _ := procRegCreateKeyExW.Call(root, uintptr(unsafe.Pointer(sk)), 0, 0, 0, uintptr(keySetValue), 0, uintptr(unsafe.Pointer(&h)), 0)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	defer procRegCloseKey.Call(h)
	u16, err := syscall.UTF16FromString(val)
	if err != nil {
		return err
	}
	r2, _, _ := procRegSetValueExW.Call(h, uintptr(unsafe.Pointer(vn)), 0, uintptr(regSZ), uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)*2))
	if r2 != 0 {
		return syscall.Errno(r2)
	}
	return nil
}

func (win32Bridge) WriteRegDWORD(root uintptr, subkey, name string, val uint32) error {
	sk, _ := syscall.UTF16PtrFromString(subkey)
	vn, _ := syscall.UTF16PtrFromString(name)
	var h uintptr
	r1, _, _ := procRegCreateKeyExW.Call(root, uintptr(unsafe.Pointer(sk)), 0, 0, 0, uintptr(keySetValue), 0, uintptr(unsafe.Pointer(&h)), 0)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	defer procRegCloseKey.Call(h)
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], val)
	r2, _, _ := procRegSetValueExW.Call(h, uintptr(unsafe.Pointer(vn)), 0, uintptr(regDword), uintptr(unsafe.Pointer(&raw[0])), 4)
	if r2 != 0 {
		return syscall.Errno(r2)
	}
	return nil
}

func (win32Bridge) DeleteRegValue(root uintptr, subkey, name string) error {
	sk, _ := syscall.UTF16PtrFromString(subkey)
	vn, _ := syscall.UTF16PtrFromString(name)
	var h uintptr
	r1, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(sk)), 0, uintptr(keySetValue), uintptr(unsafe.Pointer(&h)))
	if r1 != 0 {
		if r1 == 2 {
			return nil
		}
		return syscall.Errno(r1)
	}
	defer procRegCloseKey.Call(h)
	r2, _, _ := procRegDeleteValueW.Call(h, uintptr(unsafe.Pointer(vn)))
	if r2 != 0 && r2 != 2 {
		return syscall.Errno(r2)
	}
	return nil
}

func (win32Bridge) RefreshWinINET() {
	_, _, _ = procInternetSetOption.Call(0, 39, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, 37, 0, 0)
}

func (win32Bridge) IsAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

func (win32Bridge) LaunchElevated(exe, params, workDir string) (int, error) {
	verb, _ := syscall.UTF16PtrFromString("runas")
	ex, _ := syscall.UTF16PtrFromString(exe)
	pr, _ := syscall.UTF16PtrFromString(params)
	wd, _ := syscall.UTF16PtrFromString(workDir)
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(ex)), uintptr(unsafe.Pointer(pr)), uintptr(unsafe.Pointer(wd)), 1)
	rc := int(r)
	if rc <= 32 {
		return rc, fmt.Errorf("ShellExecuteW rc=%d", rc)
	}
	return rc, nil
}

func defaultSafeWorkDir(exe string) string {
	if wd, err := os.Getwd(); err == nil && wd != "" && len(wd) >= 2 && wd[:2] != `\\` {
		return wd
	}
	return filepath.Dir(exe)
}
