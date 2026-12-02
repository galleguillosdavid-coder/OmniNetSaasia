//go:build windows

package mesh

import (
	"syscall"
	"unsafe"
)

type dpapiBlob struct {
	cbData uint32
	pbData *byte
}

var (
	modCrypt32           = syscall.NewLazyDLL("crypt32.dll")
	modKernel32          = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = modCrypt32.NewProc("CryptUnprotectData")
	procLocalFree        = modKernel32.NewProc("LocalFree")
)

func dpapiProtect(raw []byte) ([]byte, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	in := dpapiBlob{cbData: uint32(len(raw)), pbData: &raw[0]}
	var out dpapiBlob
	desc, _ := syscall.UTF16PtrFromString("NetPulse-Keystore")
	r, _, _ := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)), uintptr(unsafe.Pointer(desc)),
		0, 0, 0, 1, uintptr(unsafe.Pointer(&out)), // CRYPTPROTECT_UI_FORBIDDEN = 1
	)
	if r == 0 || out.pbData == nil {
		return nil, false
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	res := make([]byte, out.cbData)
	copy(res, unsafe.Slice(out.pbData, out.cbData))
	return res, true
}

func dpapiUnprotect(cipherBytes []byte) ([]byte, bool) {
	if len(cipherBytes) == 0 {
		return nil, false
	}
	in := dpapiBlob{cbData: uint32(len(cipherBytes)), pbData: &cipherBytes[0]}
	var out dpapiBlob
	r, _, _ := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 || out.pbData == nil {
		return nil, false
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	res := make([]byte, out.cbData)
	copy(res, unsafe.Slice(out.pbData, out.cbData))
	return res, true
}
