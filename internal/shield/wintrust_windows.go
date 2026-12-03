//go:build windows

package shield

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	wtdUINone             uint32 = 2
	wtdRevokeNone         uint32 = 0
	wtdChoiceFile         uint32 = 1
	wtdChoiceCatalog      uint32 = 2
	wtdStateActionVerify  uint32 = 1
	wtdStateActionClose   uint32 = 2
	wtdProvRevokeNone     uint32 = 0x00000010
	wtdProvCacheOnlyURL   uint32 = 0x00001000
	trustENoSignature     uint32 = 0x800B0100
	trustEExplicitDistrus uint32 = 0x800B0111
)

var (
	modWintrust                         = syscall.NewLazyDLL("wintrust.dll")
	procWinVerifyTrust                  = modWintrust.NewProc("WinVerifyTrust")
	procCryptCATAdminAcquireContext2    = modWintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminAcquireContext     = modWintrust.NewProc("CryptCATAdminAcquireContext")
	procCryptCATAdminReleaseContext     = modWintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHash2          = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminCalcHash           = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle")
	procCryptCATAdminEnumCatalogFromHsh = modWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminReleaseCatCtx      = modWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATCatalogInfoFromCtx      = modWintrust.NewProc("CryptCATCatalogInfoFromContext")

	wintrustActionGenericVerifyV2 = syscall.GUID{
		Data1: 0x00aac56b, Data2: 0xcd44, Data3: 0x11d0,
		Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee},
	}
	driverActionVerify = syscall.GUID{
		Data1: 0xf750e6c3, Data2: 0x38ee, Data3: 0x11d1,
		Data4: [8]byte{0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee},
	}
)

type wintrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          syscall.Handle
	pgKnownSubject uintptr
}

type wintrustCatalogInfo struct {
	cbStruct             uint32
	dwCatalogVersion     uint32
	pcwszCatalogFilePath *uint16
	pcwszMemberTag       *uint16
	pcwszMemberFilePath  *uint16
	hMemberFile          syscall.Handle
	pbCalculatedFileHash *byte
	cbCalculatedFileHash uint32
	pcCatalogContext     uintptr
	hCatAdmin            uintptr
}

type catalogInfo struct {
	cbStruct       uint32
	wszCatalogFile [260]uint16
}

type wintrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pUnion              uintptr
	dwStateAction       uint32
	hWVTStateData       syscall.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
}

func runWinVerifyTrust(unionChoice uint32, unionPtr uintptr) uint32 {
	wvt := wintrustData{
		cbStruct:            uint32(unsafe.Sizeof(wintrustData{})),
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       unionChoice,
		pUnion:              unionPtr,
		dwStateAction:       wtdStateActionVerify,
		dwProvFlags:         wtdProvRevokeNone | wtdProvCacheOnlyURL,
	}
	ret, _, _ := procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)), uintptr(unsafe.Pointer(&wvt)))
	wvt.dwStateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)), uintptr(unsafe.Pointer(&wvt)))
	return uint32(ret)
}

func calcCatalogHash(useV2 bool, hAdmin uintptr, fd uintptr) []byte {
	callCalc := func(bufPtr uintptr, lenPtr *uint32) uintptr {
		if useV2 {
			r, _, _ := procCryptCATAdminCalcHash2.Call(hAdmin, fd, uintptr(unsafe.Pointer(lenPtr)), bufPtr, 0)
			return r
		}
		r, _, _ := procCryptCATAdminCalcHash.Call(fd, uintptr(unsafe.Pointer(lenPtr)), bufPtr, 0)
		return r
	}
	var hashLen uint32
	callCalc(0, &hashLen)
	if hashLen == 0 || hashLen > 128 {
		return nil
	}
	hash := make([]byte, hashLen)
	if callCalc(uintptr(unsafe.Pointer(&hash[0])), &hashLen) == 0 {
		return nil
	}
	return hash[:hashLen]
}

func acquireCatalogContext(alg string) (uintptr, bool) {
	useV2 := alg != "" && procCryptCATAdminAcquireContext2.Find() == nil && procCryptCATAdminCalcHash2.Find() == nil
	var hAdmin, rCat uintptr
	if useV2 {
		algPtr, _ := syscall.UTF16PtrFromString(alg)
		rCat, _, _ = procCryptCATAdminAcquireContext2.Call(uintptr(unsafe.Pointer(&hAdmin)), uintptr(unsafe.Pointer(&driverActionVerify)), uintptr(unsafe.Pointer(algPtr)), 0, 0)
	} else {
		rCat, _, _ = procCryptCATAdminAcquireContext.Call(uintptr(unsafe.Pointer(&hAdmin)), uintptr(unsafe.Pointer(&driverActionVerify)), 0)
	}
	if rCat == 0 || hAdmin == 0 {
		return 0, useV2
	}
	return hAdmin, useV2
}

func verifyCatalogSignature(absPath string, ptrPath *uint16, alg string) (bool, bool) {
	f, err := os.Open(absPath)
	if err != nil {
		return false, false
	}
	defer f.Close()

	hAdmin, useV2 := acquireCatalogContext(alg)
	if hAdmin == 0 {
		return false, false
	}
	defer procCryptCATAdminReleaseContext.Call(hAdmin, 0)

	hash := calcCatalogHash(useV2, hAdmin, f.Fd())
	if len(hash) == 0 {
		return false, false
	}
	hashLen := uint32(len(hash))
	hCatInfo, _, _ := procCryptCATAdminEnumCatalogFromHsh.Call(hAdmin, uintptr(unsafe.Pointer(&hash[0])), uintptr(hashLen), 0, 0)
	if hCatInfo == 0 {
		return false, false
	}
	defer procCryptCATAdminReleaseCatCtx.Call(hAdmin, hCatInfo, 0)

	ci := catalogInfo{cbStruct: uint32(unsafe.Sizeof(catalogInfo{}))}
	if rInfo, _, _ := procCryptCATCatalogInfoFromCtx.Call(hCatInfo, uintptr(unsafe.Pointer(&ci)), 0); rInfo == 0 {
		return false, false
	}
	_, _ = f.Seek(0, 0)
	tagPtr, _ := syscall.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
	catInfo := wintrustCatalogInfo{
		cbStruct: uint32(unsafe.Sizeof(wintrustCatalogInfo{})), pcwszCatalogFilePath: &ci.wszCatalogFile[0],
		pcwszMemberTag: tagPtr, pcwszMemberFilePath: ptrPath, hMemberFile: syscall.Handle(f.Fd()),
		pbCalculatedFileHash: &hash[0], cbCalculatedFileHash: hashLen, hCatAdmin: hAdmin,
	}
	return runWinVerifyTrust(wtdChoiceCatalog, uintptr(unsafe.Pointer(&catInfo))) == 0, true
}

// VerifyFileAuthenticode checks embedded PE and Windows Catalog (.cat) Authenticode offline via wintrust.dll.
func VerifyFileAuthenticode(exePath string) (bool, string) {
	clean := strings.TrimSpace(exePath)
	if clean == "" {
		return false, "N/A"
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return false, "N/A"
	}
	if info, serr := os.Stat(abs); serr != nil || info.IsDir() {
		return false, "MISSING"
	}
	ptr, err := syscall.UTF16PtrFromString(abs)
	if err != nil {
		return false, "N/A"
	}
	fileInfo := wintrustFileInfo{cbStruct: uint32(unsafe.Sizeof(wintrustFileInfo{})), pcwszFilePath: ptr}
	code := runWinVerifyTrust(wtdChoiceFile, uintptr(unsafe.Pointer(&fileInfo)))
	if code == 0 {
		return true, "SIGNED"
	}
	if code == trustENoSignature {
		for _, alg := range []string{"SHA256", ""} {
			if ok, found := verifyCatalogSignature(abs, ptr, alg); found {
				if ok {
					return true, "SIGNED"
				}
				return false, "UNTRUSTED"
			}
		}
		return false, "UNSIGNED"
	}
	if code == trustEExplicitDistrus {
		return false, "UNTRUSTED"
	}
	return false, "UNTRUSTED"
}
