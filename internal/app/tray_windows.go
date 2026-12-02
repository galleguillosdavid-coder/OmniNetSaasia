//go:build windows

package app

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmTrayIcon    = 0x8000 + 1
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205
	nimAdd        = 0x00000000
	nimDelete     = 0x00000002
	nifMessage    = 0x00000001
	nifIcon       = 0x00000002
	nifTip        = 0x00000004
	mfString      = 0x00000000
	mfSeparator   = 0x00000800
	mfChecked     = 0x00000008
	tpmRightBtn   = 0x0002
	tpmReturnCmd  = 0x0100
	idiShield     = 32518
	csHRedraw     = 0x0002
	csVRedraw     = 0x0001
	cwUseDefault  = ^uintptr(0)
	cmdOpenUI     = 1001
	cmdTogglePAC  = 1002
	cmdToggleAuto = 1003
	cmdFeedsSync  = 1004
	cmdQuitTray   = 1005
)

var (
	modUser32          = syscall.NewLazyDLL("user32.dll")
	modShell32Tray     = syscall.NewLazyDLL("shell32.dll")
	modKernel32Tray    = syscall.NewLazyDLL("kernel32.dll")
	procGetModuleH     = modKernel32Tray.NewProc("GetModuleHandleW")
	procLoadIconW      = modUser32.NewProc("LoadIconW")
	procRegisterClassW = modUser32.NewProc("RegisterClassExW")
	procCreateWindowW  = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow  = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW = modUser32.NewProc("DefWindowProcW")
	procGetMessageW    = modUser32.NewProc("GetMessageW")
	procTranslateMsg   = modUser32.NewProc("TranslateMessage")
	procDispatchMsgW   = modUser32.NewProc("DispatchMessageW")
	procPostQuitMsg    = modUser32.NewProc("PostQuitMessage")
	procCreatePopup    = modUser32.NewProc("CreatePopupMenu")
	procDestroyMenu    = modUser32.NewProc("DestroyMenu")
	procAppendMenuW    = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu = modUser32.NewProc("TrackPopupMenu")
	procGetCursorPos   = modUser32.NewProc("GetCursorPos")
	procSetForeground  = modUser32.NewProc("SetForegroundWindow")
	procNotifyIconW    = modShell32Tray.NewProc("Shell_NotifyIconW")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type pointWin32 struct {
	X, Y int32
}

type msgWin32 struct {
	hWnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      pointWin32
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type winTrayController struct {
	rt        *Runtime
	uiURL     string
	hwnd      uintptr
	nid       notifyIconDataW
	iconAdded bool
	onceEnd   sync.Once
}

var (
	trayMu       sync.Mutex
	activeTray   *winTrayController
	trayCallback = syscall.NewCallback(trayWndProc)
)

// RunTray shows a native Win32 system tray icon and runs the Windows message loop.
func RunTray(rt *Runtime, openBrowser bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	ctrl := &winTrayController{
		rt:    rt,
		uiURL: fmt.Sprintf("http://127.0.0.1:%d/", rt.Config.APIPort),
	}
	hwnd, err := createTrayWindow()
	if err != nil {
		return err
	}
	ctrl.hwnd = hwnd

	trayMu.Lock()
	activeTray = ctrl
	trayMu.Unlock()
	defer func() {
		ctrl.cleanup()
		trayMu.Lock()
		if activeTray == ctrl {
			activeTray = nil
		}
		trayMu.Unlock()
	}()

	if err := ctrl.addTrayIcon("NetPulse — Latencia Causal + Zero-Trust PQC"); err != nil {
		return err
	}
	if openBrowser {
		_ = OpenLocalBrowser(ctrl.uiURL)
	}

	var m msgWin32
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMsg.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMsgW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

// OpenLocalBrowser opens a safe localhost http/https URL via Windows rundll32.
func OpenLocalBrowser(targetURL string) error {
	if !strings.HasPrefix(targetURL, "http://127.0.0.1:") && !strings.HasPrefix(targetURL, "http://localhost:") {
		return fmt.Errorf("refusing non-local URL: %s", targetURL)
	}
	return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", targetURL).Start()
}

func createTrayWindow() (uintptr, error) {
	hInst, _, _ := procGetModuleH.Call(0)
	icon, _, _ := procLoadIconW.Call(0, idiShield)
	clsName, err := syscall.UTF16PtrFromString("NetPulseTrayWindow")
	if err != nil {
		return 0, err
	}
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csHRedraw | csVRedraw,
		lpfnWndProc:   trayCallback,
		hInstance:     hInst,
		hIcon:         icon,
		lpszClassName: clsName,
		hIconSm:       icon,
	}
	atom, _, regErr := procRegisterClassW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 && regErr != syscall.Errno(1410) {
		return 0, fmt.Errorf("RegisterClassExW failed: %w", regErr)
	}
	title, _ := syscall.UTF16PtrFromString("NetPulse Tray")
	hwnd, _, crErr := procCreateWindowW.Call(
		0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(title)),
		0, cwUseDefault, cwUseDefault, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return 0, fmt.Errorf("CreateWindowExW failed: %w", crErr)
	}
	return hwnd, nil
}

func (c *winTrayController) addTrayIcon(tip string) error {
	icon, _, _ := procLoadIconW.Call(0, idiShield)
	c.nid = notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             c.hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayIcon,
		hIcon:            icon,
	}
	utf16Tip, _ := syscall.UTF16FromString(tip)
	copy(c.nid.szTip[:len(c.nid.szTip)-1], utf16Tip)
	ok, _, err := procNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&c.nid)))
	if ok == 0 {
		return fmt.Errorf("Shell_NotifyIconW NIM_ADD failed: %w", err)
	}
	c.iconAdded = true
	return nil
}

func (c *winTrayController) cleanup() {
	c.onceEnd.Do(func() {
		if c.iconAdded {
			if c.nid.hWnd != 0 {
				_, _, _ = procNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&c.nid)))
			}
			// Zero NetLoss: restore PAC snapshot only when active tray session exits
			if hasPAC, _ := c.rt.Shield.GetSystemPACState(); hasPAC {
				_ = c.rt.Shield.RestoreSystemPACProxy(true)
			}
		}
		if c.hwnd != 0 {
			_, _, _ = procDestroyWindow.Call(c.hwnd)
			c.hwnd = 0
		}
	})
}

func (c *winTrayController) showMenu() {
	hMenu, _, _ := procCreatePopup.Call()
	if hMenu == 0 {
		return
	}
	defer func() { _, _, _ = procDestroyMenu.Call(hMenu) }()

	pacOn, _ := c.rt.Shield.GetSystemPACState()
	autoOn, _ := c.rt.Shield.GetAutostartState()
	pacFlags := uintptr(mfString)
	if pacOn {
		pacFlags |= mfChecked
	}
	autoFlags := uintptr(mfString)
	if autoOn {
		autoFlags |= mfChecked
	}

	appendMenuItem(hMenu, mfString, cmdOpenUI, "Abrir Dashboard NetPulse")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, pacFlags, cmdTogglePAC, "Proteger Navegadores (PAC)")
	appendMenuItem(hMenu, autoFlags, cmdToggleAuto, "Auto-Inicio con Windows")
	appendMenuItem(hMenu, mfString, cmdFeedsSync, "Actualizar Feeds Zero-Trust")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdQuitTray, "Salir (Restaurar PAC)")

	var pt pointWin32
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForeground.Call(c.hwnd)
	sel, _, _ := procTrackPopupMenu.Call(hMenu, tpmRightBtn|tpmReturnCmd, uintptr(pt.X), uintptr(pt.Y), 0, c.hwnd, 0)
	if sel != 0 {
		c.handleMenuCommand(sel)
	}
}

func appendMenuItem(hMenu, flags, id uintptr, text string) {
	if text == "" {
		_, _, _ = procAppendMenuW.Call(hMenu, flags, id, 0)
		return
	}
	ptr, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	_, _, _ = procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(ptr)))
}

func (c *winTrayController) handleMenuCommand(id uintptr) {
	switch id {
	case cmdOpenUI:
		_ = OpenLocalBrowser(c.uiURL)
	case cmdTogglePAC:
		pacOn, _ := c.rt.Shield.GetSystemPACState()
		if pacOn {
			_ = c.rt.Shield.RestoreSystemPACProxy(true)
		} else {
			_ = c.rt.Shield.EnableSystemPACProxy(fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", c.rt.Config.APIPort), true)
		}
	case cmdToggleAuto:
		autoOn, _ := c.rt.Shield.GetAutostartState()
		_ = c.rt.Shield.SetAutostart(!autoOn, "", true)
	case cmdFeedsSync:
		go c.rt.Feeds.Refresh(context.Background(), nil)
	case cmdQuitTray:
		c.cleanup()
		_, _, _ = procDestroyWindow.Call(c.hwnd)
	}
}

func trayWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	trayMu.Lock()
	ctrl := activeTray
	trayMu.Unlock()

	switch msg {
	case wmTrayIcon:
		if lParam == wmLButtonDbl && ctrl != nil {
			_ = OpenLocalBrowser(ctrl.uiURL)
			return 0
		}
		if lParam == wmRButtonUp && ctrl != nil {
			ctrl.showMenu()
			return 0
		}
	case wmCommand:
		if ctrl != nil {
			ctrl.handleMenuCommand(wParam & 0xffff)
			return 0
		}
	case wmDestroy:
		if ctrl != nil {
			ctrl.cleanup()
		}
		_, _, _ = procPostQuitMsg.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}
