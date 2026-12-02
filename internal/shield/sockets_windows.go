//go:build windows

package shield

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"
)

var (
	modIphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procGetExtendedTcpTable        = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable        = modIphlpapi.NewProc("GetExtendedUdpTable")
	procOpenProcess                = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle                = modKernel32.NewProc("CloseHandle")
)

var tcpStates = map[uint32]string{
	1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
	6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING",
	10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB",
}

func snapshotProcessNames() map[uint32]string {
	out := map[uint32]string{}
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer syscall.CloseHandle(h)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(h, &pe); err != nil {
		return out
	}
	for {
		if name := syscall.UTF16ToString(pe.ExeFile[:]); name != "" {
			out[pe.ProcessID] = name
		}
		if err := syscall.Process32Next(h, &pe); err != nil {
			break
		}
	}
	return out
}

func queryExeForPID(cache map[uint32][2]string, snap map[uint32]string, pid uint32) (string, string) {
	if pid == 0 {
		return "System Idle", ""
	}
	if pid == 4 {
		return "System", ""
	}
	if cached, ok := cache[pid]; ok {
		return cached[0], cached[1]
	}
	h, _, _ := procOpenProcess.Call(uintptr(0x1000), 0, uintptr(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	var exe string
	if h != 0 {
		defer procCloseHandle.Call(h)
		buf := make([]uint16, 512)
		sz := uint32(len(buf))
		r, _, _ := procQueryFullProcessImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
		if r != 0 && sz > 0 {
			exe = syscall.UTF16ToString(buf[:sz])
		}
	}
	name := ""
	if exe != "" {
		name = filepath.Base(exe)
	} else if sname := snap[pid]; sname != "" {
		name = sname
	} else {
		name = "pid:" + strconv.FormatUint(uint64(pid), 10)
	}
	cache[pid] = [2]string{name, exe}
	return name, exe
}

func fetchWinTable(proc *syscall.LazyProc, af uint32, tableClass uint32) ([]byte, error) {
	var size uint32 = 8192
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		r1, _, err := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(tableClass),
			0,
		)
		if r1 == 0 {
			return buf, nil
		}
		if r1 != 122 { // ERROR_INSUFFICIENT_BUFFER
			return nil, err
		}
	}
	return nil, syscall.Errno(122)
}

func parseWinTCP4(buf []byte, cache map[uint32][2]string, snap map[uint32]string) []SocketEntry {
	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	const rowSize = 24
	var out []SocketEntry
	for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
		r := buf[4+i*rowSize : 4+(i+1)*rowSize]
		state := tcpStates[binary.LittleEndian.Uint32(r[0:4])]
		laddr := netip.AddrFrom4([4]byte(r[4:8])).String()
		lport := int(binary.BigEndian.Uint16(r[8:10]))
		raddr := netip.AddrFrom4([4]byte(r[12:16])).String()
		rport := int(binary.BigEndian.Uint16(r[16:18]))
		pid := binary.LittleEndian.Uint32(r[20:24])
		procName, exe := queryExeForPID(cache, snap, pid)
		out = append(out, SocketEntry{
			Proto: "TCP", State: state, LocalIP: laddr, LocalPort: lport,
			RemoteIP: raddr, RemotePort: rport, PID: pid, Process: procName,
			ExePath: exe, IsTempExe: isTempExePath(exe),
		})
	}
	return out
}

func parseWinTCP6(buf []byte, cache map[uint32][2]string, snap map[uint32]string) []SocketEntry {
	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	const rowSize = 56
	var out []SocketEntry
	for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
		r := buf[4+i*rowSize : 4+(i+1)*rowSize]
		laddr := netip.AddrFrom16([16]byte(r[0:16])).Unmap().String()
		lport := int(binary.BigEndian.Uint16(r[20:22]))
		raddr := netip.AddrFrom16([16]byte(r[24:40])).Unmap().String()
		rport := int(binary.BigEndian.Uint16(r[44:46]))
		state := tcpStates[binary.LittleEndian.Uint32(r[48:52])]
		pid := binary.LittleEndian.Uint32(r[52:56])
		procName, exe := queryExeForPID(cache, snap, pid)
		out = append(out, SocketEntry{
			Proto: "TCP6", State: state, LocalIP: laddr, LocalPort: lport,
			RemoteIP: raddr, RemotePort: rport, PID: pid, Process: procName,
			ExePath: exe, IsTempExe: isTempExePath(exe),
		})
	}
	return out
}

func parseWinUDP(buf []byte, v6 bool, cache map[uint32][2]string, snap map[uint32]string) []SocketEntry {
	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := 12
	if v6 {
		rowSize = 28
	}
	var out []SocketEntry
	for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
		r := buf[4+i*rowSize : 4+(i+1)*rowSize]
		var laddr string
		var lport int
		var pid uint32
		if v6 {
			laddr = netip.AddrFrom16([16]byte(r[0:16])).Unmap().String()
			lport = int(binary.BigEndian.Uint16(r[20:22]))
			pid = binary.LittleEndian.Uint32(r[24:28])
		} else {
			laddr = netip.AddrFrom4([4]byte(r[0:4])).String()
			lport = int(binary.BigEndian.Uint16(r[4:6]))
			pid = binary.LittleEndian.Uint32(r[8:12])
		}
		procName, exe := queryExeForPID(cache, snap, pid)
		out = append(out, SocketEntry{
			Proto: map[bool]string{true: "UDP6", false: "UDP"}[v6], State: "NONE",
			LocalIP: laddr, LocalPort: lport, PID: pid, Process: procName,
			ExePath: exe, IsTempExe: isTempExePath(exe),
		})
	}
	return out
}

// ListLiveSockets reads Windows kernel TCP/UDP socket tables with owning PID and executable path.
func ListLiveSockets() ([]SocketEntry, error) {
	cache := map[uint32][2]string{}
	snap := snapshotProcessNames()
	var all []SocketEntry
	if b4, err := fetchWinTable(procGetExtendedTcpTable, 2, 5); err == nil {
		all = append(all, parseWinTCP4(b4, cache, snap)...)
	}
	if b6, err := fetchWinTable(procGetExtendedTcpTable, 23, 5); err == nil {
		all = append(all, parseWinTCP6(b6, cache, snap)...)
	}
	if u4, err := fetchWinTable(procGetExtendedUdpTable, 2, 1); err == nil {
		all = append(all, parseWinUDP(u4, false, cache, snap)...)
	}
	if u6, err := fetchWinTable(procGetExtendedUdpTable, 23, 1); err == nil {
		all = append(all, parseWinUDP(u6, true, cache, snap)...)
	}
	return all, nil
}
