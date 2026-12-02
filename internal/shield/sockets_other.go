//go:build !windows

package shield

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func parseProcHexIPPort(hp string, v6 bool) (string, int) {
	ipHex, portHex, ok := strings.Cut(hp, ":")
	if !ok {
		return "", 0
	}
	p64, _ := strconv.ParseUint(portHex, 16, 16)
	port := int(p64)
	if !v6 && len(ipHex) == 8 {
		v, err := strconv.ParseUint(ipHex, 16, 32)
		if err == nil {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(v))
			return netip.AddrFrom4(b).String(), port
		}
	}
	return ipHex, port
}

// ListLiveSockets reads /proc/net/{tcp,udp} on Unix systems.
func ListLiveSockets() ([]SocketEntry, error) {
	var out []SocketEntry
	for _, spec := range []struct {
		path, proto string
		v6          bool
	}{
		{"/proc/net/tcp", "TCP", false},
		{"/proc/net/udp", "UDP", false},
	} {
		data, err := os.ReadFile(spec.path)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			lip, lport := parseProcHexIPPort(f[1], spec.v6)
			rip, rport := parseProcHexIPPort(f[2], spec.v6)
			state := "NONE"
			if spec.proto == "TCP" && f[3] == "01" {
				state = "ESTABLISHED"
			} else if spec.proto == "TCP" && f[3] == "0A" {
				state = "LISTEN"
			}
			out = append(out, SocketEntry{
				Proto: spec.proto, State: state, LocalIP: lip, LocalPort: lport,
				RemoteIP: rip, RemotePort: rport, Process: filepath.Base(fmt.Sprintf("inode:%s", f[9])),
			})
		}
	}
	return out, nil
}
