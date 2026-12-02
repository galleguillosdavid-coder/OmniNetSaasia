//go:build !windows

package mesh

func dpapiProtect(raw []byte) ([]byte, bool)   { return nil, false }
func dpapiUnprotect(raw []byte) ([]byte, bool) { return nil, false }
