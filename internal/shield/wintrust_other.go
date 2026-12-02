//go:build !windows

package shield

// VerifyFileAuthenticode returns platform status on non-Windows hosts where WinVerifyTrust is absent.
func VerifyFileAuthenticode(exePath string) (bool, string) {
	if exePath == "" {
		return false, "N/A"
	}
	return false, "UNSUPPORTED_OS"
}
