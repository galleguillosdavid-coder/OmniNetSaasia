//go:build windows

package shield

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// RootCAEntry captures a certificate observed in the OS Root CA store.
type RootCAEntry struct {
	Subject    string `json:"subject"`
	Issuer     string `json:"issuer"`
	SHA256     string `json:"sha256"`
	NotAfter   string `json:"not_after"`
	Expired    bool   `json:"expired"`
	Suspicious bool   `json:"suspicious"`
	Reason     string `json:"reason,omitempty"`
}

// RootCAAudit summarizes OS Root CA trust posture natively via crypt32.dll stdlib bindings.
type RootCAAudit struct {
	Available       bool          `json:"available"`
	TotalCAs        int           `json:"total_cas"`
	ExpiredCount    int           `json:"expired_count"`
	SuspiciousCount int           `json:"suspicious_count"`
	Flagged         []RootCAEntry `json:"flagged"`
	Error           string        `json:"error,omitempty"`
}

var mitmInspectorTokens = []string{"fiddler", "burp", "mitmproxy", "charles", "superfish", "privdog", "komodia", "proxy-ca"}

func classifyRootCA(cert *x509.Certificate, sum [32]byte, now time.Time) RootCAEntry {
	subj := strings.TrimSpace(cert.Subject.CommonName)
	if subj == "" {
		subj = strings.TrimSpace(cert.Subject.String())
	}
	iss := strings.TrimSpace(cert.Issuer.CommonName)
	if iss == "" {
		iss = strings.TrimSpace(cert.Issuer.String())
	}
	entry := RootCAEntry{
		Subject:  subj,
		Issuer:   iss,
		SHA256:   hex.EncodeToString(sum[:8]),
		NotAfter: cert.NotAfter.UTC().Format("2006-01-02"),
		Expired:  now.After(cert.NotAfter),
	}
	low := strings.ToLower(subj + " " + iss + " " + cert.Subject.String())
	for _, tok := range mitmInspectorTokens {
		if strings.Contains(low, tok) {
			entry.Suspicious = true
			entry.Reason = "proxy_or_mitm_ca:" + tok
			break
		}
	}
	return entry
}

func scanRootStoreCerts(store syscall.Handle, out *RootCAAudit) {
	now := time.Now()
	var ctx *syscall.CertContext
	for {
		next, eerr := syscall.CertEnumCertificatesInStore(store, ctx)
		if eerr != nil || next == nil {
			break
		}
		ctx = next
		if ctx.Length == 0 || ctx.EncodedCert == nil {
			continue
		}
		der := unsafe.Slice(ctx.EncodedCert, ctx.Length)
		cert, perr := x509.ParseCertificate(der)
		if perr != nil {
			continue
		}
		out.TotalCAs++
		entry := classifyRootCA(cert, sha256.Sum256(der), now)
		if entry.Expired {
			out.ExpiredCount++
		}
		if entry.Suspicious || entry.Expired {
			if entry.Suspicious {
				out.SuspiciousCount++
			}
			if len(out.Flagged) < 25 {
				out.Flagged = append(out.Flagged, entry)
			}
		}
		if out.TotalCAs >= 1024 {
			_ = syscall.CertFreeCertificateContext(ctx)
			break
		}
	}
}

// InspectRootCAs audits the Windows ROOT store natively via crypt32.dll + crypto/x509.
func InspectRootCAs() RootCAAudit {
	out := RootCAAudit{Flagged: []RootCAEntry{}}
	storePtr, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		out.Error = err.Error()
		return out
	}
	store, err := syscall.CertOpenSystemStore(0, storePtr)
	if err != nil || store == 0 {
		if err != nil {
			out.Error = err.Error()
		}
		return out
	}
	defer syscall.CertCloseStore(store, 0)

	out.Available = true
	scanRootStoreCerts(store, &out)
	return out
}
