//go:build !windows

package shield

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"time"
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

// RootCAAudit summarizes OS Root CA trust posture without external dependencies.
type RootCAAudit struct {
	Available       bool          `json:"available"`
	TotalCAs        int           `json:"total_cas"`
	ExpiredCount    int           `json:"expired_count"`
	SuspiciousCount int           `json:"suspicious_count"`
	Flagged         []RootCAEntry `json:"flagged"`
	Error           string        `json:"error,omitempty"`
}

// InspectRootCAs audits Unix/macOS CA bundle certificates cleanly via Go stdlib crypto/x509.
func InspectRootCAs() RootCAAudit {
	out := RootCAAudit{Flagged: []RootCAEntry{}}
	var raw []byte
	for _, p := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		if b, err := os.ReadFile(p); err == nil {
			raw = b
			break
		}
	}
	if len(raw) == 0 {
		return out
	}
	out.Available = true
	now := time.Now()
	for len(raw) > 0 && out.TotalCAs < 1024 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		out.TotalCAs++
		sum := sha256.Sum256(blk.Bytes)
		expired := now.After(cert.NotAfter)
		if expired {
			out.ExpiredCount++
			if len(out.Flagged) < 25 {
				out.Flagged = append(out.Flagged, RootCAEntry{
					Subject: strings.TrimSpace(cert.Subject.CommonName),
					Issuer:  strings.TrimSpace(cert.Issuer.CommonName),
					SHA256:  hex.EncodeToString(sum[:8]), NotAfter: cert.NotAfter.UTC().Format("2006-01-02"), Expired: true,
				})
			}
		}
	}
	return out
}
