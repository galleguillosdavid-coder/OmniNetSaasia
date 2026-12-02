package shield

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netpulse/internal/core"
)

// SelfIntegrityStatus records streaming SHA-256 baseline verification of the running binary.
type SelfIntegrityStatus struct {
	OK          bool   `json:"ok"`
	Path        string `json:"path,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	BaselineSHA string `json:"baseline_sha256,omitempty"`
	Bytes       int64  `json:"bytes"`
	Tampered    bool   `json:"tampered"`
	BaselineNew bool   `json:"baseline_initialized,omitempty"`
	Simulated   bool   `json:"simulated,omitempty"`
	Resealed    bool   `json:"resealed,omitempty"`
	Error       string `json:"error,omitempty"`
}

// SignedReleaseManifest encodes an anti-downgrade Ed25519-signed release verification envelope.
type SignedReleaseManifest struct {
	Version     string `json:"version"`
	VersionNum  uint64 `json:"version_num"`
	MinVersion  uint64 `json:"min_version"`
	SHA256Hex   string `json:"sha256_hex"`
	DownloadURL string `json:"download_url"`
	IssuedAt    int64  `json:"issued_at"`
	SigHex      string `json:"sig_hex"`
}

// SelfIntegritySHA256 computes a streaming SHA-256 hash without buffering the full binary in RAM.
func SelfIntegritySHA256(binPath string) (string, string, int64, error) {
	p := strings.TrimSpace(binPath)
	if p == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", "", 0, err
		}
		p = exe
	}
	f, err := os.Open(p)
	if err != nil {
		return p, "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return p, "", 0, err
	}
	return p, hex.EncodeToString(h.Sum(nil)), n, nil
}

type savedSelfIntegrity struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

func readSavedSelfIntegrity(basePath string) (savedSelfIntegrity, bool) {
	var saved savedSelfIntegrity
	if raw, err := os.ReadFile(basePath); err == nil && json.Unmarshal(raw, &saved) == nil && saved.SHA256 != "" {
		return saved, true
	}
	return saved, false
}

func writeSelfIntegrityBaseline(basePath, p, sum string, sz int64) error {
	b, _ := json.MarshalIndent(map[string]any{"path": p, "sha256": sum, "bytes": sz, "recorded_at": time.Now().Unix()}, "", "  ")
	return core.AtomicWriteFile(basePath, b)
}

// VerifySelfBinaryIntegrity checks running binary SHA-256 against StateDir baseline (records if new).
func VerifySelfBinaryIntegrity(stateDir, binPath string) SelfIntegrityStatus {
	p, sum, sz, err := SelfIntegritySHA256(binPath)
	if err != nil {
		return SelfIntegrityStatus{OK: false, Path: p, Error: err.Error()}
	}
	out := SelfIntegrityStatus{OK: true, Path: p, SHA256: sum, Bytes: sz}
	if strings.TrimSpace(stateDir) == "" {
		return out
	}
	basePath := filepath.Join(stateDir, "self_integrity.json")
	saved, ok := readSavedSelfIntegrity(basePath)
	if ok {
		out.BaselineSHA = saved.SHA256
		if saved.Path == p && saved.SHA256 != sum {
			out.OK = false
			out.Tampered = true
			out.Error = "binary_sha256_mismatch_since_baseline"
			return out
		}
	} else {
		out.BaselineNew = true
	}
	if out.BaselineNew || saved.Path != p || saved.Bytes != sz {
		out.BaselineSHA = sum
		_ = writeSelfIntegrityBaseline(basePath, p, sum, sz)
	}
	return out
}

// ResealSelfBinaryIntegrity atomically updates self_integrity.json baseline when execute=true (Zero NetLoss).
func ResealSelfBinaryIntegrity(stateDir, binPath string, execute bool) SelfIntegrityStatus {
	p, sum, sz, err := SelfIntegritySHA256(binPath)
	if err != nil {
		return SelfIntegrityStatus{OK: false, Path: p, Error: err.Error()}
	}
	sd := strings.TrimSpace(stateDir)
	if sd == "" {
		return SelfIntegrityStatus{OK: false, Path: p, SHA256: sum, Bytes: sz, Error: "state_dir_required"}
	}
	basePath := filepath.Join(sd, "self_integrity.json")
	saved, hasSaved := readSavedSelfIntegrity(basePath)
	mismatch := hasSaved && saved.Path == p && saved.SHA256 != sum
	if !execute {
		out := SelfIntegrityStatus{
			OK: !mismatch, Path: p, SHA256: sum, BaselineSHA: saved.SHA256, Bytes: sz,
			Tampered: mismatch, Simulated: true,
		}
		if mismatch {
			out.Error = "binary_sha256_mismatch_since_baseline"
		}
		return out
	}
	if err := writeSelfIntegrityBaseline(basePath, p, sum, sz); err != nil {
		return SelfIntegrityStatus{OK: false, Path: p, SHA256: sum, BaselineSHA: saved.SHA256, Bytes: sz, Error: err.Error()}
	}
	return SelfIntegrityStatus{OK: true, Path: p, SHA256: sum, BaselineSHA: sum, Bytes: sz, Resealed: true}
}

func manifestCanonicalBytes(m SignedReleaseManifest) []byte {
	return []byte(fmt.Sprintf(
		"netpulse-release-v1|%s|%d|%d|%s|%s|%d",
		m.Version, m.VersionNum, m.MinVersion, strings.ToLower(strings.TrimSpace(m.SHA256Hex)),
		strings.TrimSpace(m.DownloadURL), m.IssuedAt,
	))
}

// SignReleaseManifest signs an update manifest with Ed25519 anti-downgrade domain separation.
func SignReleaseManifest(priv ed25519.PrivateKey, m SignedReleaseManifest) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key")
	}
	m.SHA256Hex = strings.ToLower(strings.TrimSpace(m.SHA256Hex))
	if m.IssuedAt == 0 {
		m.IssuedAt = time.Now().Unix()
	}
	sig := ed25519.Sign(priv, manifestCanonicalBytes(m))
	m.SigHex = hex.EncodeToString(sig)
	return json.MarshalIndent(m, "", "  ")
}

// VerifySignedReleaseManifest validates Ed25519 signature, HTTPS transport, and anti-downgrade policy.
func VerifySignedReleaseManifest(pub ed25519.PublicKey, raw []byte, currentVersionNum uint64) (SignedReleaseManifest, error) {
	var m SignedReleaseManifest
	if len(pub) != ed25519.PublicKeySize {
		return m, fmt.Errorf("invalid ed25519 public key")
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, err
	}
	if len(m.SHA256Hex) != 64 || m.Version == "" || m.VersionNum == 0 {
		return m, fmt.Errorf("incomplete release manifest fields")
	}
	u, err := url.Parse(strings.TrimSpace(m.DownloadURL))
	if err != nil || (u.Scheme != "https" && !strings.HasPrefix(u.Host, "127.0.0.1")) {
		return m, fmt.Errorf("insecure release download URL scheme")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(m.SigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return m, fmt.Errorf("invalid manifest signature encoding")
	}
	if !ed25519.Verify(pub, manifestCanonicalBytes(m), sig) {
		return m, fmt.Errorf("ed25519 manifest signature mismatch")
	}
	if m.VersionNum < currentVersionNum || m.VersionNum < m.MinVersion {
		return m, fmt.Errorf("anti_downgrade_rejected: v%d < current v%d / min v%d", m.VersionNum, currentVersionNum, m.MinVersion)
	}
	return m, nil
}
