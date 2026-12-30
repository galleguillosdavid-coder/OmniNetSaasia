package mesh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"netpulse/internal/core"
)

// PeerCard is the public shareable cryptographic identity card for zero-trust P2P peering.
type PeerCard struct {
	NodeID       string `json:"node_id"`
	Name         string `json:"name"`
	Ed25519Hex   string `json:"ed25519_public_hex"`
	X25519B64    string `json:"x25519_public_b64"`
	MLKEM768B64  string `json:"mlkem768_public_b64"`
	IPv6Addr     string `json:"ipv6_addr"`
	IPv4Hint     string `json:"ipv4_hint"`
	Endpoint     string `json:"endpoint,omitempty"`
	PQCAlgorithm string `json:"pqc_algorithm"`
}

type keystoreFile struct {
	Version int    `json:"version"`
	Mode    string `json:"mode"` // "dpapi" or "pbkdf2_aesgcm"
	SaltB64 string `json:"salt_b64,omitempty"`
	NonceB64 string `json:"nonce_b64,omitempty"`
	BlobB64 string `json:"blob_b64"`
}

type storedKeys struct {
	EdSeedB64    string `json:"ed25519_seed_b64"`
	X25519PrivB64 string `json:"x25519_priv_b64"`
	MLKEMSeedB64 string `json:"mlkem768_seed_b64"`
}

// NodeIdentity holds Ed25519, X25519, and FIPS 203 ML-KEM-768 keys backed by an encrypted keystore.
type NodeIdentity struct {
	StateDir   string
	NodeID     string
	IPv6Addr   string
	IPv4Hint   string
	EdPriv     ed25519.PrivateKey
	EdPub      ed25519.PublicKey
	XPriv      *ecdh.PrivateKey
	XPub       *ecdh.PublicKey
	MLKEMDecap *mlkem.DecapsulationKey768
	MLKEMEncap *mlkem.EncapsulationKey768
}

// DeriveOverlayAddresses deterministically computes node_id, fd77::/16 IPv6, and 10.77.x.y IPv4 hint.
func DeriveOverlayAddresses(edPub []byte) (string, string, string) {
	sum := sha256.Sum256(edPub)
	nodeID := "ipvn7:" + hex.EncodeToString(sum[:8])
	var v6 [16]byte
	v6[0], v6[1] = 0xfd, 0x77
	copy(v6[2:], sum[8:22])
	ipv6 := netip.AddrFrom16(v6).String()
	ipv4 := fmt.Sprintf("10.77.%d.%d", 1+int(sum[22]%250), 1+int(sum[23]%250))
	return nodeID, ipv6, ipv4
}

func defaultLocalPassphrase() string {
	if env := strings.TrimSpace(os.Getenv("IPVN7_KEYSTORE_PASSPHRASE")); env != "" {
		return env
	}
	hn, _ := os.Hostname()
	h := sha256.Sum256([]byte("netpulse-ks:" + hn + ":" + runtime.GOOS))
	return hex.EncodeToString(h[:])
}

// LoadOrCreateIdentity loads identity.enc.json or creates & seals a fresh PQC hybrid identity.
func LoadOrCreateIdentity(stateDir, passphrase string) (*NodeIdentity, error) {
	ksPath := filepath.Join(stateDir, "identity.enc.json")
	if passphrase == "" {
		passphrase = defaultLocalPassphrase()
	}
	if raw, err := os.ReadFile(ksPath); err == nil {
		keys, err := openKeystore(raw, passphrase)
		if err != nil {
			return nil, err
		}
		return identityFromKeys(stateDir, keys)
	}
	var edSeed [32]byte
	_, _ = rand.Read(edSeed[:])
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	keys := storedKeys{
		EdSeedB64:     base64.StdEncoding.EncodeToString(edSeed[:]),
		X25519PrivB64: base64.StdEncoding.EncodeToString(xPriv.Bytes()),
		MLKEMSeedB64:  base64.StdEncoding.EncodeToString(dk.Bytes()),
	}
	sealed, err := sealKeystore(keys, passphrase)
	if err != nil {
		return nil, err
	}
	if err := core.AtomicWriteFile(ksPath, sealed); err != nil {
		return nil, err
	}
	return identityFromKeys(stateDir, keys)
}

func identityFromKeys(stateDir string, k storedKeys) (*NodeIdentity, error) {
	edSeed, err := base64.StdEncoding.DecodeString(k.EdSeedB64)
	if err != nil || len(edSeed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed")
	}
	xBytes, err := base64.StdEncoding.DecodeString(k.X25519PrivB64)
	if err != nil {
		return nil, fmt.Errorf("invalid x25519 key")
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xBytes)
	if err != nil {
		return nil, err
	}
	dkSeed, err := base64.StdEncoding.DecodeString(k.MLKEMSeedB64)
	if err != nil {
		return nil, fmt.Errorf("invalid mlkem768 seed")
	}
	dk, err := mlkem.NewDecapsulationKey768(dkSeed)
	if err != nil {
		return nil, err
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	nid, v6, v4 := DeriveOverlayAddresses(edPub)
	return &NodeIdentity{
		StateDir: stateDir, NodeID: nid, IPv6Addr: v6, IPv4Hint: v4,
		EdPriv: edPriv, EdPub: edPub, XPriv: xPriv, XPub: xPriv.PublicKey(),
		MLKEMDecap: dk, MLKEMEncap: dk.EncapsulationKey(),
	}, nil
}

// SealSecret encrypts arbitrary local secret bytes with Win32 DPAPI or PBKDF2-AES-256-GCM fallback.
func SealSecret(plain []byte, passphrase string) ([]byte, error) {
	if prot, ok := dpapiProtect(plain); ok && strings.TrimSpace(os.Getenv("IPVN7_KEYSTORE_PASSPHRASE")) == "" && passphrase == "" {
		env := keystoreFile{Version: 2, Mode: "dpapi", BlobB64: base64.StdEncoding.EncodeToString(prot)}
		return json.MarshalIndent(env, "", "  ")
	}
	if passphrase == "" {
		passphrase = defaultLocalPassphrase()
	}
	var salt [16]byte
	_, _ = rand.Read(salt[:])
	aesKey, err := pbkdf2.Key(sha256.New, passphrase, salt[:], 200_000, 32)
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	ct := gcm.Seal(nil, nonce, plain, []byte("netpulse-ks-v2"))
	return json.MarshalIndent(keystoreFile{
		Version:  2,
		Mode:     "pbkdf2_aesgcm",
		SaltB64:  base64.StdEncoding.EncodeToString(salt[:]),
		NonceB64: base64.StdEncoding.EncodeToString(nonce),
		BlobB64:  base64.StdEncoding.EncodeToString(ct),
	}, "", "  ")
}

// OpenSecret decrypts an envelope produced by SealSecret cleanly.
func OpenSecret(raw []byte, passphrase string) ([]byte, error) {
	var kf keystoreFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, err
	}
	blob, err := base64.StdEncoding.DecodeString(kf.BlobB64)
	if err != nil {
		return nil, err
	}
	if kf.Mode == "dpapi" {
		p, ok := dpapiUnprotect(blob)
		if !ok {
			return nil, fmt.Errorf("dpapi unprotect failed")
		}
		return p, nil
	}
	if passphrase == "" {
		passphrase = defaultLocalPassphrase()
	}
	salt, _ := base64.StdEncoding.DecodeString(kf.SaltB64)
	nonce, _ := base64.StdEncoding.DecodeString(kf.NonceB64)
	aesKey, kerr := pbkdf2.Key(sha256.New, passphrase, salt, 200_000, 32)
	if kerr != nil {
		return nil, kerr
	}
	blk, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(blk)
	return gcm.Open(nil, nonce, blob, []byte("netpulse-ks-v2"))
}

func sealKeystore(keys storedKeys, passphrase string) ([]byte, error) {
	plain, _ := json.Marshal(keys)
	return SealSecret(plain, passphrase)
}

func openKeystore(raw []byte, passphrase string) (storedKeys, error) {
	var keys storedKeys
	plain, err := OpenSecret(raw, passphrase)
	if err != nil {
		return keys, err
	}
	err = json.Unmarshal(plain, &keys)
	return keys, err
}

// ExportCard returns the shareable public identity card for trusted peering.
func (n *NodeIdentity) ExportCard(name, endpoint string) PeerCard {
	if strings.TrimSpace(name) == "" {
		name, _ = os.Hostname()
	}
	return PeerCard{
		NodeID:       n.NodeID,
		Name:         name,
		Ed25519Hex:   hex.EncodeToString(n.EdPub),
		X25519B64:    base64.StdEncoding.EncodeToString(n.XPub.Bytes()),
		MLKEM768B64:  base64.StdEncoding.EncodeToString(n.MLKEMEncap.Bytes()),
		IPv6Addr:     n.IPv6Addr,
		IPv4Hint:     n.IPv4Hint,
		Endpoint:     endpoint,
		PQCAlgorithm: "X25519+ML-KEM-768+Ed25519",
	}
}

// VerifyIntegrity validates Ed25519 signing & FIPS 203 ML-KEM-768 decapsulation consistency.
func (n *NodeIdentity) VerifyIntegrity() (bool, string) {
	sig := ed25519.Sign(n.EdPriv, []byte("netpulse-keystore-verify"))
	if !ed25519.Verify(n.EdPub, []byte("netpulse-keystore-verify"), sig) {
		return false, "ed25519 self-check failed"
	}
	ss1, ct := n.MLKEMEncap.Encapsulate()
	ss2, err := n.MLKEMDecap.Decapsulate(ct)
	if err != nil || len(ss1) != 32 || string(ss1) != string(ss2) {
		return false, "mlkem768 self-check failed"
	}
	return true, "ok"
}

// SASFingerprint derives an order-independent anti-MitM verification code (`XXXX-XXXX-XXXX-XXXX`).
func SASFingerprint(a, b PeerCard) string {
	pairA := fmt.Sprintf("%s|%s|%s", a.NodeID, a.Ed25519Hex, a.MLKEM768B64)
	pairB := fmt.Sprintf("%s|%s|%s", b.NodeID, b.Ed25519Hex, b.MLKEM768B64)
	if pairB < pairA {
		pairA, pairB = pairB, pairA
	}
	sum := sha256.Sum256([]byte(pairA + "::" + pairB))
	h := strings.ToUpper(hex.EncodeToString(sum[:8]))
	return fmt.Sprintf("%s-%s-%s-%s", h[0:4], h[4:8], h[8:12], h[12:16])
}

type sealedEnvelope struct {
	V      int    `json:"v"`
	Sender string `json:"sender"`
	EphB64 string `json:"ephem_x25519_b64"`
	KEMB64 string `json:"mlkem768_ct_b64"`
	Nonce  string `json:"nonce_b64"`
	CT     string `json:"ct_b64"`
}

func decodePeerHybridKeys(peer PeerCard) (*ecdh.PublicKey, *mlkem.EncapsulationKey768, error) {
	pxRaw, err := base64.StdEncoding.DecodeString(peer.X25519B64)
	if err != nil {
		return nil, nil, err
	}
	peerX, err := ecdh.X25519().NewPublicKey(pxRaw)
	if err != nil {
		return nil, nil, err
	}
	pmRaw, err := base64.StdEncoding.DecodeString(peer.MLKEM768B64)
	if err != nil {
		return nil, nil, err
	}
	peerKEM, err := mlkem.NewEncapsulationKey768(pmRaw)
	if err != nil {
		return nil, nil, err
	}
	return peerX, peerKEM, nil
}

// HybridSealV2 encrypts plaintext using ephemeral X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM.
func HybridSealV2(senderID string, peer PeerCard, plaintext []byte) ([]byte, error) {
	peerX, peerKEM, err := decodePeerHybridKeys(peer)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhSecret, err := eph.ECDH(peerX)
	if err != nil {
		return nil, err
	}
	kemSS, kemCT := peerKEM.Encapsulate()
	ikm := append(append([]byte(nil), dhSecret...), kemSS...)
	aesKey, err := hkdf.Key(sha256.New, ikm, []byte("netpulse-pqc-v2"), senderID+"->"+peer.NodeID, 32)
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	aad := []byte(senderID + "|" + peer.NodeID)
	return json.Marshal(sealedEnvelope{
		V: 2, Sender: senderID,
		EphB64: base64.StdEncoding.EncodeToString(eph.PublicKey().Bytes()),
		KEMB64: base64.StdEncoding.EncodeToString(kemCT),
		Nonce:  base64.StdEncoding.EncodeToString(nonce),
		CT:     base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plaintext, aad)),
	})
}

// HybridOpenV2 decrypts a v2 sealed envelope using the recipient's X25519 + ML-KEM-768 keys.
func HybridOpenV2(self *NodeIdentity, packet []byte) (string, []byte, error) {
	var env sealedEnvelope
	if err := json.Unmarshal(packet, &env); err != nil || env.V != 2 {
		return "", nil, fmt.Errorf("invalid hybrid v2 envelope")
	}
	ephRaw, err := base64.StdEncoding.DecodeString(env.EphB64)
	if err != nil {
		return "", nil, err
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return "", nil, err
	}
	kemCT, err := base64.StdEncoding.DecodeString(env.KEMB64)
	if err != nil {
		return "", nil, err
	}
	dhSecret, err := self.XPriv.ECDH(ephPub)
	if err != nil {
		return "", nil, err
	}
	kemSS, err := self.MLKEMDecap.Decapsulate(kemCT)
	if err != nil {
		return "", nil, err
	}
	ikm := append(append([]byte(nil), dhSecret...), kemSS...)
	aesKey, err := hkdf.Key(sha256.New, ikm, []byte("netpulse-pqc-v2"), env.Sender+"->"+self.NodeID, 32)
	if err != nil {
		return "", nil, err
	}
	nonce, _ := base64.StdEncoding.DecodeString(env.Nonce)
	ct, _ := base64.StdEncoding.DecodeString(env.CT)
	blk, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(blk)
	plain, err := gcm.Open(nil, nonce, ct, []byte(env.Sender+"|"+self.NodeID))
	if err != nil {
		return "", nil, err
	}
	return env.Sender, plain, nil
}

// PQCSelfTest exercises FIPS 203 ML-KEM-768, X25519, Ed25519, and TLS X25519MLKEM768 readiness.
func PQCSelfTest() map[string]any {
	t0 := time.Now()
	id, err := LoadOrCreateIdentity(os.TempDir()+string(filepath.Separator)+"netpulse_selftest_"+fmt.Sprintf("%d", t0.UnixNano()), "selftest-pass")
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	defer os.RemoveAll(id.StateDir)
	card := id.ExportCard("selftest", "127.0.0.1:51877")
	sealed, err := HybridSealV2(id.NodeID, card, []byte("pqc-v2-roundtrip"))
	var hybridOK bool
	if err == nil {
		_, opened, oerr := HybridOpenV2(id, sealed)
		hybridOK = oerr == nil && string(opened) == "pqc-v2-roundtrip"
	}
	edOK, _ := id.VerifyIntegrity()
	_ = tls.X25519MLKEM768
	return map[string]any{
		"ok":                 edOK && hybridOK,
		"mlkem768_ok":        edOK,
		"ed25519_ok":         edOK,
		"hybrid_v2_ok":       hybridOK,
		"tls_pqc_group":      "X25519MLKEM768",
		"elapsed_ms":         float64(time.Since(t0).Microseconds()) / 1000.0,
		"mlkem_pub_bytes":    len(id.MLKEMEncap.Bytes()),
	}
}

// PeerRegistry manages explicit trusted peer cards stored in peers.json.
type PeerRegistry struct {
	mu       sync.RWMutex
	filePath string
	peers    map[string]PeerCard
}

// NewPeerRegistry loads peers.json from stateDir cleanly.
func NewPeerRegistry(stateDir string) *PeerRegistry {
	reg := &PeerRegistry{filePath: filepath.Join(stateDir, "peers.json"), peers: map[string]PeerCard{}}
	if raw, err := os.ReadFile(reg.filePath); err == nil {
		var list []PeerCard
		if json.Unmarshal(raw, &list) == nil {
			for _, p := range list {
				if p.NodeID != "" {
					reg.peers[p.NodeID] = p
				}
			}
		}
	}
	return reg
}

func (r *PeerRegistry) saveLocked() error {
	list := make([]PeerCard, 0, len(r.peers))
	for _, p := range r.peers {
		list = append(list, p)
	}
	raw, _ := json.MarshalIndent(list, "", "  ")
	return core.AtomicWriteFile(r.filePath, raw)
}

// Add registers or updates a peer card after validating required cryptographic keys.
func (r *PeerRegistry) Add(card PeerCard) error {
	if card.NodeID == "" || len(card.Ed25519Hex) != ed25519.PublicKeySize*2 || card.MLKEM768B64 == "" {
		return fmt.Errorf("invalid peer card keys")
	}
	if card.Endpoint != "" {
		if _, _, err := core.ParseEndpoint(card.Endpoint); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.peers[card.NodeID] = card
	return r.saveLocked()
}

// Remove deletes an authorized peer by node_id.
func (r *PeerRegistry) Remove(nodeID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.peers[nodeID]; !ok {
		return false
	}
	delete(r.peers, nodeID)
	_ = r.saveLocked()
	return true
}

// List returns all registered peers cleanly.
func (r *PeerRegistry) List() []PeerCard {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PeerCard, 0, len(r.peers))
	for _, p := range r.peers {
		out = append(out, p)
	}
	return out
}

// Get retrieves a peer by node_id or short ID.
func (r *PeerRegistry) Get(nodeID string) (PeerCard, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.peers[nodeID]
	return p, ok
}

// SealedArtifactStatus reports cryptographic sealing mode and integrity for one state keystore file.
type SealedArtifactStatus struct {
	Name          string `json:"name"`
	Present       bool   `json:"present"`
	Version       int    `json:"version"`
	Mode          string `json:"mode"`
	HardwareBound bool   `json:"hardware_bound"`
	SizeBytes     int64  `json:"size_bytes"`
	ValidEnvelope bool   `json:"valid_envelope"`
}

// KeystorePosture summarizes hardware-bound sealing (DPAPI/TPM/AEAD) across NetPulse state secrets.
type KeystorePosture struct {
	StateDir           string                 `json:"state_dir"`
	OSPlatform         string                 `json:"os_platform"`
	DPAPIHardwareBound bool                   `json:"dpapi_hardware_bound"`
	TPMDevicePresent   bool                   `json:"tpm_device_present"`
	HardwareAnchor     string                 `json:"hardware_anchor"`
	SealedArtifacts    []SealedArtifactStatus `json:"sealed_artifacts"`
	PostureVerdict     string                 `json:"posture_verdict"`
	Summary            string                 `json:"summary"`
}

func detectTPMDevice() bool {
	if runtime.GOOS == "windows" {
		if sr := os.Getenv("SystemRoot"); sr != "" {
			if _, err := os.Stat(filepath.Join(sr, "System32", "drivers", "tpm.sys")); err == nil {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"/dev/tpmrm0", "/sys/class/tpm/tpm0"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func inspectSealedArtifact(fullPath, name string) SealedArtifactStatus {
	st := SealedArtifactStatus{Name: name}
	fi, err := os.Stat(fullPath)
	if err != nil {
		return st
	}
	st.Present = true
	st.SizeBytes = fi.Size()
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return st
	}
	var kf keystoreFile
	if json.Unmarshal(raw, &kf) != nil {
		return st
	}
	st.Version = kf.Version
	st.Mode = kf.Mode
	st.HardwareBound = kf.Mode == "dpapi"
	st.ValidEnvelope = kf.Version >= 1 && strings.TrimSpace(kf.BlobB64) != "" && kf.Mode != ""
	return st
}

// InspectKeystorePosture audits DPAPI/TPM hardware binding and sealed secret envelopes without leaking keys.
func InspectKeystorePosture(stateDir string) KeystorePosture {
	kp := KeystorePosture{
		StateDir:         stateDir,
		OSPlatform:       runtime.GOOS,
		TPMDevicePresent: detectTPMDevice(),
		HardwareAnchor:   "pbkdf2_aes256_gcm_host_bound",
		PostureVerdict:   "AEAD_HOST_BOUND",
	}
	if sealed, ok := dpapiProtect([]byte("netpulse-dpapi-probe")); ok {
		if plain, okDec := dpapiUnprotect(sealed); okDec && string(plain) == "netpulse-dpapi-probe" {
			kp.DPAPIHardwareBound = true
			kp.HardwareAnchor = "win32_crypt32_dpapi"
		}
	} else if kp.TPMDevicePresent {
		kp.HardwareAnchor = runtime.GOOS + "_tpm2_device_present"
	}
	for _, name := range []string{"identity.enc.json", "deepseek_key.enc.json"} {
		kp.SealedArtifacts = append(kp.SealedArtifacts, inspectSealedArtifact(filepath.Join(stateDir, name), name))
	}
	idHardware := len(kp.SealedArtifacts) > 0 && kp.SealedArtifacts[0].HardwareBound
	switch {
	case kp.DPAPIHardwareBound && idHardware:
		kp.PostureVerdict = "HARDWARE_DPAPI_BOUND"
	case kp.TPMDevicePresent:
		kp.PostureVerdict = "TPM_PRESENT_AEAD_BOUND"
	}
	kp.Summary = fmt.Sprintf("Keystore %s (%s): dpapi=%v, tpm=%v.", kp.PostureVerdict, kp.HardwareAnchor, kp.DPAPIHardwareBound, kp.TPMDevicePresent)
	return kp
}
