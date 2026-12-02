package mesh

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	// SessionRotateBytes forces symmetric rekeying after 1 GiB sent on a peer channel.
	SessionRotateBytes int64 = 1 << 30
	// SessionRotateSec forces symmetric rekeying after 600 seconds elapsed.
	SessionRotateSec int64 = 600
)

// WireHeader represents a 10-byte full mesh control/telemetry header before delta compression.
type WireHeader struct {
	Seq     uint32 `json:"seq"`
	TSDelta uint16 `json:"ts_delta"`
	Flags   uint16 `json:"flags"`
	FlowTag uint16 `json:"flow_tag"`
}

// EncodeHeader10B serializes WireHeader into an exact 10-byte big-endian wire block.
func EncodeHeader10B(h WireHeader) [10]byte {
	var out [10]byte
	binary.BigEndian.PutUint32(out[0:4], h.Seq)
	binary.BigEndian.PutUint16(out[4:6], h.TSDelta)
	binary.BigEndian.PutUint16(out[6:8], h.Flags)
	binary.BigEndian.PutUint16(out[8:10], h.FlowTag)
	return out
}

// DecodeHeader10B parses a 10-byte full header block.
func DecodeHeader10B(b []byte) (WireHeader, error) {
	if len(b) < 10 {
		return WireHeader{}, fmt.Errorf("short 10B header")
	}
	return WireHeader{
		Seq:     binary.BigEndian.Uint32(b[0:4]),
		TSDelta: binary.BigEndian.Uint16(b[4:6]),
		Flags:   binary.BigEndian.Uint16(b[6:8]),
		FlowTag: binary.BigEndian.Uint16(b[8:10]),
	}, nil
}

// CompressHeaderDelta encodes cur relative to prev into a 6-byte delta frame (0xD6) when small deltas apply.
func CompressHeaderDelta(prev, cur WireHeader) ([]byte, bool) {
	if cur.Seq >= prev.Seq && cur.Seq-prev.Seq <= 255 &&
		cur.TSDelta >= prev.TSDelta && cur.TSDelta-prev.TSDelta <= 255 &&
		(cur.Flags&0xff00) == (prev.Flags&0xff00) && cur.FlowTag == prev.FlowTag {
		return []byte{
			0xD6,
			byte(cur.Seq - prev.Seq),
			byte(cur.TSDelta - prev.TSDelta),
			byte(cur.Flags & 0x00ff),
			byte(cur.FlowTag >> 8),
			byte(cur.FlowTag),
		}, true
	}
	full := EncodeHeader10B(cur)
	out := make([]byte, 11)
	out[0] = 0xFA
	copy(out[1:], full[:])
	return out, false
}

// DecompressHeaderDelta reconstructs the exact 10-byte WireHeader from a 6B delta or 11B full frame.
func DecompressHeaderDelta(prev WireHeader, pkt []byte) (WireHeader, error) {
	if len(pkt) == 0 {
		return WireHeader{}, fmt.Errorf("empty delta frame")
	}
	if pkt[0] == 0xD6 && len(pkt) == 6 {
		if binary.BigEndian.Uint16(pkt[4:6]) != prev.FlowTag {
			return WireHeader{}, fmt.Errorf("flow tag mismatch in 6B delta")
		}
		return WireHeader{
			Seq:     prev.Seq + uint32(pkt[1]),
			TSDelta: prev.TSDelta + uint16(pkt[2]),
			Flags:   (prev.Flags & 0xff00) | uint16(pkt[3]),
			FlowTag: prev.FlowTag,
		}, nil
	}
	if pkt[0] == 0xFA && len(pkt) >= 11 {
		return DecodeHeader10B(pkt[1:11])
	}
	return WireHeader{}, fmt.Errorf("invalid header frame tag 0x%02x", pkt[0])
}

func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1d // x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
		}
		b >>= 1
	}
	return p
}

func gfPow(base byte, exp int) byte {
	res := byte(1)
	b := base
	for e := exp; e > 0; e >>= 1 {
		if e&1 != 0 {
			res = gfMul(res, b)
		}
		b = gfMul(b, b)
	}
	return res
}

func gfInv(a byte) byte {
	if a == 0 {
		return 0
	}
	return gfPow(a, 254) // a^(256-2) in GF(2^8)
}

// EncodeFECShards generates XOR (P) and GF(2^8) Vandermonde (Q) parity shards over equalized data shards.
func EncodeFECShards(shards [][]byte) (pShard, qShard []byte, shardLen int) {
	for _, s := range shards {
		if len(s) > shardLen {
			shardLen = len(s)
		}
	}
	if shardLen == 0 || len(shards) == 0 {
		return nil, nil, 0
	}
	pShard = make([]byte, shardLen)
	qShard = make([]byte, shardLen)
	for i, s := range shards {
		coef := gfPow(2, i%254)
		for j := 0; j < len(s); j++ {
			pShard[j] ^= s[j]
			qShard[j] ^= gfMul(coef, s[j])
		}
	}
	return pShard, qShard, shardLen
}

func copyKnownFECShards(data [][]byte, shardLen int) ([][]byte, []int) {
	var missing []int
	out := make([][]byte, len(data))
	for i, s := range data {
		if s == nil {
			missing = append(missing, i)
			continue
		}
		cp := make([]byte, shardLen)
		copy(cp, s)
		out[i] = cp
	}
	return out, missing
}

func recoverSingleFECShard(out [][]byte, pShard, qShard []byte, idx, shardLen int) error {
	rec := make([]byte, shardLen)
	if len(pShard) == shardLen {
		copy(rec, pShard)
		for i, s := range out {
			if i != idx {
				for j := 0; j < shardLen; j++ {
					rec[j] ^= s[j]
				}
			}
		}
		out[idx] = rec
		return nil
	}
	if len(qShard) == shardLen {
		copy(rec, qShard)
		for i, s := range out {
			if i != idx {
				coef := gfPow(2, i%254)
				for j := 0; j < shardLen; j++ {
					rec[j] ^= gfMul(coef, s[j])
				}
			}
		}
		invC := gfInv(gfPow(2, idx%254))
		for j := 0; j < shardLen; j++ {
			rec[j] = gfMul(rec[j], invC)
		}
		out[idx] = rec
		return nil
	}
	return fmt.Errorf("missing parity for single-shard recovery")
}

func recoverDualFECShards(out [][]byte, pShard, qShard []byte, m0, m1, shardLen int) {
	c0, c1 := gfPow(2, m0%254), gfPow(2, m1%254)
	invDiff := gfInv(c0 ^ c1)
	d0, d1 := make([]byte, shardLen), make([]byte, shardLen)
	for j := 0; j < shardLen; j++ {
		px, qx := pShard[j], qShard[j]
		for i, s := range out {
			if i != m0 && i != m1 {
				px ^= s[j]
				qx ^= gfMul(gfPow(2, i%254), s[j])
			}
		}
		d1[j] = gfMul(qx^gfMul(c0, px), invDiff)
		d0[j] = px ^ d1[j]
	}
	out[m0], out[m1] = d0, d1
}

// RecoverFECShards recovers up to 2 missing data shards (nil entries) using P and Q parity over GF(2^8).
func RecoverFECShards(data [][]byte, pShard, qShard []byte, shardLen int) ([][]byte, error) {
	if len(data) == 0 || shardLen <= 0 {
		return nil, fmt.Errorf("empty FEC block")
	}
	out, missing := copyKnownFECShards(data, shardLen)
	if len(missing) == 0 {
		return out, nil
	}
	if len(missing) > 2 {
		return nil, fmt.Errorf("too many missing shards (%d > 2)", len(missing))
	}
	if len(missing) == 1 {
		if err := recoverSingleFECShard(out, pShard, qShard, missing[0], shardLen); err != nil {
			return nil, err
		}
		return out, nil
	}
	if len(pShard) != shardLen || len(qShard) != shardLen {
		return nil, fmt.Errorf("both P and Q shards required for dual erasure recovery")
	}
	recoverDualFECShards(out, pShard, qShard, missing[0], missing[1], shardLen)
	return out, nil
}

// SessionRekeyTracker enforces 1 GiB / 600s HKDF session key rotation per peer link.
type SessionRekeyTracker struct {
	PeerID         string   `json:"peer_id"`
	Epoch          uint32   `json:"epoch"`
	BytesSent      int64    `json:"bytes_sent"`
	LastRotateUnix int64    `json:"last_rotate_unix"`
	SessionKey     [32]byte `json:"-"`
}

func deriveEpochKey(baseSecret []byte, peerID string, epoch uint32) [32]byte {
	var out [32]byte
	info := fmt.Sprintf("netpulse-mesh-rekey:%s:%d", peerID, epoch)
	k, err := hkdf.Key(sha256.New, baseSecret, []byte("netpulse-rot-1gb-600s"), info, 32)
	if err == nil && len(k) == 32 {
		copy(out[:], k)
		return out
	}
	sum := sha256.Sum256(append(append([]byte{}, baseSecret...), []byte(info)...))
	return sum
}

// NewSessionRekeyTracker initializes epoch 1 session state at timestamp nowUnix.
func NewSessionRekeyTracker(peerID string, baseSecret []byte, nowUnix int64) SessionRekeyTracker {
	return SessionRekeyTracker{
		PeerID:         peerID,
		Epoch:          1,
		LastRotateUnix: nowUnix,
		SessionKey:     deriveEpochKey(baseSecret, peerID, 1),
	}
}

// Advance records sent bytes and rotates the symmetric key upon crossing 1 GiB or 600 seconds.
func (s *SessionRekeyTracker) Advance(baseSecret []byte, bytesDelta, nowUnix int64) (bool, uint32, string) {
	var reason string
	if s.BytesSent+bytesDelta >= SessionRotateBytes {
		reason = "bytes_1gb_limit"
	} else if nowUnix-s.LastRotateUnix >= SessionRotateSec {
		reason = "time_600s_limit"
	}
	if reason == "" {
		s.BytesSent += bytesDelta
		return false, s.Epoch, ""
	}
	s.Epoch++
	s.BytesSent = 0
	s.LastRotateUnix = nowUnix
	s.SessionKey = deriveEpochKey(baseSecret, s.PeerID, s.Epoch)
	return true, s.Epoch, reason
}
