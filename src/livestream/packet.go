// Package livestream implements Crocodile's 1-to-N end-to-end encrypted real-time
// video streaming protocol over LAN UDP Multicast and Zero-Knowledge Relay SFU.
package livestream

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MagicHeader marks every Crocodile Live wire packet ("CLIV").
	MagicHeader = "CLIV"

	// ProtocolVersion identifies the binary framing version.
	ProtocolVersion uint8 = 1

	// HeaderSize is the fixed cleartext routing and framing header size in bytes.
	// The entire 24-byte header is authenticated via AES-GCM Additional Authenticated Data (AAD).
	HeaderSize = 24

	// GCMTagSize is the standard 128-bit AES-GCM authentication tag length.
	GCMTagSize = 16

	// NonceSize is the standard 96-bit AES-GCM nonce length.
	NonceSize = 12

	// StreamKeySize is the 256-bit AES key length for media encryption.
	StreamKeySize = 32

	// MaxPayloadSize fits 7 standard 188-byte MPEG-TS packets (7 * 188 = 1316 bytes)
	// so data packets (1356B) and XOR FEC parity packets (1398B) stay below 1400B MTU
	// with zero IP-layer fragmentation.
	MaxPayloadSize = 7 * 188

	// MaxWirePacketSize bounds a single serialized live packet including FEC overhead.
	MaxWirePacketSize = HeaderSize + 2 + HeaderSize + MaxPayloadSize + GCMTagSize + GCMTagSize

	// DefaultFECGroupSize is the default number of data packets per 1 XOR parity packet.
	DefaultFECGroupSize = 4

	// DefaultMulticastAddr is the default LAN IPv4 multicast group and UDP port.
	DefaultMulticastAddr = "239.255.77.88:9099"
)

// Packet flags carried in Header.Flags.
const (
	FlagKeyframe  uint8 = 1 << 0 // Sync / IDR / Cluster start frame cached by SFU GOP buffer
	FlagConfig    uint8 = 1 << 1 // Codec initialization header cached for the full session
	FlagFEC       uint8 = 1 << 2 // Block XOR Forward Error Correction parity packet
	FlagAudio     uint8 = 1 << 3 // Audio access unit
	FlagEOS       uint8 = 1 << 4 // End-of-stream marker
	FlagDroppable uint8 = 1 << 5 // Delta (P/B) frame eligible for slow-consumer SFU shedding
)

var (
	ErrShortPacket      = errors.New("live packet shorter than 24-byte header")
	ErrBadMagic         = errors.New("live packet magic mismatch")
	ErrUnsupportedVer   = errors.New("unsupported live packet protocol version")
	ErrPayloadTooLarge  = errors.New("live packet payload exceeds MTU limit")
	ErrReplayPacket     = errors.New("duplicate or replayed live packet rejected")
	ErrInvalidKeyLength = errors.New("live stream cipher requires 32-byte key and 12-byte salt")
)

// Header represents the 24-byte cleartext routing header authenticated as AEAD AAD.
type Header struct {
	Version      uint8
	Flags        uint8
	StreamID     uint16
	GOPID        uint16
	SeqNum       uint32
	TimestampMS  uint32
	FrameID      uint16
	FragIndex    uint8
	FragTotal    uint8
	FECGroupSize uint8
	FECIndex     uint8
}

// IsKeyframe reports whether the packet belongs to a keyframe access unit.
func (h Header) IsKeyframe() bool {
	return h.Flags&FlagKeyframe != 0
}

// IsConfig reports whether the packet carries decoder configuration metadata.
func (h Header) IsConfig() bool {
	return h.Flags&FlagConfig != 0
}

// IsFEC reports whether the packet carries XOR parity bytes.
func (h Header) IsFEC() bool {
	return h.Flags&FlagFEC != 0
}

// IsEOS reports whether the packet signals stream termination.
func (h Header) IsEOS() bool {
	return h.Flags&FlagEOS != 0
}

// IsDroppable reports whether a congested SFU queue may shed this packet.
func (h Header) IsDroppable() bool {
	return h.Flags&FlagDroppable != 0 && !h.IsKeyframe() && !h.IsConfig() && !h.IsEOS()
}

// Encode writes the 24-byte big-endian header into dst (allocating if needed).
func (h Header) Encode(dst []byte) []byte {
	if cap(dst) < HeaderSize {
		dst = make([]byte, HeaderSize)
	} else {
		dst = dst[:HeaderSize]
	}
	copy(dst[0:4], MagicHeader)
	ver := h.Version
	if ver == 0 {
		ver = ProtocolVersion
	}
	dst[4] = ver
	dst[5] = h.Flags
	binary.BigEndian.PutUint16(dst[6:8], h.StreamID)
	binary.BigEndian.PutUint16(dst[8:10], h.GOPID)
	binary.BigEndian.PutUint32(dst[10:14], h.SeqNum)
	binary.BigEndian.PutUint32(dst[14:18], h.TimestampMS)
	binary.BigEndian.PutUint16(dst[18:20], h.FrameID)
	dst[20] = h.FragIndex
	dst[21] = h.FragTotal
	dst[22] = h.FECGroupSize
	dst[23] = h.FECIndex
	return dst
}

// DecodeHeader parses the 24-byte header at the start of raw.
func DecodeHeader(raw []byte) (Header, error) {
	if len(raw) < HeaderSize {
		return Header{}, ErrShortPacket
	}
	if !bytes.Equal(raw[0:4], []byte(MagicHeader)) {
		return Header{}, ErrBadMagic
	}
	if raw[4] != ProtocolVersion {
		return Header{}, fmt.Errorf("%w: got %d", ErrUnsupportedVer, raw[4])
	}
	return Header{
		Version:      raw[4],
		Flags:        raw[5],
		StreamID:     binary.BigEndian.Uint16(raw[6:8]),
		GOPID:        binary.BigEndian.Uint16(raw[8:10]),
		SeqNum:       binary.BigEndian.Uint32(raw[10:14]),
		TimestampMS:  binary.BigEndian.Uint32(raw[14:18]),
		FrameID:      binary.BigEndian.Uint16(raw[18:20]),
		FragIndex:    raw[20],
		FragTotal:    raw[21],
		FECGroupSize: raw[22],
		FECIndex:     raw[23],
	}, nil
}

// DeriveNonce computes a deterministic 96-bit per-packet nonce (SRTP / TLS 1.3 style)
// by XORing the 12-byte session salt with packet-unique header coordinates.
func DeriveNonce(salt [NonceSize]byte, h Header) [NonceSize]byte {
	var block [NonceSize]byte
	binary.BigEndian.PutUint16(block[0:2], h.StreamID)
	block[2] = h.Flags & FlagFEC
	block[3] = h.FECIndex
	binary.BigEndian.PutUint16(block[4:6], h.GOPID)
	binary.BigEndian.PutUint32(block[6:10], h.SeqNum)
	binary.BigEndian.PutUint16(block[10:12], h.FrameID)

	var nonce [NonceSize]byte
	for i := range NonceSize {
		nonce[i] = salt[i] ^ block[i]
	}
	return nonce
}

// StreamCipher performs stateless per-packet AES-256-GCM encryption and decryption
// with the 24-byte header bound as Additional Authenticated Data (AAD).
type StreamCipher struct {
	aead cipher.AEAD
	salt [NonceSize]byte
}

// GenerateStreamCredentials creates fresh random key, salt, and stream ID material.
func GenerateStreamCredentials() (key []byte, salt []byte, streamID uint16, err error) {
	key = make([]byte, StreamKeySize)
	if _, err = rand.Read(key); err != nil {
		return nil, nil, 0, fmt.Errorf("generate stream key: %w", err)
	}
	salt = make([]byte, NonceSize)
	if _, err = rand.Read(salt); err != nil {
		return nil, nil, 0, fmt.Errorf("generate stream salt: %w", err)
	}
	var idBytes [2]byte
	if _, err = rand.Read(idBytes[:]); err != nil {
		return nil, nil, 0, fmt.Errorf("generate stream id: %w", err)
	}
	streamID = binary.BigEndian.Uint16(idBytes[:])
	if streamID == 0 {
		streamID = 1
	}
	return key, salt, streamID, nil
}

// NewStreamCipher initializes an AES-256-GCM packet cipher from key and 12-byte salt.
func NewStreamCipher(key, salt []byte) (*StreamCipher, error) {
	if len(key) != StreamKeySize || len(salt) != NonceSize {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm aead: %w", err)
	}
	var fixedSalt [NonceSize]byte
	copy(fixedSalt[:], salt)
	return &StreamCipher{aead: aead, salt: fixedSalt}, nil
}

// SealPacket encodes header and encrypts plaintext into a single wire datagram:
// [24B Header (cleartext, authenticated as AAD)] || [Ciphertext + 16B GCM Tag].
func (sc *StreamCipher) SealPacket(dst []byte, h Header, plaintext []byte) ([]byte, error) {
	maxBody := MaxPayloadSize
	if h.IsFEC() {
		maxBody = 2 + HeaderSize + MaxPayloadSize + GCMTagSize
	}
	if len(plaintext) > maxBody {
		return nil, fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(plaintext), maxBody)
	}
	if h.Version == 0 {
		h.Version = ProtocolVersion
	}
	total := HeaderSize + len(plaintext) + GCMTagSize
	if cap(dst) < total {
		dst = make([]byte, HeaderSize, total)
	} else {
		dst = dst[:HeaderSize]
	}
	h.Encode(dst)
	nonce := DeriveNonce(sc.salt, h)
	sealed := sc.aead.Seal(dst, nonce[:], plaintext, dst[:HeaderSize])
	return sealed, nil
}

// OpenPacket parses and authenticates a wire packet, returning its verified header
// and decrypted payload. Tampering with any header bit fails GCM authentication.
func (sc *StreamCipher) OpenPacket(dst, raw []byte) (Header, []byte, error) {
	h, err := DecodeHeader(raw)
	if err != nil {
		return Header{}, nil, err
	}
	if len(raw) < HeaderSize+GCMTagSize {
		return Header{}, nil, errors.New("live packet truncated before GCM tag")
	}
	nonce := DeriveNonce(sc.salt, h)
	plaintext, err := sc.aead.Open(dst[:0], nonce[:], raw[HeaderSize:], raw[:HeaderSize])
	if err != nil {
		return Header{}, nil, fmt.Errorf("authenticate live packet seq=%d: %w", h.SeqNum, err)
	}
	return h, plaintext, nil
}

// ReplayWindow implements a 64-packet sliding anti-replay bitmap (RFC 6479 / SRTP style).
type ReplayWindow struct {
	highest uint32
	bitmap  uint64
	init    bool
}

// CheckAndAccept returns true if seq is new and within/ahead of the replay window.
func (rw *ReplayWindow) CheckAndAccept(seq uint32) bool {
	if !rw.init {
		rw.init = true
		rw.highest = seq
		rw.bitmap = 1
		return true
	}
	if seq > rw.highest {
		shift := seq - rw.highest
		if shift >= 64 {
			rw.bitmap = 1
		} else {
			rw.bitmap = (rw.bitmap << shift) | 1
		}
		rw.highest = seq
		return true
	}
	diff := rw.highest - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if rw.bitmap&mask != 0 {
		return false
	}
	rw.bitmap |= mask
	return true
}

// Packetizer fragments access units (frames) into MTU-safe encrypted wire packets
// and optionally emits XOR FEC parity packets per group.
type Packetizer struct {
	cipher       *StreamCipher
	streamID     uint16
	gopID        uint16
	nextSeq      uint32
	nextFrameID  uint16
	fecGroupSize uint8
	fecEnc       *FECEncoder
}

// NewPacketizer constructs a frame-to-packet fragmenter for a broadcast session.
func NewPacketizer(cipher *StreamCipher, streamID uint16, fecGroupSize uint8) *Packetizer {
	var fecEnc *FECEncoder
	if fecGroupSize >= 2 {
		fecEnc = NewFECEncoder(cipher, streamID, fecGroupSize)
	}
	return &Packetizer{
		cipher:       cipher,
		streamID:     streamID,
		nextSeq:      1,
		nextFrameID:  1,
		fecGroupSize: fecGroupSize,
		fecEnc:       fecEnc,
	}
}

// PacketizeFrame splits a media frame into <= 1316-byte MTU packets, seals each packet,
// and interleaves any generated XOR FEC parity packets.
func (p *Packetizer) PacketizeFrame(frame []byte, flags uint8, timestampMS uint32) ([][]byte, error) {
	if flags&FlagKeyframe != 0 {
		p.gopID++
		if p.gopID == 0 {
			p.gopID = 1
		}
	} else if p.gopID == 0 && flags&FlagConfig == 0 {
		p.gopID = 1
	}

	// Split frames larger than 255 * MaxPayloadSize (~335 KB) into multiple sub-frames
	// so FragIndex and FragTotal always fit cleanly in uint8.
	maxFrameChunk := 255 * MaxPayloadSize
	var out [][]byte
	remaining := frame
	for {
		var subFrame []byte
		if len(remaining) > maxFrameChunk {
			subFrame = remaining[:maxFrameChunk]
			remaining = remaining[maxFrameChunk:]
		} else {
			subFrame = remaining
			remaining = nil
		}

		fragTotal := 1
		if len(subFrame) > 0 {
			fragTotal = (len(subFrame) + MaxPayloadSize - 1) / MaxPayloadSize
		}
		frameID := p.nextFrameID
		p.nextFrameID++

		for fragIdx := range fragTotal {
			var slice []byte
			if len(subFrame) > 0 {
				start := fragIdx * MaxPayloadSize
				end := min(start+MaxPayloadSize, len(subFrame))
				slice = subFrame[start:end]
			}
			seq := p.nextSeq
			p.nextSeq++

			var fecGroup, fecIdx uint8
			if p.fecEnc != nil {
				fecGroup = p.fecGroupSize
				fecIdx = p.fecEnc.NextIndex()
			}

			hdr := Header{
				Version:      ProtocolVersion,
				Flags:        flags,
				StreamID:     p.streamID,
				GOPID:        p.gopID,
				SeqNum:       seq,
				TimestampMS:  timestampMS,
				FrameID:      frameID,
				FragIndex:    uint8(fragIdx),
				FragTotal:    uint8(fragTotal),
				FECGroupSize: fecGroup,
				FECIndex:     fecIdx,
			}
			wire, err := p.cipher.SealPacket(nil, hdr, slice)
			if err != nil {
				return nil, err
			}
			out = append(out, wire)

			if p.fecEnc != nil {
				parityWire, err := p.fecEnc.PushDataPacket(hdr, wire)
				if err != nil {
					return nil, err
				}
				if parityWire != nil {
					out = append(out, parityWire)
				}
			}
		}

		if len(remaining) == 0 {
			break
		}
	}

	// Flush partial FEC block immediately on critical Config or EOS packets so
	// decoders never wait for future frames to recover headers.
	if p.fecEnc != nil && (flags&(FlagConfig|FlagEOS) != 0) {
		parityWire, err := p.fecEnc.Flush()
		if err != nil {
			return nil, err
		}
		if parityWire != nil {
			out = append(out, parityWire)
		}
	}
	return out, nil
}
