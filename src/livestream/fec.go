package livestream

import (
	"encoding/binary"
	"sync"
)

// FECEncoder computes block XOR Forward Error Correction parity packets over
// groups of K sealed wire packets. Each wire packet W_i is represented as
// [uint16_be(len(W_i)) || W_i || zero_padding] before XORing so exact variable
// packet lengths and full 24-byte headers are recovered without ambiguity.
type FECEncoder struct {
	cipher      *StreamCipher
	streamID    uint16
	groupSize   uint8
	baseSeq     uint32
	lastGOPID   uint16
	lastTS      uint32
	lastFrameID uint16
	count       uint8
	maxWireLen  int
	xorBuf      []byte
}

// NewFECEncoder creates an XOR parity encoder for groups of groupSize packets.
func NewFECEncoder(cipher *StreamCipher, streamID uint16, groupSize uint8) *FECEncoder {
	return &FECEncoder{
		cipher:    cipher,
		streamID:  streamID,
		groupSize: groupSize,
		xorBuf:    make([]byte, 2+HeaderSize+MaxPayloadSize+GCMTagSize),
	}
}

// NextIndex returns the 0-based index within the current FEC block.
func (e *FECEncoder) NextIndex() uint8 {
	return e.count
}

// PushDataPacket folds a sealed data packet into the running XOR block and emits
// an authenticated parity wire packet once groupSize packets have been accumulated.
func (e *FECEncoder) PushDataPacket(hdr Header, wirePacket []byte) ([]byte, error) {
	if e.count == 0 {
		e.baseSeq = hdr.SeqNum
		e.maxWireLen = 0
		clear(e.xorBuf)
	}
	e.lastGOPID = hdr.GOPID
	e.lastTS = hdr.TimestampMS
	e.lastFrameID = hdr.FrameID

	var lenBytes [2]byte
	binary.BigEndian.PutUint16(lenBytes[:], uint16(len(wirePacket)))
	e.xorBuf[0] ^= lenBytes[0]
	e.xorBuf[1] ^= lenBytes[1]
	for i, b := range wirePacket {
		e.xorBuf[2+i] ^= b
	}
	if len(wirePacket) > e.maxWireLen {
		e.maxWireLen = len(wirePacket)
	}
	e.count++

	if e.count < e.groupSize {
		return nil, nil
	}
	return e.emitParity(e.groupSize)
}

// Flush emits a parity packet for a partially filled group (if count >= 1) and resets.
func (e *FECEncoder) Flush() ([]byte, error) {
	if e.count == 0 {
		return nil, nil
	}
	return e.emitParity(e.count)
}

func (e *FECEncoder) emitParity(effectiveGroupSize uint8) ([]byte, error) {
	parityBody := e.xorBuf[:2+e.maxWireLen]
	fecHdr := Header{
		Version:      ProtocolVersion,
		Flags:        FlagFEC,
		StreamID:     e.streamID,
		GOPID:        e.lastGOPID,
		SeqNum:       e.baseSeq,
		TimestampMS:  e.lastTS,
		FrameID:      e.lastFrameID,
		FECGroupSize: effectiveGroupSize,
		FECIndex:     effectiveGroupSize,
	}
	wire, err := e.cipher.SealPacket(nil, fecHdr, parityBody)
	e.count = 0
	e.maxWireLen = 0
	return wire, err
}

type fecGroupState struct {
	baseSeq    uint32
	groupSize  uint8
	dataWires  [][]byte
	haveData   int
	parityBody []byte
	recovered  bool
}

// FECDecoder reconstructs single-packet losses per FEC block before playout.
type FECDecoder struct {
	mu        sync.Mutex
	cipher    *StreamCipher
	groups    map[uint32]*fecGroupState
	order     []uint32
	maxGroups int
	recovered uint64
}

// NewFECDecoder creates a block XOR FEC decoder retaining up to maxGroups active blocks.
func NewFECDecoder(cipher *StreamCipher, maxGroups int) *FECDecoder {
	if maxGroups <= 0 {
		maxGroups = 64
	}
	return &FECDecoder{
		cipher:    cipher,
		groups:    make(map[uint32]*fecGroupState, maxGroups),
		maxGroups: maxGroups,
	}
}

// RecoveredCount returns the total number of lost data packets healed by XOR parity.
func (d *FECDecoder) RecoveredCount() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.recovered
}

// Observe processes an incoming wire packet (either data or FlagFEC parity).
// If the packet completes a (K-1 data + 1 parity) block, Observe returns the
// reconstructed wire packet so the caller can feed it directly into the jitter buffer.
func (d *FECDecoder) Observe(hdr Header, rawWire []byte) []byte {
	if hdr.FECGroupSize == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if hdr.IsFEC() {
		_, parityBody, err := d.cipher.OpenPacket(nil, rawWire)
		if err != nil || len(parityBody) < 2+HeaderSize {
			return nil
		}
		baseSeq := hdr.SeqNum
		grp := d.getOrCreateGroup(baseSeq, hdr.FECGroupSize)
		if grp.groupSize != hdr.FECGroupSize {
			// Flushed partial group at EOS/Config may shrink groupSize.
			if hdr.FECGroupSize < grp.groupSize {
				grp.groupSize = hdr.FECGroupSize
				grp.dataWires = grp.dataWires[:hdr.FECGroupSize]
				grp.haveData = 0
				for _, w := range grp.dataWires {
					if w != nil {
						grp.haveData++
					}
				}
			} else {
				return nil
			}
		}
		grp.parityBody = append([]byte(nil), parityBody...)
		return d.tryRecover(grp)
	}

	if hdr.FECIndex >= hdr.FECGroupSize || hdr.SeqNum < uint32(hdr.FECIndex) {
		return nil
	}
	baseSeq := hdr.SeqNum - uint32(hdr.FECIndex)
	grp := d.getOrCreateGroup(baseSeq, hdr.FECGroupSize)
	if int(hdr.FECIndex) >= len(grp.dataWires) {
		return nil
	}
	if grp.dataWires[hdr.FECIndex] == nil {
		grp.dataWires[hdr.FECIndex] = append([]byte(nil), rawWire...)
		grp.haveData++
	}
	return d.tryRecover(grp)
}

func (d *FECDecoder) getOrCreateGroup(baseSeq uint32, groupSize uint8) *fecGroupState {
	if grp, exists := d.groups[baseSeq]; exists {
		return grp
	}
	if len(d.order) >= d.maxGroups {
		oldest := d.order[0]
		d.order = d.order[1:]
		delete(d.groups, oldest)
	}
	grp := &fecGroupState{
		baseSeq:   baseSeq,
		groupSize: groupSize,
		dataWires: make([][]byte, groupSize),
	}
	d.groups[baseSeq] = grp
	d.order = append(d.order, baseSeq)
	return grp
}

func (d *FECDecoder) tryRecover(grp *fecGroupState) []byte {
	if grp.recovered || grp.parityBody == nil || grp.haveData != int(grp.groupSize)-1 {
		return nil
	}
	missingIdx := -1
	for i := range int(grp.groupSize) {
		if grp.dataWires[i] == nil {
			missingIdx = i
			break
		}
	}
	if missingIdx < 0 {
		return nil
	}

	buf := append([]byte(nil), grp.parityBody...)
	for i, w := range grp.dataWires {
		if i == missingIdx || w == nil {
			continue
		}
		if 2+len(w) > len(buf) {
			return nil
		}
		var lenBytes [2]byte
		binary.BigEndian.PutUint16(lenBytes[:], uint16(len(w)))
		buf[0] ^= lenBytes[0]
		buf[1] ^= lenBytes[1]
		for j, b := range w {
			buf[2+j] ^= b
		}
	}

	recoveredLen := int(binary.BigEndian.Uint16(buf[0:2]))
	if recoveredLen < HeaderSize+GCMTagSize || 2+recoveredLen > len(buf) {
		return nil
	}
	candidate := append([]byte(nil), buf[2:2+recoveredLen]...)

	// Cryptographically authenticate the reconstructed wire packet before accepting it.
	recHdr, _, err := d.cipher.OpenPacket(nil, candidate)
	if err != nil {
		return nil
	}
	if recHdr.SeqNum != grp.baseSeq+uint32(missingIdx) {
		return nil
	}

	grp.dataWires[missingIdx] = candidate
	grp.haveData++
	grp.recovered = true
	d.recovered++
	return candidate
}
