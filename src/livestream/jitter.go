package livestream

import (
	"math"
	"sync"
	"time"
)

// VerifiedPacket holds a decrypted, authenticated live packet ready for frame assembly.
type VerifiedPacket struct {
	Header    Header
	Payload   []byte
	FromFEC   bool
	ArrivalAt time.Time
}

// FrameUnit represents a complete reassembled media frame (e.g. JPEG frame, WebM cluster chunk, or MPEG-TS slice).
type FrameUnit struct {
	FrameID     uint16
	GOPID       uint16
	Flags       uint8
	TimestampMS uint32
	Data        []byte
}

// ReceiverStats exposes real-time network telemetry for CLI HUD and Web Player charts.
type ReceiverStats struct {
	PacketsReceived   uint64  `json:"packetsReceived"`
	PacketsLost       uint64  `json:"packetsLost"`
	PacketsLate       uint64  `json:"packetsLate"`
	PacketsReordered  uint64  `json:"packetsReordered"`
	FECRecovered      uint64  `json:"fecRecovered"`
	NACKsSent         uint64  `json:"nacksSent"`
	FramesAssembled   uint64  `json:"framesAssembled"`
	FramesDropped     uint64  `json:"framesDropped"`
	BytesDecrypted    uint64  `json:"bytesDecrypted"`
	JitterMS          float64 `json:"jitterMs"`
	BufferedPackets   int     `json:"bufferedPackets"`
	LastGOPID         uint16  `json:"lastGopId"`
	LastSeqNum        uint32  `json:"lastSeqNum"`
	ActiveViewers     int     `json:"activeViewers"`
	SFUDroppedForPeer uint64  `json:"sfuDroppedForPeer"`
	DownstreamPeers   int     `json:"downstreamPeers"`
	PeerEndpoint      string  `json:"peerEndpoint,omitempty"`
	FailoverCount     uint64  `json:"failoverCount"`
}

type bufferedSlot struct {
	pkt       VerifiedPacket
	deadline  time.Time
	present   bool
}

type nackTrack struct {
	lastSent time.Time
	attempts int
}

// JitterBuffer reorders out-of-order packets, runs XOR FEC recovery, computes
// RFC 3550 inter-arrival jitter, schedules deadline-bounded Selective NACKs,
// and reassembles fragmented media frames in presentation order.
type JitterBuffer struct {
	mu           sync.Mutex
	cipher       *StreamCipher
	fec          *FECDecoder
	targetDelay  time.Duration
	slots        map[uint32]bufferedSlot
	nacks        map[uint32]nackTrack
	initialized  bool
	nextExpected uint32

	// RFC 3550 Section 6.4.1 inter-arrival jitter estimator state
	hasTransit  bool
	lastTransit float64
	jitterMS    float64

	// Frame reassembly state
	currentFrameID uint16
	frameFrags     [][]byte
	frameGot       int
	frameHdr       Header
	hasFrame       bool
	needKeyframe   bool

	stats ReceiverStats
}

// NewJitterBuffer creates a playout reorder and frame-assembly buffer.
func NewJitterBuffer(cipher *StreamCipher, targetDelay time.Duration) *JitterBuffer {
	if targetDelay <= 0 {
		targetDelay = 180 * time.Millisecond
	}
	return &JitterBuffer{
		cipher:      cipher,
		fec:         NewFECDecoder(cipher, 128),
		targetDelay: targetDelay,
		slots:       make(map[uint32]bufferedSlot, 256),
		nacks:       make(map[uint32]nackTrack, 64),
	}
}

// Ingest processes one raw wire packet (UDP Multicast or Relay SFU), performs
// optional XOR FEC healing, updates RFC 3550 jitter, and returns any newly ready frames.
func (jb *JitterBuffer) Ingest(rawWire []byte, now time.Time) ([]FrameUnit, []uint32) {
	hdr, err := DecodeHeader(rawWire)
	if err != nil {
		return nil, nil
	}

	jb.mu.Lock()
	defer jb.mu.Unlock()

	var frames []FrameUnit
	if hdr.IsFEC() {
		if healedWire := jb.fec.Observe(hdr, rawWire); healedWire != nil {
			jb.stats.FECRecovered = jb.fec.RecoveredCount()
			if healedHdr, payload, openErr := jb.cipher.OpenPacket(nil, healedWire); openErr == nil {
				jb.insertVerifiedLocked(VerifiedPacket{
					Header:    healedHdr,
					Payload:   payload,
					FromFEC:   true,
					ArrivalAt: now,
				}, now)
			}
		}
		frames = jb.drainReadyLocked(now)
		nacks := jb.collectNACKsLocked(now)
		return frames, nacks
	}

	verifiedHdr, payload, err := jb.cipher.OpenPacket(nil, rawWire)
	if err != nil {
		return nil, nil
	}

	jb.stats.PacketsReceived++
	jb.stats.BytesDecrypted += uint64(len(payload))
	jb.stats.LastGOPID = verifiedHdr.GOPID
	if verifiedHdr.SeqNum > jb.stats.LastSeqNum {
		jb.stats.LastSeqNum = verifiedHdr.SeqNum
	}
	jb.updateRFC3550JitterLocked(verifiedHdr.TimestampMS, now)

	// Config headers (SPS/PPS, EBML Tracks, stream header) bypass playout delay
	// so late-joining decoders initialize immediately before the first GOP keyframe.
	if verifiedHdr.IsConfig() && verifiedHdr.FragTotal <= 1 {
		frames = append(frames, FrameUnit{
			FrameID:     verifiedHdr.FrameID,
			GOPID:       verifiedHdr.GOPID,
			Flags:       verifiedHdr.Flags,
			TimestampMS: verifiedHdr.TimestampMS,
			Data:        payload,
		})
		jb.stats.FramesAssembled++
		if !jb.initialized {
			jb.initialized = true
			jb.nextExpected = verifiedHdr.SeqNum + 1
		} else if verifiedHdr.SeqNum == jb.nextExpected {
			jb.nextExpected++
		}
	} else {
		jb.insertVerifiedLocked(VerifiedPacket{
			Header:    verifiedHdr,
			Payload:   payload,
			ArrivalAt: now,
		}, now)
	}

	// Feed into FEC decoder in case an earlier packet in the same FEC group was lost
	// and parity already arrived ahead of this data packet (reordered network).
	if healedWire := jb.fec.Observe(verifiedHdr, rawWire); healedWire != nil {
		jb.stats.FECRecovered = jb.fec.RecoveredCount()
		if healedHdr, healedPayload, openErr := jb.cipher.OpenPacket(nil, healedWire); openErr == nil {
			jb.insertVerifiedLocked(VerifiedPacket{
				Header:    healedHdr,
				Payload:   healedPayload,
				FromFEC:   true,
				ArrivalAt: now,
			}, now)
		}
	}

	frames = append(frames, jb.drainReadyLocked(now)...)
	nacks := jb.collectNACKsLocked(now)
	jb.stats.BufferedPackets = len(jb.slots)
	return frames, nacks
}

// FlushExpired advances past missing packets whose playout deadline has elapsed
// so lost delta packets never stall real-time video playback (zero HoL blocking).
func (jb *JitterBuffer) FlushExpired(now time.Time) ([]FrameUnit, []uint32) {
	jb.mu.Lock()
	defer jb.mu.Unlock()
	frames := jb.drainReadyLocked(now)
	nacks := jb.collectNACKsLocked(now)
	jb.stats.BufferedPackets = len(jb.slots)
	return frames, nacks
}

// ForceFlush drains all remaining buffered packets immediately (e.g. on EOS).
func (jb *JitterBuffer) ForceFlush() []FrameUnit {
	jb.mu.Lock()
	defer jb.mu.Unlock()
	return jb.drainReadyLocked(time.Now().Add(24 * time.Hour))
}

// UpdateRelayTelemetry merges room-wide SFU metrics into the receiver snapshot.
func (jb *JitterBuffer) UpdateRelayTelemetry(activeViewers int, sfuDropped uint64) {
	jb.mu.Lock()
	defer jb.mu.Unlock()
	jb.stats.ActiveViewers = activeViewers
	jb.stats.SFUDroppedForPeer = sfuDropped
}

// UpdateTopologyStats records P2P downstream load and hitless failover events.
func (jb *JitterBuffer) UpdateTopologyStats(downstreamPeers int, peerEndpoint string, failovers uint64) {
	jb.mu.Lock()
	defer jb.mu.Unlock()
	jb.stats.DownstreamPeers = downstreamPeers
	jb.stats.PeerEndpoint = peerEndpoint
	jb.stats.FailoverCount = failovers
}

// Stats returns a thread-safe copy of current receiver network statistics.
func (jb *JitterBuffer) Stats() ReceiverStats {
	jb.mu.Lock()
	defer jb.mu.Unlock()
	s := jb.stats
	s.FECRecovered = jb.fec.RecoveredCount()
	s.BufferedPackets = len(jb.slots)
	s.JitterMS = math.Round(jb.jitterMS*100) / 100
	return s
}

func (jb *JitterBuffer) updateRFC3550JitterLocked(pktTimestampMS uint32, arrival time.Time) {
	arrivalMS := float64(arrival.UnixNano()) / 1e6
	transit := arrivalMS - float64(pktTimestampMS)
	if !jb.hasTransit {
		jb.hasTransit = true
		jb.lastTransit = transit
		return
	}
	d := math.Abs(transit - jb.lastTransit)
	jb.lastTransit = transit
	// RFC 3550: J(i) = J(i-1) + (|D(i-1,i)| - J(i-1)) / 16
	jb.jitterMS += (d - jb.jitterMS) / 16.0
}

func (jb *JitterBuffer) insertVerifiedLocked(pkt VerifiedPacket, now time.Time) {
	seq := pkt.Header.SeqNum
	if !jb.initialized {
		jb.initialized = true
		backtrack := uint32(pkt.Header.FragIndex)
		if pkt.Header.FECGroupSize > 0 && uint32(pkt.Header.FECIndex) > backtrack {
			backtrack = uint32(pkt.Header.FECIndex)
		}
		if seq > backtrack && seq-backtrack >= 1 {
			jb.nextExpected = seq - backtrack
		} else {
			jb.nextExpected = seq
		}
	}
	if seq < jb.nextExpected {
		if !pkt.FromFEC {
			jb.stats.PacketsLate++
		}
		return
	}
	if _, exists := jb.slots[seq]; exists {
		return
	}
	if seq > jb.nextExpected && !pkt.FromFEC {
		jb.stats.PacketsReordered++
	}
	delete(jb.nacks, seq)

	// Bound slot map if SFU intentionally skipped droppable packets to a new GOP keyframe.
	if len(jb.slots) > 1024 && pkt.Header.IsKeyframe() {
		clear(jb.slots)
		clear(jb.nacks)
		jb.nextExpected = seq
	}

	jb.slots[seq] = bufferedSlot{
		pkt:      pkt,
		deadline: now.Add(jb.targetDelay),
		present:  true,
	}
}

func (jb *JitterBuffer) drainReadyLocked(now time.Time) []FrameUnit {
	if !jb.initialized {
		return nil
	}
	var ready []FrameUnit

	for len(jb.slots) > 0 {
		if slot, ok := jb.slots[jb.nextExpected]; ok && slot.present {
			delete(jb.slots, jb.nextExpected)
			delete(jb.nacks, jb.nextExpected)
			jb.nextExpected++
			if unit := jb.pushToAssemblerLocked(slot.pkt); unit != nil {
				ready = append(ready, *unit)
			}
			continue
		}

		// Find the earliest buffered packet ahead of nextExpected to check if its
		// playout deadline has expired or if SFU jumped forward to a new GOP keyframe.
		minSeq := uint32(math.MaxUint32)
		var minSlot bufferedSlot
		hasKeyframeJump := false
		keyframeSeq := uint32(math.MaxUint32)

		for seq, s := range jb.slots {
			if seq < minSeq {
				minSeq = seq
				minSlot = s
			}
			if s.pkt.Header.IsKeyframe() && s.pkt.Header.FragIndex == 0 && seq < keyframeSeq {
				hasKeyframeJump = true
				keyframeSeq = seq
			}
		}
		if minSeq == math.MaxUint32 {
			break
		}

		gap := minSeq - jb.nextExpected
		// If SFU shed droppable delta packets for slow-consumer recovery and jumped
		// straight to a new GOP keyframe (large gap), fast-forward without stalling.
		if (hasKeyframeJump && gap > 16) || !now.Before(minSlot.deadline) || len(jb.slots) > 384 {
			lostCount := minSeq - jb.nextExpected
			jb.stats.PacketsLost += uint64(lostCount)
			for s := jb.nextExpected; s < minSeq; s++ {
				delete(jb.nacks, s)
			}
			jb.abandonPartialFrameLocked()
			jb.nextExpected = minSeq
			continue
		}
		break
	}
	return ready
}

func (jb *JitterBuffer) collectNACKsLocked(now time.Time) []uint32 {
	if !jb.initialized || len(jb.slots) == 0 {
		return nil
	}
	maxSeq := jb.nextExpected
	for seq := range jb.slots {
		if seq > maxSeq {
			maxSeq = seq
		}
	}
	gap := maxSeq - jb.nextExpected
	if gap == 0 || gap > 64 {
		return nil
	}

	var toRequest []uint32
	minInterval := max(jb.targetDelay/4, 25*time.Millisecond)
	for seq := jb.nextExpected; seq < maxSeq; seq++ {
		if _, present := jb.slots[seq]; present {
			continue
		}
		tr := jb.nacks[seq]
		if tr.attempts >= 3 {
			continue
		}
		if tr.attempts == 0 || now.Sub(tr.lastSent) >= minInterval {
			tr.attempts++
			tr.lastSent = now
			jb.nacks[seq] = tr
			jb.stats.NACKsSent++
			toRequest = append(toRequest, seq)
			if len(toRequest) >= 16 {
				break
			}
		}
	}
	return toRequest
}

func (jb *JitterBuffer) abandonPartialFrameLocked() {
	if jb.hasFrame {
		jb.stats.FramesDropped++
		jb.hasFrame = false
		jb.frameFrags = nil
		jb.frameGot = 0
		if !jb.frameHdr.IsDroppable() {
			jb.needKeyframe = true
		}
	}
}

func (jb *JitterBuffer) pushToAssemblerLocked(pkt VerifiedPacket) *FrameUnit {
	h := pkt.Header
	if h.IsEOS() {
		jb.abandonPartialFrameLocked()
		return &FrameUnit{
			FrameID:     h.FrameID,
			GOPID:       h.GOPID,
			Flags:       h.Flags,
			TimestampMS: h.TimestampMS,
		}
	}

	if h.IsKeyframe() || h.IsConfig() {
		jb.needKeyframe = false
	} else if jb.needKeyframe {
		// Wait for clean IDR/keyframe resync after an unrecovered keyframe/P-frame loss.
		return nil
	}

	fragTotal := int(h.FragTotal)
	if fragTotal <= 1 {
		jb.abandonPartialFrameLocked()
		jb.stats.FramesAssembled++
		return &FrameUnit{
			FrameID:     h.FrameID,
			GOPID:       h.GOPID,
			Flags:       h.Flags,
			TimestampMS: h.TimestampMS,
			Data:        pkt.Payload,
		}
	}

	if !jb.hasFrame || jb.currentFrameID != h.FrameID {
		jb.abandonPartialFrameLocked()
		jb.hasFrame = true
		jb.currentFrameID = h.FrameID
		jb.frameFrags = make([][]byte, fragTotal)
		jb.frameGot = 0
		jb.frameHdr = h
	}
	if int(h.FragIndex) >= len(jb.frameFrags) {
		return nil
	}
	if jb.frameFrags[h.FragIndex] == nil {
		jb.frameFrags[h.FragIndex] = pkt.Payload
		jb.frameGot++
	}
	if jb.frameGot < len(jb.frameFrags) {
		return nil
	}

	totalBytes := 0
	for _, frag := range jb.frameFrags {
		totalBytes += len(frag)
	}
	assembled := make([]byte, 0, totalBytes)
	for _, frag := range jb.frameFrags {
		assembled = append(assembled, frag...)
	}
	unit := &FrameUnit{
		FrameID:     jb.frameHdr.FrameID,
		GOPID:       jb.frameHdr.GOPID,
		Flags:       jb.frameHdr.Flags,
		TimestampMS: jb.frameHdr.TimestampMS,
		Data:        assembled,
	}
	jb.hasFrame = false
	jb.frameFrags = nil
	jb.frameGot = 0
	jb.stats.FramesAssembled++
	return unit
}
