package tcp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/crypt"
	log "github.com/schollz/croc/v11/src/logger"
)

// LiveSFURoomPrefix routes a relay room into the 1-to-N Zero-Knowledge SFU engine
// while leaving legacy 1-to-1 file-transfer and SSH rooms untouched.
const LiveSFURoomPrefix = "live-sfu:"

// Binary opcodes carried inside comm.Comm frames on a live-sfu:<room> connection.
const (
	SFUOpPubHello      uint8 = 0x01
	SFUOpSubHello      uint8 = 0x02
	SFUOpAuthReq       uint8 = 0x03
	SFUOpAuthRes       uint8 = 0x04
	SFUOpMedia         uint8 = 0x05
	SFUOpNACK          uint8 = 0x06
	SFUOpTelemetry     uint8 = 0x07
	SFUOpEOS           uint8 = 0x08
	SFUOpAck           uint8 = 0x09
	SFUOpSubWelcome    uint8 = 0x0A
	SFUOpSubMode       uint8 = 0x0B
	SFUOpTrunkHello    uint8 = 0x0C // Inter-relay cascaded SFU trunk pull request
	SFUOpResume        uint8 = 0x0D // 1-RTT session ticket resume for hitless relay/P2P failover
	SFUOpPeerAdvertise uint8 = 0x0E // Receiver advertises its local P2P re-stream endpoints
	SFUOpPeerList      uint8 = 0x0F // Swarm directory of candidate receiver-as-sender peers
	SFUOpTrunkWelcome  uint8 = 0x10 // Origin SFU response to edge trunk pull
)

// Mirror the 24-byte CLIV cleartext routing header offsets without importing
// higher-level livestream client dependencies into the low-level tcp package.
const (
	clivMagic         = "CLIV"
	clivHeaderSize    = 24
	clivFlagKeyframe  = 1 << 0
	clivFlagConfig    = 1 << 1
	clivFlagFEC       = 1 << 2
	clivFlagEOS       = 1 << 4
	clivFlagDroppable = 1 << 5

	sfuSubscriberQueueSize = 384
	sfuCongestionThreshold = 260 // ~68% occupancy triggers slow-consumer delta shedding
	sfuRetransmitRingSize  = 256
	sfuMaxConfigPackets    = 64
	sfuMaxGOPPackets       = 512
	sfuMaxCascadeHops      = 3
)

// SFUTelemetryPayload reports real-time room fan-out statistics to publisher and subscribers.
type SFUTelemetryPayload struct {
	ActiveViewers  int    `json:"activeViewers"`
	SFUDropped     uint64 `json:"sfuDropped"`
	CurrentGOPID   uint16 `json:"currentGopId"`
	RelayedPackets uint64 `json:"relayedPackets"`
}

// SFUPeerNodeInfo describes a receiver capable of acting as a P2P re-streamer for nearby peers.
type SFUPeerNodeInfo struct {
	NodeID    string   `json:"nodeId"`
	Endpoints []string `json:"endpoints"`
	HopDepth  int      `json:"hopDepth"`
	Load      int      `json:"load"`
	MaxLoad   int      `json:"maxLoad"`
}

type sfuSubscriber struct {
	id           uint32
	conn         *comm.Comm
	sendCh       chan []byte
	done         chan struct{}
	closeOnce    sync.Once
	isTrunk      bool
	authorized   atomic.Bool
	pausedMedia  atomic.Bool // true when subscriber receives LAN multicast or P2P peer media
	droppingGOP  atomic.Uint32
	droppedCount atomic.Uint64

	peerMu   sync.RWMutex
	peerInfo *SFUPeerNodeInfo
}

func (sub *sfuSubscriber) close() {
	sub.closeOnce.Do(func() {
		close(sub.done)
		sub.conn.Close()
	})
}

func (sub *sfuSubscriber) enqueueControl(frame []byte) bool {
	select {
	case <-sub.done:
		return false
	case sub.sendCh <- frame:
		return true
	case <-time.After(2 * time.Second):
		return false
	}
}

type sfuRingEntry struct {
	seq   uint32
	frame []byte
	valid bool
}

type trunkViewerRoute struct {
	trunkID      uint32
	edgeViewerID uint32
}

type liveSFURoom struct {
	name      string
	createdAt time.Time

	mu                sync.RWMutex
	pubConn           *comm.Comm
	pubWriteCh        chan []byte
	pubDone           chan struct{}
	isCascaded        bool
	cascadeHop        uint8
	hasResumeVerifier bool
	resumeVerifier    [32]byte
	nextViewerID      uint32
	subscribers       map[uint32]*sfuSubscriber
	trunkRoutes       map[uint32]trunkViewerRoute
	configFrames      [][]byte
	gopFrames         [][]byte
	currentGOPID      uint16
	retransmitRing    [sfuRetransmitRingSize]sfuRingEntry
	relayedPackets    atomic.Uint64
	closed            bool
}

type liveSFUHub struct {
	mu          sync.Mutex
	rooms       map[string]*liveSFURoom
	cascadeLock sync.Mutex
}

func newLiveSFUHub() *liveSFUHub {
	return &liveSFUHub{
		rooms: make(map[string]*liveSFURoom),
	}
}

func (h *liveSFUHub) closeAll() {
	h.mu.Lock()
	rooms := make([]*liveSFURoom, 0, len(h.rooms))
	for _, r := range h.rooms {
		rooms = append(rooms, r)
	}
	h.rooms = make(map[string]*liveSFURoom)
	h.mu.Unlock()

	for _, r := range rooms {
		r.shutdown()
	}
}

func (h *liveSFUHub) getRoom(name string) *liveSFURoom {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rooms[name]
}

func (h *liveSFUHub) createPublisherRoom(name string, pub *comm.Comm, verifier []byte, isCascaded bool, hop uint8) (*liveSFURoom, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.rooms[name]; ok && !existing.isClosed() {
		if existing.isCascaded && !isCascaded {
			// Direct publisher replaces an edge cascaded room cleanly.
			go existing.shutdown()
		} else {
			return nil, errors.New("live room already has an active broadcaster")
		}
	}
	room := &liveSFURoom{
		name:        name,
		createdAt:   time.Now(),
		pubConn:     pub,
		pubWriteCh:  make(chan []byte, 256),
		pubDone:     make(chan struct{}),
		isCascaded:  isCascaded,
		cascadeHop:  hop,
		subscribers: make(map[uint32]*sfuSubscriber),
		trunkRoutes: make(map[uint32]trunkViewerRoute),
	}
	if len(verifier) == 32 {
		room.hasResumeVerifier = true
		copy(room.resumeVerifier[:], verifier)
	}
	h.rooms[name] = room
	return room, nil
}

func (h *liveSFUHub) removeRoom(name string, target *liveSFURoom) {
	h.mu.Lock()
	if current, ok := h.rooms[name]; ok && current == target {
		delete(h.rooms, name)
	}
	h.mu.Unlock()
	target.shutdown()
}

func (r *liveSFURoom) isClosed() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.closed
}

func (r *liveSFURoom) shutdown() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	close(r.pubDone)
	pub := r.pubConn
	subs := make([]*sfuSubscriber, 0, len(r.subscribers))
	for _, s := range r.subscribers {
		subs = append(subs, s)
	}
	r.subscribers = make(map[uint32]*sfuSubscriber)
	r.trunkRoutes = make(map[uint32]trunkViewerRoute)
	r.mu.Unlock()

	eosFrame := []byte{SFUOpEOS}
	for _, s := range subs {
		select {
		case s.sendCh <- eosFrame:
		default:
		}
		time.AfterFunc(80*time.Millisecond, s.close)
	}
	if pub != nil {
		pub.Close()
	}
}

func (r *liveSFURoom) allocIDLocked() uint32 {
	r.nextViewerID++
	if r.nextViewerID == 0 {
		r.nextViewerID = 1
	}
	return r.nextViewerID
}

func (r *liveSFURoom) addSubscriber(c *comm.Comm, isTrunk bool) (*sfuSubscriber, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.pubConn == nil {
		return nil, errors.New("live stream has ended")
	}
	id := r.allocIDLocked()
	sub := &sfuSubscriber{
		id:      id,
		conn:    c,
		sendCh:  make(chan []byte, sfuSubscriberQueueSize),
		done:    make(chan struct{}),
		isTrunk: isTrunk,
	}
	r.subscribers[sub.id] = sub
	return sub, nil
}

func (r *liveSFURoom) removeSubscriber(id uint32) {
	r.mu.Lock()
	sub, exists := r.subscribers[id]
	var hadPeerInfo bool
	if exists {
		sub.peerMu.RLock()
		hadPeerInfo = sub.peerInfo != nil
		sub.peerMu.RUnlock()
		delete(r.subscribers, id)
	}
	r.mu.Unlock()
	if exists {
		sub.close()
		if hadPeerInfo {
			r.broadcastPeerDirectory()
		}
	}
}

func (r *liveSFURoom) enqueueToPublisher(frame []byte) bool {
	select {
	case <-r.pubDone:
		return false
	case r.pubWriteCh <- frame:
		return true
	default:
		return false
	}
}

func (r *liveSFURoom) burstCachedStreamTo(sub *sfuSubscriber) {
	r.mu.RLock()
	configs := append([][]byte(nil), r.configFrames...)
	gop := append([][]byte(nil), r.gopFrames...)
	r.mu.RUnlock()

	for _, cfgFrame := range configs {
		select {
		case sub.sendCh <- cfgFrame:
		default:
		}
	}
	for _, gopFrame := range gop {
		select {
		case sub.sendCh <- gopFrame:
		default:
		}
	}
	sub.authorized.Store(true)
}

func (r *liveSFURoom) authorizeAndBurstGOP(viewerID uint32, authPayload []byte) {
	r.mu.Lock()
	route, isTrunkRouted := r.trunkRoutes[viewerID]
	if isTrunkRouted {
		delete(r.trunkRoutes, viewerID)
	}
	var sub *sfuSubscriber
	if isTrunkRouted {
		sub = r.subscribers[route.trunkID]
	} else {
		sub = r.subscribers[viewerID]
	}
	r.mu.Unlock()

	if sub == nil {
		return
	}

	if isTrunkRouted {
		// Route authorization decision down the cascaded inter-relay trunk to the edge subscriber.
		fwd := make([]byte, 6+len(authPayload))
		fwd[0] = SFUOpAuthRes
		binary.BigEndian.PutUint32(fwd[1:5], route.edgeViewerID)
		fwd[5] = 1
		copy(fwd[6:], authPayload)
		_ = sub.enqueueControl(fwd)
		return
	}

	reply := make([]byte, 1+len(authPayload))
	reply[0] = SFUOpAuthRes
	copy(reply[1:], authPayload)
	if !sub.enqueueControl(reply) {
		r.removeSubscriber(viewerID)
		return
	}

	r.burstCachedStreamTo(sub)
	r.sendPeerDirectoryTo(sub)
}

func (r *liveSFURoom) forwardAuthChallenge(viewerID uint32, authPayload []byte) {
	r.mu.RLock()
	route, isTrunkRouted := r.trunkRoutes[viewerID]
	var sub *sfuSubscriber
	if isTrunkRouted {
		sub = r.subscribers[route.trunkID]
	} else {
		sub = r.subscribers[viewerID]
	}
	r.mu.RUnlock()

	if sub == nil {
		return
	}
	if isTrunkRouted {
		fwd := make([]byte, 6+len(authPayload))
		fwd[0] = SFUOpAuthRes
		binary.BigEndian.PutUint32(fwd[1:5], route.edgeViewerID)
		fwd[5] = 0
		copy(fwd[6:], authPayload)
		_ = sub.enqueueControl(fwd)
		return
	}
	reply := append([]byte{SFUOpAuthRes}, authPayload...)
	if !sub.enqueueControl(reply) {
		r.removeSubscriber(viewerID)
	}
}

func (r *liveSFURoom) verifyAndResumeSubscriber(sub *sfuSubscriber, token []byte) bool {
	if len(token) != 32 {
		return false
	}
	digest := sha256.Sum256(token)
	r.mu.RLock()
	hasVerifier := r.hasResumeVerifier
	expected := r.resumeVerifier
	r.mu.RUnlock()

	if !hasVerifier || !hmac.Equal(digest[:], expected[:]) {
		return false
	}
	if !sub.enqueueControl([]byte{SFUOpAck, 0x00}) {
		return false
	}
	r.burstCachedStreamTo(sub)
	r.sendPeerDirectoryTo(sub)
	return true
}

func (r *liveSFURoom) collectPeerDirectory() []SFUPeerNodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var peers []SFUPeerNodeInfo
	for _, sub := range r.subscribers {
		if !sub.authorized.Load() || sub.isTrunk {
			continue
		}
		sub.peerMu.RLock()
		if sub.peerInfo != nil && len(sub.peerInfo.Endpoints) > 0 && sub.peerInfo.Load < sub.peerInfo.MaxLoad {
			peers = append(peers, *sub.peerInfo)
		}
		sub.peerMu.RUnlock()
	}
	return peers
}

func (r *liveSFURoom) sendPeerDirectoryTo(sub *sfuSubscriber) {
	peers := r.collectPeerDirectory()
	if len(peers) == 0 {
		return
	}
	raw, err := json.Marshal(peers)
	if err != nil {
		return
	}
	frame := append([]byte{SFUOpPeerList}, raw...)
	select {
	case sub.sendCh <- frame:
	default:
	}
}

func (r *liveSFURoom) broadcastPeerDirectory() {
	peers := r.collectPeerDirectory()
	raw, err := json.Marshal(peers)
	if err != nil {
		return
	}
	frame := append([]byte{SFUOpPeerList}, raw...)

	r.mu.RLock()
	subs := make([]*sfuSubscriber, 0, len(r.subscribers))
	for _, sub := range r.subscribers {
		if sub.authorized.Load() && !sub.isTrunk {
			subs = append(subs, sub)
		}
	}
	r.mu.RUnlock()

	for _, sub := range subs {
		select {
		case sub.sendCh <- frame:
		default:
		}
	}
}

func (r *liveSFURoom) fanOutMedia(sfuFrame []byte) {
	rawPacket := sfuFrame[1:]
	if len(rawPacket) < clivHeaderSize {
		return
	}
	if !bytes.Equal(rawPacket[0:4], []byte(clivMagic)) {
		return
	}
	flags := rawPacket[5]
	gopID := binary.BigEndian.Uint16(rawPacket[8:10])
	seqNum := binary.BigEndian.Uint32(rawPacket[10:14])
	isConfig := flags&clivFlagConfig != 0
	isKeyframe := flags&clivFlagKeyframe != 0
	isFEC := flags&clivFlagFEC != 0
	isEOS := flags&clivFlagEOS != 0
	isDroppable := (flags&clivFlagDroppable != 0) && !isKeyframe && !isConfig && !isEOS

	ownedFrame := append([]byte(nil), sfuFrame...)
	r.relayedPackets.Add(1)

	r.mu.Lock()
	if !isFEC {
		r.retransmitRing[seqNum%sfuRetransmitRingSize] = sfuRingEntry{
			seq:   seqNum,
			frame: ownedFrame,
			valid: true,
		}
	}
	if isConfig && !isFEC {
		if len(r.configFrames) < sfuMaxConfigPackets {
			r.configFrames = append(r.configFrames, ownedFrame)
		}
	} else if !isFEC && !isEOS {
		if isKeyframe && gopID != r.currentGOPID {
			r.currentGOPID = gopID
			r.gopFrames = r.gopFrames[:0]
		}
		if gopID == r.currentGOPID && len(r.gopFrames) < sfuMaxGOPPackets {
			r.gopFrames = append(r.gopFrames, ownedFrame)
		}
	}

	subs := make([]*sfuSubscriber, 0, len(r.subscribers))
	for _, sub := range r.subscribers {
		if sub.authorized.Load() && !sub.pausedMedia.Load() {
			subs = append(subs, sub)
		}
	}
	r.mu.Unlock()

	for _, sub := range subs {
		if isKeyframe {
			if sub.droppingGOP.Load() != 0 && len(sub.sendCh) < sfuCongestionThreshold {
				sub.droppingGOP.Store(0)
			}
		}

		// Per-subscriber Slow-Consumer Isolation (skipped for inter-relay trunks unless hard full).
		if isDroppable && !sub.isTrunk {
			droppingGOP := uint16(sub.droppingGOP.Load())
			if droppingGOP == gopID && gopID != 0 {
				sub.droppedCount.Add(1)
				continue
			}
			if len(sub.sendCh) >= sfuCongestionThreshold {
				sub.droppingGOP.Store(uint32(gopID))
				sub.droppedCount.Add(1)
				continue
			}
		}

		select {
		case sub.sendCh <- ownedFrame:
		default:
			sub.droppedCount.Add(1)
			if gopID != 0 && !sub.isTrunk {
				sub.droppingGOP.Store(uint32(gopID))
			}
		}
	}
}

func (r *liveSFURoom) handleViewerNACK(sub *sfuSubscriber, body []byte) {
	if len(body) < 1 || !sub.authorized.Load() {
		return
	}
	count := int(body[0])
	if count <= 0 || count > 32 || len(body) < 1+count*4 {
		return
	}

	var missingFromEdge []uint32
	r.mu.RLock()
	for i := range count {
		seq := binary.BigEndian.Uint32(body[1+i*4 : 1+(i+1)*4])
		slot := r.retransmitRing[seq%sfuRetransmitRingSize]
		if slot.valid && slot.seq == seq {
			select {
			case sub.sendCh <- slot.frame:
			default:
			}
		} else {
			missingFromEdge = append(missingFromEdge, seq)
		}
	}
	isCascaded := r.isCascaded
	r.mu.RUnlock()

	if len(missingFromEdge) > 0 {
		if isCascaded {
			// Upstream connection is another SFU trunk expecting subscriber-format SFUOpNACK.
			fwd := make([]byte, 2+len(missingFromEdge)*4)
			fwd[0] = SFUOpNACK
			fwd[1] = uint8(len(missingFromEdge))
			for i, seq := range missingFromEdge {
				binary.BigEndian.PutUint32(fwd[2+i*4:2+(i+1)*4], seq)
			}
			r.enqueueToPublisher(fwd)
		} else {
			fwd := make([]byte, 1+4+1+len(missingFromEdge)*4)
			fwd[0] = SFUOpNACK
			binary.BigEndian.PutUint32(fwd[1:5], sub.id)
			fwd[5] = uint8(len(missingFromEdge))
			for i, seq := range missingFromEdge {
				binary.BigEndian.PutUint32(fwd[6+i*4:6+(i+1)*4], seq)
			}
			r.enqueueToPublisher(fwd)
		}
	}
}

func (r *liveSFURoom) broadcastTelemetry() {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return
	}
	activeViewers := 0
	subs := make([]*sfuSubscriber, 0, len(r.subscribers))
	var totalDropped uint64
	for _, sub := range r.subscribers {
		if sub.authorized.Load() && !sub.isTrunk {
			activeViewers++
			subs = append(subs, sub)
			totalDropped += sub.droppedCount.Load()
		}
	}
	isCascaded := r.isCascaded
	currentGOP := r.currentGOPID
	relayed := r.relayedPackets.Load()
	r.mu.RUnlock()

	if !isCascaded {
		pubPayload, _ := json.Marshal(SFUTelemetryPayload{
			ActiveViewers:  activeViewers,
			SFUDropped:     totalDropped,
			CurrentGOPID:   currentGOP,
			RelayedPackets: relayed,
		})
		pubFrame := append([]byte{SFUOpTelemetry}, pubPayload...)
		r.enqueueToPublisher(pubFrame)
	}

	for _, sub := range subs {
		subPayload, _ := json.Marshal(SFUTelemetryPayload{
			ActiveViewers:  activeViewers,
			SFUDropped:     sub.droppedCount.Load(),
			CurrentGOPID:   currentGOP,
			RelayedPackets: relayed,
		})
		subFrame := append([]byte{SFUOpTelemetry}, subPayload...)
		select {
		case sub.sendCh <- subFrame:
		default:
		}
	}
}

func (s *server) handleLiveSFU(c *comm.Comm, handshake handshakeResult) error {
	roomName := handshake.room
	sendAdmission := func(payload string) error {
		if handshake.fast {
			return c.Send([]byte(payload))
		}
		encrypted, err := crypt.Encrypt([]byte(payload), handshake.strongKeyForEncryption)
		if err != nil {
			return err
		}
		return c.Send(encrypted)
	}

	if s.admissionLimits == nil {
		s.admissionLimits = newAdmissionLimiter(s.sourceJoinLimit, s.roomJoinLimit, s.joinLimitWindow)
	}
	if !s.admissionLimits.allow(canonicalSource(c.Connection().RemoteAddr()), roomName) {
		_ = sendAdmission("rate limited")
		return ErrAdmissionLimited
	}
	if err := sendAdmission("ok"); err != nil {
		return err
	}

	if s.roomProtocol != nil {
		s.roomProtocol(RoomProtocolLiveSFU)
	}

	roleFrame, err := c.ReceiveWithDeadlineLimit(time.Now().Add(15*time.Second), 64*1024)
	if err != nil || len(roleFrame) < 1 {
		return fmt.Errorf("read live SFU role hello: %w", err)
	}

	switch roleFrame[0] {
	case SFUOpPubHello:
		var verifier []byte
		if len(roleFrame) >= 33 {
			verifier = roleFrame[1:33]
		}
		return s.serveLivePublisher(roomName, c, verifier)
	case SFUOpSubHello:
		return s.serveLiveSubscriber(roomName, c)
	case SFUOpTrunkHello:
		var incomingHop uint8
		if len(roleFrame) >= 2 {
			incomingHop = roleFrame[1]
		}
		return s.serveLiveTrunkSubscriber(roomName, c, incomingHop)
	default:
		return fmt.Errorf("unknown live SFU role opcode 0x%02x", roleFrame[0])
	}
}

func (s *server) serveLivePublisher(roomName string, c *comm.Comm, verifier []byte) error {
	room, err := s.liveHub.createPublisherRoom(roomName, c, verifier, false, 0)
	if err != nil {
		_ = c.Send([]byte{SFUOpAck, 0x01})
		return err
	}
	defer s.liveHub.removeRoom(roomName, room)

	if err := c.Send([]byte{SFUOpAck, 0x00}); err != nil {
		return err
	}
	log.Debugf("live SFU room %s publisher connected", roomName)

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-room.pubDone:
				return
			case <-s.stop.ctx.Done():
				room.shutdown()
				return
			case frame := <-room.pubWriteCh:
				if err := c.Send(frame); err != nil {
					room.shutdown()
					return
				}
			case <-ticker.C:
				room.broadcastTelemetry()
			}
		}
	}()

	for {
		frame, err := c.Receive()
		if err != nil || len(frame) == 0 {
			return err
		}
		switch frame[0] {
		case SFUOpMedia:
			room.fanOutMedia(frame)
		case SFUOpAuthRes:
			if len(frame) < 6 {
				continue
			}
			viewerID := binary.BigEndian.Uint32(frame[1:5])
			granted := frame[5] == 1
			payload := frame[6:]
			if granted {
				room.authorizeAndBurstGOP(viewerID, payload)
			} else {
				room.forwardAuthChallenge(viewerID, payload)
			}
		case SFUOpEOS:
			return nil
		}
	}
}

// getOrAttachCascadedRoom dials configured peer relays on demand when a subscriber
// requests a live room not hosted on this edge relay, establishing a single 1-to-N trunk.
func (s *server) getOrAttachCascadedRoom(roomName string, maxHop uint8) *liveSFURoom {
	if existing := s.liveHub.getRoom(roomName); existing != nil && !existing.isClosed() {
		return existing
	}
	if len(s.peerRelays) == 0 || maxHop >= sfuMaxCascadeHops {
		return nil
	}

	s.liveHub.cascadeLock.Lock()
	defer s.liveHub.cascadeLock.Unlock()

	if existing := s.liveHub.getRoom(roomName); existing != nil && !existing.isClosed() {
		return existing
	}

	for _, peerAddr := range s.peerRelays {
		dialCtx, cancel := context.WithTimeout(s.stop.ctx, 3*time.Second)
		trunkConn, _, _, _, err := ConnectToTCPServerControlContext(dialCtx, peerAddr, s.password, roomName, 3*time.Second)
		cancel()
		if err != nil {
			continue
		}

		if sendErr := trunkConn.Send([]byte{SFUOpTrunkHello, maxHop}); sendErr != nil {
			trunkConn.Close()
			continue
		}
		resp, recvErr := trunkConn.ReceiveWithDeadline(time.Now().Add(4 * time.Second))
		if recvErr != nil || len(resp) < 3 || resp[0] != SFUOpTrunkWelcome {
			trunkConn.Close()
			continue
		}

		upstreamHop := resp[1]
		var verifier []byte
		if resp[2] == 1 && len(resp) >= 35 {
			verifier = resp[3:35]
		}

		room, createErr := s.liveHub.createPublisherRoom(roomName, trunkConn, verifier, true, upstreamHop)
		if createErr != nil {
			trunkConn.Close()
			return s.liveHub.getRoom(roomName)
		}

		log.Infof("cascaded SFU trunk established for %s via peer relay %s (hop=%d)", roomName, peerAddr, upstreamHop)
		go s.runCascadedRoomUpstream(roomName, room, trunkConn)
		return room
	}
	return nil
}

func (s *server) runCascadedRoomUpstream(roomName string, room *liveSFURoom, trunkConn *comm.Comm) {
	defer s.liveHub.removeRoom(roomName, room)

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-room.pubDone:
				return
			case <-s.stop.ctx.Done():
				room.shutdown()
				return
			case frame := <-room.pubWriteCh:
				if err := trunkConn.Send(frame); err != nil {
					room.shutdown()
					return
				}
			case <-ticker.C:
				room.broadcastTelemetry()
			}
		}
	}()

	for {
		frame, err := trunkConn.Receive()
		if err != nil || len(frame) == 0 {
			return
		}
		switch frame[0] {
		case SFUOpMedia:
			room.fanOutMedia(frame)
		case SFUOpAuthRes:
			if len(frame) < 6 {
				continue
			}
			edgeViewerID := binary.BigEndian.Uint32(frame[1:5])
			granted := frame[5] == 1
			payload := frame[6:]
			if granted {
				room.authorizeAndBurstGOP(edgeViewerID, payload)
			} else {
				room.forwardAuthChallenge(edgeViewerID, payload)
			}
		case SFUOpEOS:
			return
		}
	}
}

func (s *server) serveLiveTrunkSubscriber(roomName string, c *comm.Comm, incomingHop uint8) error {
	if incomingHop >= sfuMaxCascadeHops {
		_ = c.Send([]byte{SFUOpAck, 0x02})
		return errors.New("cascade hop limit reached")
	}
	// Only serve rooms locally present (or 1 hop away when incomingHop == 0) to guarantee loop freedom.
	room := s.liveHub.getRoom(roomName)
	if (room == nil || room.isClosed()) && incomingHop == 0 {
		room = s.getOrAttachCascadedRoom(roomName, incomingHop+1)
	}
	if room == nil || room.isClosed() {
		_ = c.Send([]byte{SFUOpAck, 0x02})
		return errors.New("live SFU room not hosted on this node")
	}

	trunkSub, err := room.addSubscriber(c, true)
	if err != nil {
		_ = c.Send([]byte{SFUOpAck, 0x02})
		return err
	}
	defer room.removeSubscriber(trunkSub.id)

	room.mu.RLock()
	hop := room.cascadeHop + 1
	hasVerifier := room.hasResumeVerifier
	verifier := room.resumeVerifier
	room.mu.RUnlock()

	welcome := make([]byte, 3, 35)
	welcome[0] = SFUOpTrunkWelcome
	welcome[1] = hop
	if hasVerifier {
		welcome[2] = 1
		welcome = append(welcome, verifier[:]...)
	}
	if err := c.Send(welcome); err != nil {
		return err
	}

	// Trunk subscriber receives encrypted Config + GOP cache immediately (zero-knowledge).
	room.burstCachedStreamTo(trunkSub)

	go func() {
		for {
			select {
			case <-trunkSub.done:
				return
			case <-room.pubDone:
				for {
					select {
					case frame := <-trunkSub.sendCh:
						if err := c.Send(frame); err != nil {
							trunkSub.close()
							return
						}
					default:
						trunkSub.close()
						return
					}
				}
			case <-s.stop.ctx.Done():
				trunkSub.close()
				return
			case frame := <-trunkSub.sendCh:
				if err := c.Send(frame); err != nil {
					trunkSub.close()
					return
				}
			}
		}
	}()

	for {
		frame, err := c.Receive()
		if err != nil || len(frame) == 0 {
			return err
		}
		switch frame[0] {
		case SFUOpAuthReq:
			if len(frame) < 5 {
				continue
			}
			edgeViewerID := binary.BigEndian.Uint32(frame[1:5])
			payload := frame[5:]

			// Reuse synthetic ID when the same edgeViewerID sends PAKE Step 3 after Step 1!
			room.mu.Lock()
			var syntheticID uint32
			for id, route := range room.trunkRoutes {
				if route.trunkID == trunkSub.id && route.edgeViewerID == edgeViewerID {
					syntheticID = id
					break
				}
			}
			if syntheticID == 0 {
				syntheticID = room.allocIDLocked()
				room.trunkRoutes[syntheticID] = trunkViewerRoute{
					trunkID:      trunkSub.id,
					edgeViewerID: edgeViewerID,
				}
			}
			room.mu.Unlock()

			fwd := make([]byte, 5+len(payload))
			fwd[0] = SFUOpAuthReq
			binary.BigEndian.PutUint32(fwd[1:5], syntheticID)
			copy(fwd[5:], payload)
			if !room.enqueueToPublisher(fwd) {
				return errors.New("upstream publisher queue closed")
			}
		case SFUOpNACK:
			room.handleViewerNACK(trunkSub, frame[1:])
		}
	}
}

func (s *server) serveLiveSubscriber(roomName string, c *comm.Comm) error {
	room := s.getOrAttachCascadedRoom(roomName, 0)
	if room == nil || room.isClosed() {
		_ = c.Send([]byte{SFUOpAck, 0x02})
		return errors.New("live SFU room not found")
	}

	sub, err := room.addSubscriber(c, false)
	if err != nil {
		_ = c.Send([]byte{SFUOpAck, 0x02})
		return err
	}
	defer room.removeSubscriber(sub.id)

	var welcome [5]byte
	welcome[0] = SFUOpSubWelcome
	binary.BigEndian.PutUint32(welcome[1:5], sub.id)
	if err := c.Send(welcome[:]); err != nil {
		return err
	}

	go func() {
		for {
			select {
			case <-sub.done:
				return
			case <-room.pubDone:
				for {
					select {
					case frame := <-sub.sendCh:
						if err := c.Send(frame); err != nil {
							sub.close()
							return
						}
					default:
						sub.close()
						return
					}
				}
			case <-s.stop.ctx.Done():
				sub.close()
				return
			case frame := <-sub.sendCh:
				if err := c.Send(frame); err != nil {
					sub.close()
					return
				}
			}
		}
	}()

	for {
		frame, err := c.Receive()
		if err != nil || len(frame) == 0 {
			return err
		}
		switch frame[0] {
		case SFUOpAuthReq:
			fwd := make([]byte, 1+4+len(frame[1:]))
			fwd[0] = SFUOpAuthReq
			binary.BigEndian.PutUint32(fwd[1:5], sub.id)
			copy(fwd[5:], frame[1:])
			if !room.enqueueToPublisher(fwd) {
				return errors.New("publisher control queue unavailable")
			}
		case SFUOpResume:
			if !room.verifyAndResumeSubscriber(sub, frame[1:]) {
				_ = sub.enqueueControl([]byte{SFUOpAck, 0x03})
				return errors.New("invalid live resume token")
			}
		case SFUOpPeerAdvertise:
			if !sub.authorized.Load() {
				continue
			}
			var info SFUPeerNodeInfo
			if json.Unmarshal(frame[1:], &info) == nil && info.NodeID != "" {
				sub.peerMu.Lock()
				sub.peerInfo = &info
				sub.peerMu.Unlock()
				room.broadcastPeerDirectory()
			}
		case SFUOpNACK:
			room.handleViewerNACK(sub, frame[1:])
		case SFUOpSubMode:
			if len(frame) >= 2 {
				sub.pausedMedia.Store(frame[1] == 0x00)
			}
		}
	}
}
