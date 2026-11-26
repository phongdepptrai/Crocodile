package livestream

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/schollz/croc/v11/src/codephrase"
	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/crypt"
	"github.com/schollz/croc/v11/src/pakekey"
	"github.com/schollz/croc/v11/src/tcp"
)

// TransportPolicy selects how a viewer receives encrypted live media packets.
type TransportPolicy string

const (
	TransportHybrid    TransportPolicy = "auto"      // Automatic LAN Multicast + Opportunistic P2P + Multi-Relay SFU
	TransportMulticast TransportPolicy = "multicast" // Force LAN UDP Multicast data plane
	TransportSFU       TransportPolicy = "sfu"       // Relay SFU + Opportunistic P2P data plane (skip UDP multicast)
)

// LiveAuthMessage is exchanged inside SFUOpAuthReq / SFUOpAuthRes to perform
// 2-round mutual SPAKE2 key agreement without exposing secrets to the relay.
type LiveAuthMessage struct {
	Step     int    `json:"step"`
	Curve    string `json:"curve,omitempty"`
	PakeA    []byte `json:"pakeA,omitempty"`
	PakeB    []byte `json:"pakeB,omitempty"`
	Salt     []byte `json:"salt,omitempty"`
	ConfirmA []byte `json:"confirmA,omitempty"`
	ConfirmB []byte `json:"confirmB,omitempty"`
	Welcome  []byte `json:"welcome,omitempty"`
	Error    string `json:"error,omitempty"`
}

// StreamWelcome contains the E2EE session parameters delivered inside Step 4
// encrypted under the mutually confirmed PAKE channel key.
type StreamWelcome struct {
	StreamKey     []byte   `json:"streamKey"`
	NonceSalt     []byte   `json:"nonceSalt"`
	ResumeToken   []byte   `json:"resumeToken,omitempty"`
	StreamID      uint16   `json:"streamId"`
	MimeType      string   `json:"mimeType"`
	Title         string   `json:"title"`
	FECGroupSize  uint8    `json:"fecGroupSize"`
	MulticastAddr string   `json:"multicastAddr,omitempty"`
	BackupRelays  []string `json:"backupRelays,omitempty"`
}

// BroadcasterConfig configures a 1-to-N live video broadcast session across one or more relays.
type BroadcasterConfig struct {
	Code           string
	RelayAddress   string
	RelayAddresses []string
	RelayPassword  string
	Curve          string
	MimeType       string
	Title          string
	FECGroupSize   uint8
	MulticastAddr  string // Empty disables LAN UDP Multicast transmission
	OnTelemetry    func(BroadcasterStats)
}

// BroadcasterStats summarizes live sender and multi-relay SFU metrics.
type BroadcasterStats struct {
	ActiveRelays   int    `json:"activeRelays"`
	ActiveViewers  int    `json:"activeViewers"`
	PacketsSent    uint64 `json:"packetsSent"`
	BytesSent      uint64 `json:"bytesSent"`
	CurrentGOPID   uint16 `json:"currentGopId"`
	SFUDropped     uint64 `json:"sfuDropped"`
	MulticastReady bool   `json:"multicastReady"`
}

type pendingViewerPAKE struct {
	encryptionKey    []byte
	expectedConfirmA []byte
	createdAt        time.Time
}

type pendingAuthKey struct {
	relayIdx int
	viewerID uint32
}

type broadcasterRelayLink struct {
	index   int
	address string
	conn    *comm.Comm
	writeMu sync.Mutex
	viewers atomic.Int32
	dropped atomic.Uint64
	alive   atomic.Bool
}

func (l *broadcasterRelayLink) sendFrame(frame []byte) error {
	if !l.alive.Load() {
		return netErrClosed
	}
	l.writeMu.Lock()
	err := l.conn.Send(frame)
	l.writeMu.Unlock()
	if err != nil {
		l.alive.Store(false)
		l.conn.Close()
	}
	return err
}

var netErrClosed = errors.New("relay link closed")

// Broadcaster encrypts media frames once and distributes them 1-to-N via
// LAN UDP Multicast and one or more Zero-Knowledge Relay SFU servers.
type Broadcaster struct {
	cfg        BroadcasterConfig
	components codephrase.Components
	welcome    StreamWelcome
	cipher     *StreamCipher
	packetizer *Packetizer
	mcast      *MulticastSender

	linksMu sync.RWMutex
	links   []*broadcasterRelayLink

	packetizeMu sync.Mutex
	authMu      sync.Mutex
	pending     map[pendingAuthKey]pendingViewerPAKE
	retransMu   sync.RWMutex
	retrans     [256]struct {
		seq  uint32
		wire []byte
	}

	packetsSent atomic.Uint64
	bytesSent   atomic.Uint64
	currentGOP  atomic.Uint32
	closed      atomic.Bool
}

func normalizeRelayList(primary string, extra []string) []string {
	var out []string
	add := func(raw string) {
		for part := range strings.SplitSeq(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" && !slices.Contains(out, trimmed) {
				out = append(out, trimmed)
			}
		}
	}
	add(primary)
	for _, item := range extra {
		add(item)
	}
	return out
}

// StartBroadcaster connects to all configured SFU relays concurrently, opens optional
// LAN UDP Multicast, and serves PAKE viewer authorizations across every relay.
func StartBroadcaster(ctx context.Context, cfg BroadcasterConfig) (*Broadcaster, error) {
	components, err := codephrase.Parse(cfg.Code)
	if err != nil {
		return nil, fmt.Errorf("parse stream code: %w", err)
	}
	relays := normalizeRelayList(cfg.RelayAddress, cfg.RelayAddresses)
	if len(relays) == 0 {
		return nil, errors.New("at least one relay address is required")
	}
	if cfg.Curve == "" {
		cfg.Curve = "p256"
	}
	if cfg.FECGroupSize == 0 {
		cfg.FECGroupSize = DefaultFECGroupSize
	}
	if cfg.MimeType == "" {
		cfg.MimeType = MimeCrocMJPEG
	}
	if cfg.Title == "" {
		cfg.Title = "Crocodile Live Stream"
	}

	key, salt, streamID, err := GenerateStreamCredentials()
	if err != nil {
		return nil, err
	}
	resumeToken := make([]byte, 32)
	if _, err := rand.Read(resumeToken); err != nil {
		return nil, fmt.Errorf("generate resume token: %w", err)
	}
	verifier := sha256.Sum256(resumeToken)

	streamCipher, err := NewStreamCipher(key, salt)
	if err != nil {
		return nil, err
	}

	var mcast *MulticastSender
	activeMcastAddr := ""
	if cfg.MulticastAddr != "" {
		if sender, mErr := NewMulticastSender(cfg.MulticastAddr); mErr == nil {
			mcast = sender
			activeMcastAddr = cfg.MulticastAddr
		}
	}

	sfuRoom := tcp.LiveSFURoomPrefix + components.RoomName
	pubHello := make([]byte, 33)
	pubHello[0] = tcp.SFUOpPubHello
	copy(pubHello[1:], verifier[:])

	var links []*broadcasterRelayLink
	var lastErr error
	for idx, addr := range relays {
		sfuConn, _, _, _, dialErr := tcp.ConnectToTCPServerControlContext(
			ctx,
			addr,
			cfg.RelayPassword,
			sfuRoom,
			10*time.Second,
		)
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		if sendErr := sfuConn.Send(pubHello); sendErr != nil {
			sfuConn.Close()
			lastErr = sendErr
			continue
		}
		ack, recvErr := sfuConn.ReceiveWithDeadline(time.Now().Add(8 * time.Second))
		if recvErr != nil || len(ack) < 2 || ack[0] != tcp.SFUOpAck || ack[1] != 0x00 {
			sfuConn.Close()
			lastErr = errors.New("relay rejected live publisher")
			continue
		}
		link := &broadcasterRelayLink{
			index:   idx,
			address: addr,
			conn:    sfuConn,
		}
		link.alive.Store(true)
		links = append(links, link)
	}

	if len(links) == 0 {
		if mcast != nil {
			_ = mcast.Close()
		}
		return nil, fmt.Errorf("connect live SFU relays (%v): %w", relays, lastErr)
	}

	activeRelayAddrs := make([]string, len(links))
	for i, l := range links {
		activeRelayAddrs[i] = l.address
	}

	b := &Broadcaster{
		cfg:        cfg,
		components: components,
		welcome: StreamWelcome{
			StreamKey:     key,
			NonceSalt:     salt,
			ResumeToken:   resumeToken,
			StreamID:      streamID,
			MimeType:      cfg.MimeType,
			Title:         cfg.Title,
			FECGroupSize:  cfg.FECGroupSize,
			MulticastAddr: activeMcastAddr,
			BackupRelays:  activeRelayAddrs,
		},
		cipher:     streamCipher,
		packetizer: NewPacketizer(streamCipher, streamID, cfg.FECGroupSize),
		mcast:      mcast,
		links:      links,
		pending:    make(map[pendingAuthKey]pendingViewerPAKE),
	}

	for _, link := range links {
		go b.readRelayControlLoop(ctx, link)
	}
	return b, nil
}

// BroadcastFrame encrypts and FEC-encodes a frame once, then pushes it across
// LAN UDP Multicast and all active SFU relays. Surviving relays continue if one fails.
func (b *Broadcaster) BroadcastFrame(data []byte, flags uint8, timestampMS uint32) error {
	if b.closed.Load() {
		return errors.New("broadcaster closed")
	}
	b.packetizeMu.Lock()
	packets, err := b.packetizer.PacketizeFrame(data, flags, timestampMS)
	b.packetizeMu.Unlock()
	if err != nil {
		return err
	}

	b.retransMu.Lock()
	for _, wire := range packets {
		if hdr, decErr := DecodeHeader(wire); decErr == nil && !hdr.IsFEC() {
			b.currentGOP.Store(uint32(hdr.GOPID))
			b.retrans[hdr.SeqNum%uint32(len(b.retrans))] = struct {
				seq  uint32
				wire []byte
			}{seq: hdr.SeqNum, wire: wire}
		}
	}
	b.retransMu.Unlock()

	if b.mcast != nil {
		_ = b.mcast.SendBurst(packets, 400*time.Microsecond)
	}

	b.linksMu.RLock()
	links := append([]*broadcasterRelayLink(nil), b.links...)
	b.linksMu.RUnlock()

	for _, wire := range packets {
		sfuFrame := make([]byte, 1+len(wire))
		sfuFrame[0] = tcp.SFUOpMedia
		copy(sfuFrame[1:], wire)

		delivered := 0
		for _, link := range links {
			if !link.alive.Load() {
				continue
			}
			if link.sendFrame(sfuFrame) == nil {
				delivered++
			}
		}
		if delivered == 0 && b.mcast == nil {
			return netErrClosed
		}
		b.packetsSent.Add(1)
		b.bytesSent.Add(uint64(len(wire)))
	}
	return nil
}

// Stats aggregates viewer counts and packet metrics across all active relays.
func (b *Broadcaster) Stats() BroadcasterStats {
	b.linksMu.RLock()
	links := append([]*broadcasterRelayLink(nil), b.links...)
	b.linksMu.RUnlock()

	activeRelays := 0
	totalViewers := 0
	var totalDropped uint64
	for _, l := range links {
		if l.alive.Load() {
			activeRelays++
			totalViewers += int(l.viewers.Load())
			totalDropped += l.dropped.Load()
		}
	}
	return BroadcasterStats{
		ActiveRelays:   activeRelays,
		ActiveViewers:  totalViewers,
		PacketsSent:    b.packetsSent.Load(),
		BytesSent:      b.bytesSent.Load(),
		CurrentGOPID:   uint16(b.currentGOP.Load()),
		SFUDropped:     totalDropped,
		MulticastReady: b.mcast != nil,
	}
}

// Close sends EOS to all relays and multicast listeners and releases sockets.
func (b *Broadcaster) Close() error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	b.packetizeMu.Lock()
	eosPackets, err := b.packetizer.PacketizeFrame(nil, FlagEOS, 0)
	b.packetizeMu.Unlock()

	if err == nil && b.mcast != nil {
		_ = b.mcast.SendBurst(eosPackets, 0)
	}

	b.linksMu.RLock()
	links := append([]*broadcasterRelayLink(nil), b.links...)
	b.linksMu.RUnlock()

	for _, link := range links {
		if link.alive.Load() {
			for _, wire := range eosPackets {
				_ = link.sendFrame(append([]byte{tcp.SFUOpMedia}, wire...))
			}
			_ = link.sendFrame([]byte{tcp.SFUOpEOS})
		}
		link.alive.Store(false)
		link.conn.Close()
	}
	if b.mcast != nil {
		_ = b.mcast.Close()
	}
	return nil
}

func (b *Broadcaster) readRelayControlLoop(ctx context.Context, link *broadcasterRelayLink) {
	stopClose := context.AfterFunc(ctx, func() { _ = b.Close() })
	defer stopClose()
	defer func() {
		link.alive.Store(false)
		link.conn.Close()
	}()

	for !b.closed.Load() && link.alive.Load() {
		frame, err := link.conn.Receive()
		if err != nil || len(frame) == 0 {
			return
		}
		switch frame[0] {
		case tcp.SFUOpAuthReq:
			if len(frame) < 6 {
				continue
			}
			viewerID := binary.BigEndian.Uint32(frame[1:5])
			b.handleViewerAuthReq(link, viewerID, frame[5:])
		case tcp.SFUOpNACK:
			if len(frame) < 7 {
				continue
			}
			count := int(frame[5])
			if len(frame) < 6+count*4 {
				continue
			}
			for i := range count {
				seq := binary.BigEndian.Uint32(frame[6+i*4 : 6+(i+1)*4])
				b.retransmitSeq(link, seq)
			}
		case tcp.SFUOpTelemetry:
			var tel tcp.SFUTelemetryPayload
			if json.Unmarshal(frame[1:], &tel) == nil {
				link.viewers.Store(int32(tel.ActiveViewers))
				link.dropped.Store(tel.SFUDropped)
				if b.cfg.OnTelemetry != nil {
					b.cfg.OnTelemetry(b.Stats())
				}
			}
		}
	}
}

func (b *Broadcaster) retransmitSeq(link *broadcasterRelayLink, seq uint32) {
	b.retransMu.RLock()
	slot := b.retrans[seq%uint32(len(b.retrans))]
	b.retransMu.RUnlock()
	if slot.seq != seq || len(slot.wire) == 0 {
		return
	}
	_ = link.sendFrame(append([]byte{tcp.SFUOpMedia}, slot.wire...))
}

func (b *Broadcaster) handleViewerAuthReq(link *broadcasterRelayLink, viewerID uint32, rawJSON []byte) {
	var req LiveAuthMessage
	if err := json.Unmarshal(rawJSON, &req); err != nil {
		return
	}

	sendAuthRes := func(granted bool, resp LiveAuthMessage) {
		body, err := json.Marshal(resp)
		if err != nil {
			return
		}
		out := make([]byte, 6+len(body))
		out[0] = tcp.SFUOpAuthRes
		binary.BigEndian.PutUint32(out[1:5], viewerID)
		if granted {
			out[5] = 1
		}
		copy(out[6:], body)
		_ = link.sendFrame(out)
	}

	authKey := pendingAuthKey{relayIdx: link.index, viewerID: viewerID}
	switch req.Step {
	case 1:
		curve := req.Curve
		if curve == "" {
			curve = b.cfg.Curve
		}
		responder, err := pakekey.Init(
			[]byte(b.components.PAKEPassphrase),
			1,
			curve,
			pakekey.PurposeLive,
			b.components.RoomName,
		)
		if err != nil {
			sendAuthRes(false, LiveAuthMessage{Step: 2, Error: "unsupported PAKE curve"})
			return
		}
		if err := responder.Update(req.PakeA); err != nil {
			sendAuthRes(false, LiveAuthMessage{Step: 2, Error: "invalid PAKE point"})
			return
		}
		sharedKey, err := responder.SessionKey()
		if err != nil {
			sendAuthRes(false, LiveAuthMessage{Step: 2, Error: "PAKE key failure"})
			return
		}
		salt := make([]byte, pakekey.SaltSize)
		if _, err := rand.Read(salt); err != nil {
			return
		}
		responderBytes := responder.Bytes()
		derived, err := pakekey.Derive(sharedKey, pakekey.Context{
			Purpose:   pakekey.PurposeLive,
			Room:      b.components.RoomName,
			Curve:     curve,
			Initiator: req.PakeA,
			Responder: responderBytes,
			Salt:      salt,
		})
		if err != nil {
			return
		}

		b.authMu.Lock()
		now := time.Now()
		for k, st := range b.pending {
			if now.Sub(st.createdAt) > 30*time.Second {
				delete(b.pending, k)
			}
		}
		b.pending[authKey] = pendingViewerPAKE{
			encryptionKey:    derived.EncryptionKey,
			expectedConfirmA: derived.ConfirmationA,
			createdAt:        now,
		}
		b.authMu.Unlock()

		sendAuthRes(false, LiveAuthMessage{
			Step:     2,
			Curve:    curve,
			PakeB:    responderBytes,
			Salt:     salt,
			ConfirmB: derived.ConfirmationB,
		})

	case 3:
		b.authMu.Lock()
		state, exists := b.pending[authKey]
		delete(b.pending, authKey)
		b.authMu.Unlock()
		if !exists || !pakekey.Confirm(state.expectedConfirmA, req.ConfirmA) {
			sendAuthRes(false, LiveAuthMessage{Step: 4, Error: "incorrect stream codephrase"})
			return
		}
		welcomePlain, err := json.Marshal(b.welcome)
		if err != nil {
			return
		}
		welcomeEnc, err := crypt.Encrypt(welcomePlain, state.encryptionKey)
		if err != nil {
			return
		}
		sendAuthRes(true, LiveAuthMessage{
			Step:    4,
			Welcome: welcomeEnc,
		})
	}
}

// ViewerConfig configures a 1-to-N live stream receiver with multi-relay failover
// and opportunistic P2P receiver-as-sender capability.
type ViewerConfig struct {
	Code              string
	RelayAddress      string
	RelayAddresses    []string
	RelayPassword     string
	Curve             string
	Transport         TransportPolicy
	JitterTarget      time.Duration
	Impairment        ImpairmentConfig
	DisablePeerAssist bool   // When false (default), this viewer also serves nearby peers
	PreferP2P         bool   // Eagerly offload media to any loop-free peer sender in the room
	PeerBindAddr      string // Bind address for embedded P2P edge SFU (default 0.0.0.0:0)
	MaxPeerChildren   int    // Maximum downstream peers served by this viewer (default 4)
	OnWelcome         func(StreamWelcome, string)
	OnFrame           func(FrameUnit) error
	OnStats           func(ReceiverStats, string)
}

type measuredEndpoint struct {
	address string
	rtt     time.Duration
}

func sortEndpointsByLatency(ctx context.Context, candidates []string) []measuredEndpoint {
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) == 1 {
		rtt, err := tcp.MeasureServerLatencyContext(ctx, candidates[0], 400*time.Millisecond)
		if err != nil {
			rtt = 10 * time.Millisecond
		}
		return []measuredEndpoint{{address: candidates[0], rtt: rtt}}
	}

	type result struct {
		ep  measuredEndpoint
		ok  bool
		idx int
	}
	ch := make(chan result, len(candidates))
	for i, addr := range candidates {
		go func(idx int, a string) {
			rtt, err := tcp.MeasureServerLatencyContext(ctx, a, 600*time.Millisecond)
			ch <- result{ep: measuredEndpoint{address: a, rtt: rtt}, ok: err == nil, idx: idx}
		}(i, addr)
	}

	var reachable []measuredEndpoint
	var unreachable []measuredEndpoint
	for range candidates {
		res := <-ch
		if res.ok {
			reachable = append(reachable, res.ep)
		} else {
			unreachable = append(unreachable, measuredEndpoint{address: candidates[res.idx], rtt: 10 * time.Second})
		}
	}
	slices.SortFunc(reachable, func(a, b measuredEndpoint) int {
		return cmp.Compare(a.rtt, b.rtt)
	})
	return append(reachable, unreachable...)
}

// RunViewer authenticates via PAKE on the lowest-latency relay, starts an embedded
// P2P re-stream listener (unless disabled), opportunistically switches to closer
// receiver-senders, and performs hitless 1-RTT failover if a relay or peer drops.
func RunViewer(ctx context.Context, cfg ViewerConfig) error {
	components, err := codephrase.Parse(cfg.Code)
	if err != nil {
		return fmt.Errorf("parse stream code: %w", err)
	}
	relays := normalizeRelayList(cfg.RelayAddress, cfg.RelayAddresses)
	if len(relays) == 0 {
		return errors.New("at least one relay address is required")
	}
	if cfg.Curve == "" {
		cfg.Curve = "p256"
	}
	if cfg.Transport == "" {
		cfg.Transport = TransportHybrid
	}
	if cfg.JitterTarget <= 0 {
		cfg.JitterTarget = 180 * time.Millisecond
	}

	sfuRoom := tcp.LiveSFURoomPrefix + components.RoomName
	rankedRelays := sortEndpointsByLatency(ctx, relays)

	var primaryConn *comm.Comm
	var activeRelayAddr string
	var activeRelayRTT time.Duration
	var welcome StreamWelcome
	var lastConnectErr error

	for _, candidate := range rankedRelays {
		conn, _, _, _, dialErr := tcp.ConnectToTCPServerControlContext(
			ctx,
			candidate.address,
			cfg.RelayPassword,
			sfuRoom,
			10*time.Second,
		)
		if dialErr != nil {
			lastConnectErr = dialErr
			continue
		}
		if sendErr := conn.Send([]byte{tcp.SFUOpSubHello}); sendErr != nil {
			conn.Close()
			lastConnectErr = sendErr
			continue
		}
		subWelcome, recvErr := conn.ReceiveWithDeadline(time.Now().Add(8 * time.Second))
		if recvErr != nil || len(subWelcome) < 1 || subWelcome[0] != tcp.SFUOpSubWelcome {
			conn.Close()
			lastConnectErr = errors.New("no active live stream found on relay")
			continue
		}
		w, pakeErr := performViewerPAKE(conn, components, cfg.Curve)
		if pakeErr != nil {
			conn.Close()
			return pakeErr // Authentication failure (wrong password) is fatal immediately.
		}
		primaryConn = conn
		activeRelayAddr = candidate.address
		activeRelayRTT = candidate.rtt
		welcome = w
		break
	}

	if primaryConn == nil {
		return fmt.Errorf("connect live stream across %v: %w", relays, lastConnectErr)
	}

	// Merge broadcaster-advertised backup relays for hitless failover!
	knownRelays := normalizeRelayList(activeRelayAddr, append(relays, welcome.BackupRelays...))

	streamCipher, err := NewStreamCipher(welcome.StreamKey, welcome.NonceSalt)
	if err != nil {
		primaryConn.Close()
		return err
	}
	jitter := NewJitterBuffer(streamCipher, cfg.JitterTarget)

	var connMu sync.Mutex
	currentRelayConn := primaryConn
	var currentPeerConn *comm.Comm
	defer func() {
		connMu.Lock()
		if currentRelayConn != nil {
			currentRelayConn.Close()
		}
		if currentPeerConn != nil {
			currentPeerConn.Close()
		}
		connMu.Unlock()
	}()

	sendToActiveMediaSource := func(pkt []byte) {
		connMu.Lock()
		target := currentRelayConn
		if currentPeerConn != nil {
			target = currentPeerConn
		}
		connMu.Unlock()
		if target != nil {
			_ = target.Send(pkt)
		}
	}

	sendToRelayControl := func(pkt []byte) {
		connMu.Lock()
		target := currentRelayConn
		connMu.Unlock()
		if target != nil {
			_ = target.Send(pkt)
		}
	}

	// Start embedded Receiver-as-Sender P2P SFU node when enabled.
	var peerNode *PeerRelayNode
	var peerAdvertiseFn func()
	if !cfg.DisablePeerAssist {
		node, pErr := StartPeerRelayNode(
			ctx,
			cfg.PeerBindAddr,
			cfg.RelayPassword,
			cfg.Code,
			cfg.Curve,
			welcome,
			cfg.MaxPeerChildren,
			func() {
				if peerAdvertiseFn != nil {
					peerAdvertiseFn()
				}
			},
		)
		if pErr == nil {
			peerNode = node
			defer peerNode.Close()
			peerAdvertiseFn = func() {
				raw, mErr := json.Marshal(peerNode.Info())
				if mErr == nil {
					sendToRelayControl(append([]byte{tcp.SFUOpPeerAdvertise}, raw...))
				}
			}
			peerAdvertiseFn()
		}
	}

	// Deduplicating ring before forwarding verified raw packets to downstream P2P peers.
	var fwdMu sync.Mutex
	fwdSeen := make(map[uint64]struct{}, 512)
	var fwdOrder []uint64
	forwardToDownstreamPeers := func(rawWire []byte) {
		if peerNode == nil || len(rawWire) < HeaderSize {
			return
		}
		hdr, decErr := DecodeHeader(rawWire)
		if decErr != nil {
			return
		}
		key := (uint64(hdr.Flags&FlagFEC) << 40) | (uint64(hdr.FECIndex) << 32) | uint64(hdr.SeqNum)
		fwdMu.Lock()
		if _, dup := fwdSeen[key]; dup {
			fwdMu.Unlock()
			return
		}
		if len(fwdOrder) >= 512 {
			delete(fwdSeen, fwdOrder[0])
			fwdOrder = fwdOrder[1:]
		}
		fwdSeen[key] = struct{}{}
		fwdOrder = append(fwdOrder, key)
		fwdMu.Unlock()

		peerNode.ForwardWirePacket(rawWire)
	}

	sendNACKs := func(seqs []uint32) {
		if len(seqs) == 0 {
			return
		}
		if len(seqs) > 16 {
			seqs = seqs[:16]
		}
		pkt := make([]byte, 2+len(seqs)*4)
		pkt[0] = tcp.SFUOpNACK
		pkt[1] = uint8(len(seqs))
		for i, seq := range seqs {
			binary.BigEndian.PutUint32(pkt[2+i*4:2+(i+1)*4], seq)
		}
		sendToActiveMediaSource(pkt)
	}

	setRelayMediaActive := func(active bool) {
		mode := uint8(0x00)
		if active {
			mode = 0x01
		}
		sendToRelayControl([]byte{tcp.SFUOpSubMode, mode})
	}

	var frameMu sync.Mutex
	eosCh := make(chan struct{})
	var eosOnce sync.Once
	deliverFrames := func(units []FrameUnit) error {
		frameMu.Lock()
		defer frameMu.Unlock()
		for _, u := range units {
			if u.Flags&FlagEOS != 0 {
				eosOnce.Do(func() { close(eosCh) })
				return nil
			}
			if cfg.OnFrame != nil {
				if err := cfg.OnFrame(u); err != nil {
					return err
				}
			}
		}
		return nil
	}

	var activePath atomic.Value
	activePath.Store("relay-sfu (" + activeRelayAddr + ")")
	var failovers atomic.Uint64
	var lastMcastUnixNano atomic.Int64
	var mcastActive atomic.Bool
	var p2pActive atomic.Bool
	var swarmPeersMu sync.RWMutex
	var swarmPeers []tcp.SFUPeerNodeInfo

	ingestRawWire := func(rawWire []byte) {
		if ShouldDropImpaired(cfg.Impairment) {
			return
		}
		process := func(pkt []byte) {
			forwardToDownstreamPeers(pkt)
			now := time.Now()
			units, nacks := jitter.Ingest(pkt, now)
			sendNACKs(nacks)
			if len(units) > 0 {
				_ = deliverFrames(units)
			}
		}
		if delay := SampleJitterDelay(cfg.Impairment); delay > 0 {
			pktCopy := append([]byte(nil), rawWire...)
			time.AfterFunc(delay, func() {
				if ctx.Err() == nil {
					process(pktCopy)
				}
			})
		} else {
			process(rawWire)
		}
	}

	// Start LAN UDP Multicast listener when allowed and advertised by the broadcaster.
	if cfg.Transport != TransportSFU && welcome.MulticastAddr != "" {
		if mcastRx, mErr := NewMulticastReceiver(ctx, welcome.MulticastAddr, welcome.StreamID, ImpairmentConfig{}); mErr == nil {
			defer mcastRx.Close()
			if cfg.Transport == TransportMulticast {
				mcastActive.Store(true)
				activePath.Store("lan-multicast")
				setRelayMediaActive(false)
			}
			go func() {
				_ = mcastRx.Run(ctx, func(rawWire []byte) {
					lastMcastUnixNano.Store(time.Now().UnixNano())
					if cfg.Transport == TransportHybrid && !mcastActive.Swap(true) {
						activePath.Store("lan-multicast")
						setRelayMediaActive(false)
					}
					ingestRawWire(rawWire)
				})
			}()
		} else if cfg.Transport == TransportMulticast {
			return fmt.Errorf("start multicast receiver: %w", mErr)
		}
	}

	// Opportunistic P2P Receiver-as-Sender Switcher ("nếu tiện"):
	// Offloads stream reception to a closer/faster loop-free peer in the room.
	var tryOpportunisticP2P sync.Mutex
	attemptP2POffload := func(candidates []tcp.SFUPeerNodeInfo) {
		if mcastActive.Load() || p2pActive.Load() || len(welcome.ResumeToken) != 32 {
			return
		}
		if !tryOpportunisticP2P.TryLock() {
			return
		}
		defer tryOpportunisticP2P.Unlock()

		myNodeID := ""
		if peerNode != nil {
			myNodeID = peerNode.NodeID()
		}

		for _, cand := range candidates {
			if cand.NodeID == "" || cand.NodeID == myNodeID || cand.Load >= cand.MaxLoad {
				continue
			}
			// Loop-free DAG invariant: only attach to peers within bounded tree depth.
			if cand.HopDepth < 1 || cand.HopDepth > 2 {
				continue
			}
			for _, ep := range cand.Endpoints {
				peerRTT, rttErr := tcp.MeasureServerLatencyContext(ctx, ep, 350*time.Millisecond)
				if rttErr != nil {
					continue
				}
				convenient := cfg.PreferP2P || (peerRTT+5*time.Millisecond < activeRelayRTT)
				if !convenient {
					continue
				}

				pConn, resErr := dialAndResumeLiveSFU(ctx, ep, cfg.RelayPassword, sfuRoom, welcome.ResumeToken)
				if resErr != nil {
					continue
				}

				connMu.Lock()
				currentPeerConn = pConn
				connMu.Unlock()
				p2pActive.Store(true)
				if peerNode != nil {
					peerNode.SetHopDepth(cand.HopDepth + 1)
					peerAdvertiseFn()
				}
				setRelayMediaActive(false)
				newP2PPath := fmt.Sprintf("p2p-peer (%s, hop=%d)", ep, cand.HopDepth+1)
				activePath.Store(newP2PPath)
				if cfg.OnStats != nil {
					cfg.OnStats(jitter.Stats(), newP2PPath)
				}

				// Read media from the P2P Receiver-Sender; fall back to Relay automatically if peer leaves.
				go func(c *comm.Comm, peerEndpoint string) {
					defer func() {
						c.Close()
						connMu.Lock()
						if currentPeerConn == c {
							currentPeerConn = nil
						}
						connMu.Unlock()
						p2pActive.Store(false)
						if peerNode != nil {
							peerNode.SetHopDepth(1)
							peerAdvertiseFn()
						}
						if ctx.Err() == nil && !mcastActive.Load() {
							activePath.Store("relay-sfu (" + activeRelayAddr + ")")
							setRelayMediaActive(true)
						}
					}()
					for ctx.Err() == nil {
						frame, rErr := c.Receive()
						if rErr != nil || len(frame) == 0 {
							return
						}
						if frame[0] == tcp.SFUOpMedia {
							ingestRawWire(frame[1:])
						} else if frame[0] == tcp.SFUOpEOS {
							eosOnce.Do(func() { close(eosCh) })
							return
						}
					}
				}(pConn, ep)
				return
			}
		}
	}

	if cfg.OnWelcome != nil {
		cfg.OnWelcome(welcome, activePath.Load().(string))
	}

	playoutDone := make(chan struct{})
	defer close(playoutDone)
	go func() {
		playoutTicker := time.NewTicker(25 * time.Millisecond)
		statsTicker := time.NewTicker(500 * time.Millisecond)
		defer playoutTicker.Stop()
		defer statsTicker.Stop()

		peerAdvertiseAddr := ""
		if peerNode != nil && len(peerNode.Endpoints()) > 0 {
			peerAdvertiseAddr = peerNode.Endpoints()[0]
		}

		for {
			select {
			case <-playoutDone:
				return
			case <-ctx.Done():
				return
			case now := <-playoutTicker.C:
				units, nacks := jitter.FlushExpired(now)
				sendNACKs(nacks)
				if len(units) > 0 {
					_ = deliverFrames(units)
				}
				if cfg.Transport == TransportHybrid && mcastActive.Load() {
					last := lastMcastUnixNano.Load()
					if last > 0 && now.Sub(time.Unix(0, last)) > 1200*time.Millisecond {
						mcastActive.Store(false)
						activePath.Store("relay-sfu (mcast-failover)")
						setRelayMediaActive(true)
					}
				}
			case <-statsTicker.C:
				downstream := 0
				if peerNode != nil {
					downstream = peerNode.DownstreamPeers()
				}
				jitter.UpdateTopologyStats(downstream, peerAdvertiseAddr, failovers.Load())
				if cfg.OnStats != nil {
					cfg.OnStats(jitter.Stats(), activePath.Load().(string))
				}
			}
		}
	}()

	// Main upstream Relay reader loop with automatic Hitless Multi-Relay & P2P Survival Failover!
	errCh := make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			connMu.Lock()
			conn := currentRelayConn
			connMu.Unlock()
			if conn == nil {
				errCh <- errors.New("upstream relay disconnected")
				return
			}

			frame, recvErr := conn.Receive()
			if recvErr != nil {
				if ctx.Err() != nil {
					return
				}
				// Primary relay dropped mid-stream! Attempt hitless 1-RTT ResumeToken failover
				// across backup relays AND surviving P2P receiver-senders!
				newConn, newAddr, newRTT, fErr := failoverToHealthyUpstream(
					ctx,
					activeRelayAddr,
					knownRelays,
					func() []tcp.SFUPeerNodeInfo {
						swarmPeersMu.RLock()
						defer swarmPeersMu.RUnlock()
						return append([]tcp.SFUPeerNodeInfo(nil), swarmPeers...)
					}(),
					func() string {
						if peerNode != nil {
							return peerNode.NodeID()
						}
						return ""
					}(),
					cfg.RelayPassword,
					sfuRoom,
					welcome.ResumeToken,
				)
				if fErr != nil {
					// If P2P peer connection or LAN multicast is still alive, stay alive on it!
					if p2pActive.Load() || mcastActive.Load() {
						time.Sleep(500 * time.Millisecond)
						continue
					}
					errCh <- recvErr
					return
				}

				connMu.Lock()
				if currentRelayConn != nil {
					currentRelayConn.Close()
				}
				currentRelayConn = newConn
				connMu.Unlock()

				activeRelayAddr = newAddr
				activeRelayRTT = newRTT
				count := failovers.Add(1)
				if p2pActive.Load() || mcastActive.Load() {
					setRelayMediaActive(false)
				} else {
					activePath.Store(fmt.Sprintf("relay-sfu (%s, failover #%d)", newAddr, count))
				}
				if peerAdvertiseFn != nil {
					peerAdvertiseFn()
				}
				continue
			}

			if len(frame) == 0 {
				continue
			}
			switch frame[0] {
			case tcp.SFUOpMedia:
				ingestRawWire(frame[1:])
			case tcp.SFUOpTelemetry:
				var tel tcp.SFUTelemetryPayload
				if json.Unmarshal(frame[1:], &tel) == nil {
					jitter.UpdateRelayTelemetry(tel.ActiveViewers, tel.SFUDropped)
				}
			case tcp.SFUOpPeerList:
				var peers []tcp.SFUPeerNodeInfo
				if json.Unmarshal(frame[1:], &peers) == nil {
					swarmPeersMu.Lock()
					swarmPeers = peers
					swarmPeersMu.Unlock()
					go attemptP2POffload(peers)
				}
			case tcp.SFUOpEOS:
				_ = deliverFrames(jitter.ForceFlush())
				eosOnce.Do(func() { close(eosCh) })
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		return nil
	case <-eosCh:
		if cfg.OnStats != nil {
			cfg.OnStats(jitter.Stats(), activePath.Load().(string))
		}
		return nil
	case readErr := <-errCh:
		if ctx.Err() != nil {
			return nil
		}
		return readErr
	}
}

func dialAndResumeLiveSFU(
	ctx context.Context,
	address string,
	relayPassword string,
	sfuRoom string,
	resumeToken []byte,
) (*comm.Comm, error) {
	if len(resumeToken) != 32 {
		return nil, errors.New("missing 32-byte resume token")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, _, _, _, err := tcp.ConnectToTCPServerControlContext(dialCtx, address, relayPassword, sfuRoom, 4*time.Second)
	if err != nil {
		return nil, err
	}
	if err := conn.Send([]byte{tcp.SFUOpSubHello}); err != nil {
		conn.Close()
		return nil, err
	}
	subWelcome, err := conn.ReceiveWithDeadline(time.Now().Add(4 * time.Second))
	if err != nil || len(subWelcome) < 1 || subWelcome[0] != tcp.SFUOpSubWelcome {
		conn.Close()
		return nil, errors.New("target SFU does not host active stream")
	}
	resumeFrame := append([]byte{tcp.SFUOpResume}, resumeToken...)
	if err := conn.Send(resumeFrame); err != nil {
		conn.Close()
		return nil, err
	}
	ack, err := conn.ReceiveWithDeadline(time.Now().Add(4 * time.Second))
	if err != nil || len(ack) < 2 || ack[0] != tcp.SFUOpAck || ack[1] != 0x00 {
		conn.Close()
		return nil, errors.New("resume ticket rejected by SFU")
	}
	return conn, nil
}

func failoverToHealthyUpstream(
	ctx context.Context,
	failedAddr string,
	relays []string,
	peers []tcp.SFUPeerNodeInfo,
	selfNodeID string,
	relayPassword string,
	sfuRoom string,
	resumeToken []byte,
) (*comm.Comm, string, time.Duration, error) {
	var candidates []string
	for _, r := range relays {
		if r != failedAddr && !slices.Contains(candidates, r) {
			candidates = append(candidates, r)
		}
	}
	// Also append surviving P2P receiver-senders as emergency upstream failover targets!
	for _, p := range peers {
		if p.NodeID == selfNodeID || p.HopDepth > 2 {
			continue
		}
		for _, ep := range p.Endpoints {
			if ep != failedAddr && !slices.Contains(candidates, ep) {
				candidates = append(candidates, ep)
			}
		}
	}
	// Finally retry failedAddr once in case it restarted transiently.
	if failedAddr != "" {
		candidates = append(candidates, failedAddr)
	}

	for attempt := range 3 {
		if ctx.Err() != nil {
			return nil, "", 0, ctx.Err()
		}
		ranked := sortEndpointsByLatency(ctx, candidates)
		for _, item := range ranked {
			conn, err := dialAndResumeLiveSFU(ctx, item.address, relayPassword, sfuRoom, resumeToken)
			if err == nil {
				return conn, item.address, item.rtt, nil
			}
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return nil, "", 0, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	return nil, "", 0, errors.New("no surviving relay or P2P peer available for failover")
}

func performViewerPAKE(sfuConn *comm.Comm, components codephrase.Components, curve string) (StreamWelcome, error) {
	initiator, err := pakekey.Init(
		[]byte(components.PAKEPassphrase),
		0,
		curve,
		pakekey.PurposeLive,
		components.RoomName,
	)
	if err != nil {
		return StreamWelcome{}, err
	}
	initBytes := initiator.Bytes()
	step1Body, err := json.Marshal(LiveAuthMessage{
		Step:  1,
		Curve: curve,
		PakeA: initBytes,
	})
	if err != nil {
		return StreamWelcome{}, err
	}
	if err := sfuConn.Send(append([]byte{tcp.SFUOpAuthReq}, step1Body...)); err != nil {
		return StreamWelcome{}, err
	}

	step2Frame, err := sfuConn.ReceiveWithDeadline(time.Now().Add(15 * time.Second))
	if err != nil || len(step2Frame) < 2 || step2Frame[0] != tcp.SFUOpAuthRes {
		return StreamWelcome{}, fmt.Errorf("PAKE step 2 failed: %w", err)
	}
	var step2 LiveAuthMessage
	if err := json.Unmarshal(step2Frame[1:], &step2); err != nil {
		return StreamWelcome{}, err
	}
	if step2.Error != "" {
		return StreamWelcome{}, errors.New(step2.Error)
	}
	if err := initiator.Update(step2.PakeB); err != nil {
		return StreamWelcome{}, fmt.Errorf("PAKE update failed: %w", err)
	}
	sharedKey, err := initiator.SessionKey()
	if err != nil {
		return StreamWelcome{}, err
	}
	derived, err := pakekey.Derive(sharedKey, pakekey.Context{
		Purpose:   pakekey.PurposeLive,
		Room:      components.RoomName,
		Curve:     curve,
		Initiator: initBytes,
		Responder: step2.PakeB,
		Salt:      step2.Salt,
	})
	if err != nil {
		return StreamWelcome{}, err
	}
	if !pakekey.Confirm(derived.ConfirmationB, step2.ConfirmB) {
		return StreamWelcome{}, errors.New("stream authentication failed (incorrect codephrase)")
	}

	step3Body, err := json.Marshal(LiveAuthMessage{
		Step:     3,
		ConfirmA: derived.ConfirmationA,
	})
	if err != nil {
		return StreamWelcome{}, err
	}
	if err := sfuConn.Send(append([]byte{tcp.SFUOpAuthReq}, step3Body...)); err != nil {
		return StreamWelcome{}, err
	}

	step4Frame, err := sfuConn.ReceiveWithDeadline(time.Now().Add(15 * time.Second))
	if err != nil || len(step4Frame) < 2 || step4Frame[0] != tcp.SFUOpAuthRes {
		return StreamWelcome{}, fmt.Errorf("PAKE step 4 failed: %w", err)
	}
	var step4 LiveAuthMessage
	if err := json.Unmarshal(step4Frame[1:], &step4); err != nil {
		return StreamWelcome{}, err
	}
	if step4.Error != "" {
		return StreamWelcome{}, errors.New(step4.Error)
	}

	welcomePlain, err := crypt.Decrypt(step4.Welcome, derived.EncryptionKey)
	if err != nil {
		return StreamWelcome{}, fmt.Errorf("decrypt stream welcome: %w", err)
	}
	var welcome StreamWelcome
	if err := json.Unmarshal(welcomePlain, &welcome); err != nil {
		return StreamWelcome{}, err
	}
	return welcome, nil
}
