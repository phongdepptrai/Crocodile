package livestream

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/schollz/croc/v11/src/codephrase"
	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/crypt"
	"github.com/schollz/croc/v11/src/pakekey"
	"github.com/schollz/croc/v11/src/tcp"
)

// PeerRelayNode turns a live stream receiver into an opportunistic P2P edge SFU
// so nearby peers can pull encrypted media directly (via 1-RTT ResumeToken or full PAKE)
// without overloading the origin broadcaster or WAN relay.
type PeerRelayNode struct {
	nodeID     string
	listenPort string
	endpoints  []string
	maxPeers   int
	pubConn    *comm.Comm
	listener   net.Listener
	forwardCh  chan []byte
	done       chan struct{}
	closeOnce  sync.Once

	hopDepth        atomic.Int32
	downstreamCount atomic.Int32
	onLoadChanged   func()
}

// StartPeerRelayNode spins up a local SFU listener inside a viewer and attaches
// an internal loopback publisher carrying the exact verified stream credentials.
func StartPeerRelayNode(
	ctx context.Context,
	bindAddr string,
	relayPassword string,
	code string,
	curve string,
	welcome StreamWelcome,
	maxPeers int,
	onLoadChanged func(),
) (*PeerRelayNode, error) {
	components, err := codephrase.Parse(code)
	if err != nil {
		return nil, err
	}
	if bindAddr == "" {
		bindAddr = "0.0.0.0:0"
	}
	if curve == "" {
		curve = "p256"
	}
	if maxPeers <= 0 {
		maxPeers = 4
	}

	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	nodeID := hex.EncodeToString(idBytes[:])

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("bind P2P edge listener: %w", err)
	}
	bindHost, _, _ := net.SplitHostPort(bindAddr)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	go func() {
		_ = tcp.RunWithListener(ln, relayPassword, tcp.WithLogLevel("error"))
	}()

	localSFUAddr := net.JoinHostPort("127.0.0.1", port)
	sfuRoom := tcp.LiveSFURoomPrefix + components.RoomName
	pubConn, _, _, _, err := tcp.ConnectToTCPServerControlContext(ctx, localSFUAddr, relayPassword, sfuRoom, 5*time.Second)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("attach P2P edge publisher: %w", err)
	}

	pubHello := []byte{tcp.SFUOpPubHello}
	if len(welcome.ResumeToken) == 32 {
		verifier := sha256.Sum256(welcome.ResumeToken)
		pubHello = append(pubHello, verifier[:]...)
	}
	if err := pubConn.Send(pubHello); err != nil {
		pubConn.Close()
		_ = ln.Close()
		return nil, err
	}
	ack, err := pubConn.ReceiveWithDeadline(time.Now().Add(5 * time.Second))
	if err != nil || len(ack) < 2 || ack[0] != tcp.SFUOpAck || ack[1] != 0x00 {
		pubConn.Close()
		_ = ln.Close()
		return nil, fmt.Errorf("initialize P2P edge room failed")
	}

	node := &PeerRelayNode{
		nodeID:        nodeID,
		listenPort:    port,
		endpoints:     discoverPeerEndpoints(bindHost, port),
		maxPeers:      maxPeers,
		pubConn:       pubConn,
		listener:      ln,
		forwardCh:     make(chan []byte, 512),
		done:          make(chan struct{}),
		onLoadChanged: onLoadChanged,
	}
	node.hopDepth.Store(1)

	go node.writeLoop(ctx)
	go node.controlLoop(ctx, components, curve, welcome)
	context.AfterFunc(ctx, func() { _ = node.Close() })
	return node, nil
}

// NodeID returns the unique random identifier of this P2P receiver-sender node.
func (n *PeerRelayNode) NodeID() string {
	return n.nodeID
}

// Endpoints returns the reachable host:port addresses for downstream peers.
func (n *PeerRelayNode) Endpoints() []string {
	return append([]string(nil), n.endpoints...)
}

// SetHopDepth updates this node's distance from the origin relay to guarantee loop freedom.
func (n *PeerRelayNode) SetHopDepth(depth int) {
	n.hopDepth.Store(int32(depth))
}

// HopDepth returns this node's current tree depth.
func (n *PeerRelayNode) HopDepth() int {
	return int(n.hopDepth.Load())
}

// DownstreamPeers returns the number of peers currently pulling stream media from this receiver.
func (n *PeerRelayNode) DownstreamPeers() int {
	return int(n.downstreamCount.Load())
}

// Info builds the swarm directory advertisement payload for SFUOpPeerAdvertise.
func (n *PeerRelayNode) Info() tcp.SFUPeerNodeInfo {
	return tcp.SFUPeerNodeInfo{
		NodeID:    n.nodeID,
		Endpoints: n.endpoints,
		HopDepth:  n.HopDepth(),
		Load:      n.DownstreamPeers(),
		MaxLoad:   n.maxPeers,
	}
}

// ForwardWirePacket non-blockingly forwards an authenticated CLIV wire packet
// into this receiver's embedded SFU for fan-out, GOP caching, and edge NACK repair.
func (n *PeerRelayNode) ForwardWirePacket(rawWire []byte) {
	if len(rawWire) < HeaderSize {
		return
	}
	sfuFrame := make([]byte, 1+len(rawWire))
	sfuFrame[0] = tcp.SFUOpMedia
	copy(sfuFrame[1:], rawWire)
	select {
	case <-n.done:
	case n.forwardCh <- sfuFrame:
	default:
	}
}

// Close shuts down the embedded P2P SFU listener and disconnects downstream peers.
func (n *PeerRelayNode) Close() error {
	n.closeOnce.Do(func() {
		close(n.done)
		_ = n.pubConn.Send([]byte{tcp.SFUOpEOS})
		n.pubConn.Close()
		_ = n.listener.Close()
	})
	return nil
}

func (n *PeerRelayNode) writeLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.done:
			return
		case frame := <-n.forwardCh:
			if err := n.pubConn.Send(frame); err != nil {
				return
			}
		}
	}
}

func (n *PeerRelayNode) controlLoop(
	ctx context.Context,
	components codephrase.Components,
	defaultCurve string,
	welcome StreamWelcome,
) {
	var authMu sync.Mutex
	pending := make(map[uint32]pendingViewerPAKE)

	for {
		frame, err := n.pubConn.Receive()
		if err != nil || len(frame) == 0 {
			return
		}
		if ctx.Err() != nil {
			return
		}
		switch frame[0] {
		case tcp.SFUOpTelemetry:
			var tel tcp.SFUTelemetryPayload
			if json.Unmarshal(frame[1:], &tel) == nil {
				prev := n.downstreamCount.Swap(int32(tel.ActiveViewers))
				if int(prev) != tel.ActiveViewers && n.onLoadChanged != nil {
					n.onLoadChanged()
				}
			}
		case tcp.SFUOpAuthReq:
			if len(frame) < 6 {
				continue
			}
			viewerID := binary.BigEndian.Uint32(frame[1:5])
			var req LiveAuthMessage
			if json.Unmarshal(frame[5:], &req) != nil {
				continue
			}

			sendRes := func(granted bool, resp LiveAuthMessage) {
				body, mErr := json.Marshal(resp)
				if mErr != nil {
					return
				}
				out := make([]byte, 6+len(body))
				out[0] = tcp.SFUOpAuthRes
				binary.BigEndian.PutUint32(out[1:5], viewerID)
				if granted {
					out[5] = 1
				}
				copy(out[6:], body)
				select {
				case n.forwardCh <- out:
				case <-n.done:
				}
			}

			if n.DownstreamPeers() >= n.maxPeers && req.Step == 1 {
				sendRes(false, LiveAuthMessage{Step: 2, Error: "peer sender at max capacity"})
				continue
			}

			switch req.Step {
			case 1:
				curve := req.Curve
				if curve == "" {
					curve = defaultCurve
				}
				responder, initErr := pakekey.Init(
					[]byte(components.PAKEPassphrase),
					1,
					curve,
					pakekey.PurposeLive,
					components.RoomName,
				)
				if initErr != nil || responder.Update(req.PakeA) != nil {
					sendRes(false, LiveAuthMessage{Step: 2, Error: "invalid PAKE"})
					continue
				}
				sharedKey, sErr := responder.SessionKey()
				if sErr != nil {
					continue
				}
				salt := make([]byte, pakekey.SaltSize)
				_, _ = rand.Read(salt)
				respBytes := responder.Bytes()
				derived, dErr := pakekey.Derive(sharedKey, pakekey.Context{
					Purpose:   pakekey.PurposeLive,
					Room:      components.RoomName,
					Curve:     curve,
					Initiator: req.PakeA,
					Responder: respBytes,
					Salt:      salt,
				})
				if dErr != nil {
					continue
				}
				authMu.Lock()
				pending[viewerID] = pendingViewerPAKE{
					encryptionKey:    derived.EncryptionKey,
					expectedConfirmA: derived.ConfirmationA,
					createdAt:        time.Now(),
				}
				authMu.Unlock()
				sendRes(false, LiveAuthMessage{
					Step:     2,
					Curve:    curve,
					PakeB:    respBytes,
					Salt:     salt,
					ConfirmB: derived.ConfirmationB,
				})
			case 3:
				authMu.Lock()
				st, ok := pending[viewerID]
				delete(pending, viewerID)
				authMu.Unlock()
				if !ok || !pakekey.Confirm(st.expectedConfirmA, req.ConfirmA) {
					sendRes(false, LiveAuthMessage{Step: 4, Error: "incorrect codephrase"})
					continue
				}
				plainWelcome, _ := json.Marshal(welcome)
				encWelcome, encErr := crypt.Encrypt(plainWelcome, st.encryptionKey)
				if encErr != nil {
					continue
				}
				sendRes(true, LiveAuthMessage{Step: 4, Welcome: encWelcome})
			}
		}
	}
}

func discoverPeerEndpoints(bindHost, port string) []string {
	if _, err := strconv.Atoi(port); err != nil {
		return nil
	}
	if bindHost != "" && bindHost != "0.0.0.0" && bindHost != "::" {
		return []string{net.JoinHostPort(bindHost, port)}
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(host string) {
		ep := net.JoinHostPort(host, port)
		if _, exists := seen[ep]; !exists {
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}

	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
				add(ip4.String())
			}
		}
	}
	add("127.0.0.1")
	return out
}
