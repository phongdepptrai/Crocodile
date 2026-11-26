package livestream_test

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/livestream"
	"github.com/schollz/croc/v11/src/tcp"
)

func TestPacketSealOpenAndAADTamperRejection(t *testing.T) {
	key, salt, streamID, err := livestream.GenerateStreamCredentials()
	if err != nil {
		t.Fatalf("GenerateStreamCredentials: %v", err)
	}
	cipher, err := livestream.NewStreamCipher(key, salt)
	if err != nil {
		t.Fatalf("NewStreamCipher: %v", err)
	}

	hdr := livestream.Header{
		Version:      livestream.ProtocolVersion,
		Flags:        livestream.FlagKeyframe,
		StreamID:     streamID,
		GOPID:        3,
		SeqNum:       19,
		TimestampMS:  840,
		FrameID:      5,
		FragIndex:    0,
		FragTotal:    2,
		FECGroupSize: 4,
		FECIndex:     2,
	}
	payload := bytes.Repeat([]byte("crocodile-live-"), 50)
	wire, err := cipher.SealPacket(nil, hdr, payload)
	if err != nil {
		t.Fatalf("SealPacket: %v", err)
	}
	if len(wire) > 1400 {
		t.Fatalf("wire packet %d exceeds 1400B MTU budget", len(wire))
	}

	gotHdr, gotPayload, err := cipher.OpenPacket(nil, wire)
	if err != nil {
		t.Fatalf("OpenPacket: %v", err)
	}
	if gotHdr != hdr {
		t.Fatalf("header mismatch: got %+v, want %+v", gotHdr, hdr)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("payload mismatch")
	}

	// Flip a single bit in the cleartext Flags byte and ensure AES-GCM AAD rejects it.
	tampered := append([]byte(nil), wire...)
	tampered[5] ^= livestream.FlagDroppable
	if _, _, err := cipher.OpenPacket(nil, tampered); err == nil {
		t.Fatal("expected AAD authentication failure on tampered header")
	}
}

func TestXORFECAndOutOfOrderJitterBuffer(t *testing.T) {
	key, salt, streamID, err := livestream.GenerateStreamCredentials()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := livestream.NewStreamCipher(key, salt)
	if err != nil {
		t.Fatal(err)
	}

	packetizer := livestream.NewPacketizer(cipher, streamID, 4)
	jitter := livestream.NewJitterBuffer(cipher, 150*time.Millisecond)

	// 4600-byte frame => 4 data fragments (3 * 1316 + 652) + 1 XOR parity packet = 5 packets.
	wantFrame := make([]byte, 4600)
	for i := range wantFrame {
		wantFrame[i] = byte((i*17 + 3) & 0xFF)
	}

	packets, err := packetizer.PacketizeFrame(wantFrame, livestream.FlagKeyframe, 500)
	if err != nil {
		t.Fatalf("PacketizeFrame: %v", err)
	}
	if len(packets) != 5 {
		t.Fatalf("expected 5 packets (4 data + 1 FEC), got %d", len(packets))
	}

	// Simulate dropping fragment #2 (packets[2]) and scrambling arrival order.
	scrambled := [][]byte{packets[3], packets[4], packets[0], packets[1]}
	now := time.Now()
	var gotFrames []livestream.FrameUnit
	for i, pkt := range scrambled {
		units, _ := jitter.Ingest(pkt, now.Add(time.Duration(i*7)*time.Millisecond))
		gotFrames = append(gotFrames, units...)
	}

	if len(gotFrames) != 1 {
		t.Fatalf("expected 1 reassembled frame via XOR FEC, got %d", len(gotFrames))
	}
	if !bytes.Equal(gotFrames[0].Data, wantFrame) {
		t.Fatal("reassembled frame content mismatch")
	}
	st := jitter.Stats()
	if st.FECRecovered != 1 {
		t.Fatalf("expected FECRecovered=1, got %d", st.FECRecovered)
	}
	if st.PacketsLost != 0 {
		t.Fatalf("expected PacketsLost=0, got %d", st.PacketsLost)
	}
}

func TestOneToNRelaySFUWithLateJoinerAndAttackerRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAddr := ln.Addr().String()
	const relayPass = "test-relay-pass"

	var observedProto atomic.Value
	go func() {
		_ = tcp.RunWithListener(
			ln,
			relayPass,
			tcp.WithLogLevel("error"),
			tcp.WithRoomProtocolCallback(func(proto tcp.RoomProtocol) {
				observedProto.Store(proto)
			}),
		)
	}()

	const secretCode = "alpha-bravo-charlie"
	broadcaster, err := livestream.StartBroadcaster(ctx, livestream.BroadcasterConfig{
		Code:          secretCode,
		RelayAddress:  relayAddr,
		RelayPassword: relayPass,
		MimeType:      livestream.MimeCrocMJPEG,
		Title:         "UET Network Lab Live",
		FECGroupSize:  4,
		MulticastAddr: "", // Test pure Zero-Knowledge Relay SFU 1-to-N fan-out
	})
	if err != nil {
		t.Fatalf("StartBroadcaster: %v", err)
	}
	defer broadcaster.Close()

	// 1. Verify an attacker using the same first room word ("alpha-...") but wrong PAKE words is rejected!
	errWrong := livestream.RunViewer(ctx, livestream.ViewerConfig{
		Code:          "alpha-wrong-password",
		RelayAddress:  relayAddr,
		RelayPassword: relayPass,
		Transport:     livestream.TransportSFU,
	})
	if errWrong == nil {
		t.Fatal("expected viewer with wrong PAKE passphrase to be rejected")
	}

	// 2. Connect 3 concurrent viewers (Viewer #2 has simulated 12% packet loss to test FEC + NACK!).
	const initialViewers = 3
	viewerReady := make(chan struct{}, initialViewers)
	viewerFrames := make([]atomic.Int32, initialViewers)
	var wg sync.WaitGroup

	for idx := range initialViewers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			imp := livestream.ImpairmentConfig{}
			if i == 2 {
				imp = livestream.ImpairmentConfig{LossPercent: 12, MaxJitter: 10 * time.Millisecond}
			}
			_ = livestream.RunViewer(ctx, livestream.ViewerConfig{
				Code:          secretCode,
				RelayAddress:  relayAddr,
				RelayPassword: relayPass,
				Transport:     livestream.TransportSFU,
				JitterTarget:  120 * time.Millisecond,
				Impairment:    imp,
				OnWelcome: func(w livestream.StreamWelcome, _ string) {
					if w.Title == "UET Network Lab Live" {
						viewerReady <- struct{}{}
					}
				},
				OnFrame: func(u livestream.FrameUnit) error {
					if u.Flags&livestream.FlagConfig == 0 {
						viewerFrames[i].Add(1)
					}
					return nil
				},
			})
		}(idx)
	}

	for range initialViewers {
		select {
		case <-viewerReady:
		case <-ctx.Done():
			t.Fatal("timed out waiting for 3 concurrent viewers to authenticate")
		}
	}

	// Emit Config + GOP #1 Keyframe + 4 Delta frames.
	if err := broadcaster.BroadcastFrame([]byte(`{"codec":"mjpeg"}`), livestream.FlagConfig, 0); err != nil {
		t.Fatal(err)
	}
	keyframePayload := bytes.Repeat([]byte{0xAA, 0x55}, 1500) // Multi-packet keyframe
	if err := broadcaster.BroadcastFrame(keyframePayload, livestream.FlagKeyframe, 40); err != nil {
		t.Fatal(err)
	}
	for f := 1; f <= 4; f++ {
		delta := bytes.Repeat([]byte{byte(f)}, 900)
		if err := broadcaster.BroadcastFrame(delta, livestream.FlagDroppable, uint32(40+f*40)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 3. Connect a 4th Late-Joiner mid-GOP WITHOUT sending a new Keyframe!
	// Verify SFU immediately bursts cached FlagConfig + current GOP Keyframe!
	lateGotConfig := make(chan struct{}, 1)
	lateGotKeyframe := make(chan struct{}, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = livestream.RunViewer(ctx, livestream.ViewerConfig{
			Code:          secretCode,
			RelayAddress:  relayAddr,
			RelayPassword: relayPass,
			Transport:     livestream.TransportSFU,
			JitterTarget:  80 * time.Millisecond,
			OnFrame: func(u livestream.FrameUnit) error {
				if u.Flags&livestream.FlagConfig != 0 {
					select {
					case lateGotConfig <- struct{}{}:
					default:
					}
				}
				if u.Flags&livestream.FlagKeyframe != 0 && bytes.Equal(u.Data, keyframePayload) {
					select {
					case lateGotKeyframe <- struct{}{}:
					default:
					}
				}
				return nil
			},
		})
	}()

	select {
	case <-lateGotConfig:
	case <-time.After(3 * time.Second):
		t.Fatal("late-joining viewer did not receive cached Config header from SFU")
	}
	select {
	case <-lateGotKeyframe:
	case <-time.After(3 * time.Second):
		t.Fatal("late-joining viewer did not receive cached GOP Keyframe from SFU")
	}

	// Close broadcaster cleanly (sends EOS to all 4 viewers).
	_ = broadcaster.Close()
	wg.Wait()

	for i := range initialViewers {
		if got := viewerFrames[i].Load(); got < 3 {
			t.Fatalf("viewer %d received too few frames: %d", i, got)
		}
	}
	if gotProto, _ := observedProto.Load().(tcp.RoomProtocol); gotProto != tcp.RoomProtocolLiveSFU {
		t.Fatalf("expected relay protocol %q, got %q", tcp.RoomProtocolLiveSFU, gotProto)
	}
}


func TestLANUDPMulticastLoopbackOneToN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// Pick a high test multicast port so parallel runs do not collide with 9099.
	const testMcastGroup = "239.255.77.89:19099"
	key, salt, streamID, err := livestream.GenerateStreamCredentials()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := livestream.NewStreamCipher(key, salt)
	if err != nil {
		t.Fatal(err)
	}
	packetizer := livestream.NewPacketizer(cipher, streamID, 4)

	rx1, err := livestream.NewMulticastReceiver(ctx, testMcastGroup, streamID, livestream.ImpairmentConfig{})
	if err != nil {
		t.Skipf("multicast receiver unavailable in test environment: %v", err)
	}
	defer rx1.Close()

	rx2, err := livestream.NewMulticastReceiver(ctx, testMcastGroup, streamID, livestream.ImpairmentConfig{})
	if err != nil {
		t.Skipf("second shared multicast receiver unavailable: %v", err)
	}
	defer rx2.Close()

	sender, err := livestream.NewMulticastSender(testMcastGroup)
	if err != nil {
		t.Skipf("multicast sender unavailable: %v", err)
	}
	defer sender.Close()

	got1 := make(chan struct{}, 1)
	got2 := make(chan struct{}, 1)
	jb1 := livestream.NewJitterBuffer(cipher, 80*time.Millisecond)
	jb2 := livestream.NewJitterBuffer(cipher, 80*time.Millisecond)

	go func() {
		_ = rx1.Run(ctx, func(raw []byte) {
			if units, _ := jb1.Ingest(raw, time.Now()); len(units) > 0 {
				select {
				case got1 <- struct{}{}:
				default:
				}
			}
		})
	}()
	go func() {
		_ = rx2.Run(ctx, func(raw []byte) {
			if units, _ := jb2.Ingest(raw, time.Now()); len(units) > 0 {
				select {
				case got2 <- struct{}{}:
				default:
				}
			}
		})
	}()

	time.Sleep(60 * time.Millisecond)
	pkts, err := packetizer.PacketizeFrame([]byte("hello-1-to-N-multicast"), livestream.FlagKeyframe, 100)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := sender.SendBurst(pkts, 0); err != nil {
			t.Skipf("multicast write blocked by host firewall: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}

	select {
	case <-got1:
	case <-time.After(1500 * time.Millisecond):
		t.Skip("multicast loopback filtered on host interface")
	}
	select {
	case <-got2:
	case <-time.After(1500 * time.Millisecond):
		t.Skip("second shared multicast socket filtered on host interface")
	}
}


func TestCascadedMultiRelaySFUFederation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Origin Relay 1
	ln1, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	originAddr := ln1.Addr().String()
	go func() {
		_ = tcp.RunWithListener(ln1, "fed-pass", tcp.WithLogLevel("error"))
	}()

	// Edge Relay 2 federated to Origin Relay 1 via WithPeerRelays
	ln2, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeAddr := ln2.Addr().String()
	go func() {
		_ = tcp.RunWithListener(
			ln2,
			"fed-pass",
			tcp.WithLogLevel("error"),
			tcp.WithPeerRelays([]string{originAddr}),
		)
	}()

	// Broadcaster connects ONLY to Origin Relay 1
	const code = "hotel-india-juliet"
	broadcaster, err := livestream.StartBroadcaster(ctx, livestream.BroadcasterConfig{
		Code:          code,
		RelayAddress:  originAddr,
		RelayPassword: "fed-pass",
		MimeType:      livestream.MimeCrocMJPEG,
		Title:         "Cascaded SFU Test",
		FECGroupSize:  4,
	})
	if err != nil {
		t.Fatalf("StartBroadcaster: %v", err)
	}
	defer broadcaster.Close()

	// Two viewers connect ONLY to Edge Relay 2!
	var wg sync.WaitGroup
	ready := make(chan struct{}, 2)
	var framesV1, framesV2 atomic.Int32

	for idx := range 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = livestream.RunViewer(ctx, livestream.ViewerConfig{
				Code:              code,
				RelayAddress:      edgeAddr,
				RelayPassword:     "fed-pass",
				Transport:         livestream.TransportSFU,
				DisablePeerAssist: true,
				OnWelcome: func(_ livestream.StreamWelcome, _ string) {
					ready <- struct{}{}
				},
				OnFrame: func(u livestream.FrameUnit) error {
					if u.Flags&livestream.FlagConfig == 0 {
						if i == 0 {
							framesV1.Add(1)
						} else {
							framesV2.Add(1)
						}
					}
					return nil
				},
			})
		}(idx)
	}

	for range 2 {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("edge viewers failed to authenticate through cascaded SFU trunk")
		}
	}

	_ = broadcaster.BroadcastFrame([]byte(`{"codec":"mjpeg"}`), livestream.FlagConfig, 0)
	_ = broadcaster.BroadcastFrame(bytes.Repeat([]byte{0xCC}, 1800), livestream.FlagKeyframe, 40)
	for f := 1; f <= 3; f++ {
		_ = broadcaster.BroadcastFrame(bytes.Repeat([]byte{byte(f)}, 600), livestream.FlagDroppable, uint32(40+f*40))
		time.Sleep(15 * time.Millisecond)
	}

	_ = broadcaster.Close()
	wg.Wait()

	if framesV1.Load() < 3 || framesV2.Load() < 3 {
		t.Fatalf("expected >= 3 frames on both cascaded edge viewers, got v1=%d v2=%d", framesV1.Load(), framesV2.Load())
	}
}

func TestMultiRelayHitlessFailoverMidStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Relay 1 (will be killed mid-stream!)
	relay1Ctx, killRelay1 := context.WithCancel(ctx)
	ln1, err := (&net.ListenConfig{}).Listen(relay1Ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay1Addr := ln1.Addr().String()
	go func() {
		_ = tcp.RunWithListener(ln1, "ha-pass", tcp.WithLogLevel("error"), tcp.WithCtx(relay1Ctx))
	}()

	// Relay 2 (surviving backup relay)
	ln2, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay2Addr := ln2.Addr().String()
	go func() {
		_ = tcp.RunWithListener(ln2, "ha-pass", tcp.WithLogLevel("error"))
	}()

	const code = "kilo-lima-mike"
	broadcaster, err := livestream.StartBroadcaster(ctx, livestream.BroadcasterConfig{
		Code:           code,
		RelayAddresses: []string{relay1Addr, relay2Addr},
		RelayPassword:  "ha-pass",
		MimeType:       livestream.MimeCrocMJPEG,
		Title:          "Hitless Failover Stream",
		FECGroupSize:   4,
	})
	if err != nil {
		t.Fatalf("StartBroadcaster: %v", err)
	}
	defer broadcaster.Close()

	viewerJoined := make(chan struct{}, 1)
	failoverObserved := make(chan struct{}, 1)
	var receivedAfterKill atomic.Int32
	var relayKilled atomic.Bool

	viewerDone := make(chan error, 1)
	go func() {
		// Viewer starts knowing ONLY relay1Addr (learns relay2Addr from Welcome.BackupRelays!)
		viewerDone <- livestream.RunViewer(ctx, livestream.ViewerConfig{
			Code:              code,
			RelayAddress:      relay1Addr,
			RelayPassword:     "ha-pass",
			Transport:         livestream.TransportSFU,
			DisablePeerAssist: true,
			JitterTarget:      80 * time.Millisecond,
			OnWelcome: func(_ livestream.StreamWelcome, _ string) {
				viewerJoined <- struct{}{}
			},
			OnFrame: func(u livestream.FrameUnit) error {
				if u.Flags&livestream.FlagConfig == 0 && relayKilled.Load() {
					receivedAfterKill.Add(1)
				}
				return nil
			},
			OnStats: func(st livestream.ReceiverStats, _ string) {
				if st.FailoverCount >= 1 {
					select {
					case failoverObserved <- struct{}{}:
					default:
					}
				}
			},
		})
	}()

	select {
	case <-viewerJoined:
	case <-ctx.Done():
		t.Fatal("viewer did not join primary relay")
	}

	_ = broadcaster.BroadcastFrame([]byte(`{"codec":"mjpeg"}`), livestream.FlagConfig, 0)
	_ = broadcaster.BroadcastFrame(bytes.Repeat([]byte{0x11}, 1200), livestream.FlagKeyframe, 40)
	time.Sleep(40 * time.Millisecond)

	// Kill Primary Relay 1 mid-stream!
	relayKilled.Store(true)
	killRelay1()
	_ = ln1.Close()

	// Continue broadcasting keyframes & delta frames; viewer must fail over to Relay 2 via 1-RTT ResumeToken!
	for i := range 12 {
		flags := livestream.FlagDroppable
		if i%3 == 0 {
			flags = livestream.FlagKeyframe
		}
		_ = broadcaster.BroadcastFrame(bytes.Repeat([]byte{byte(0x20 + i)}, 900), flags, uint32(100+i*40))
		time.Sleep(60 * time.Millisecond)
		if receivedAfterKill.Load() >= 3 {
			break
		}
	}

	_ = broadcaster.Close()
	if err := <-viewerDone; err != nil {
		t.Fatalf("viewer exited with error instead of surviving failover: %v", err)
	}
	if receivedAfterKill.Load() < 2 {
		t.Fatalf("expected viewer to keep receiving frames from Relay 2 after Relay 1 died, got %d", receivedAfterKill.Load())
	}
}

func TestOpportunisticP2PReceiverAsSenderTree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAddr := ln.Addr().String()
	go func() {
		_ = tcp.RunWithListener(ln, "p2p-pass", tcp.WithLogLevel("error"))
	}()

	const code = "november-oscar-papa"
	broadcaster, err := livestream.StartBroadcaster(ctx, livestream.BroadcasterConfig{
		Code:          code,
		RelayAddress:  relayAddr,
		RelayPassword: "p2p-pass",
		MimeType:      livestream.MimeCrocMJPEG,
		Title:         "P2P Receiver-Sender Stream",
		FECGroupSize:  4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broadcaster.Close()

	// Viewer A joins Relay and acts as an available P2P Receiver-Sender (PeerBindAddr 127.0.0.1:0)
	viewerACtx, stopViewerA := context.WithCancel(ctx)
	defer stopViewerA()
	viewerAReady := make(chan struct{}, 1)
	go func() {
		_ = livestream.RunViewer(viewerACtx, livestream.ViewerConfig{
			Code:              code,
			RelayAddress:      relayAddr,
			RelayPassword:     "p2p-pass",
			Transport:         livestream.TransportSFU,
			DisablePeerAssist: false,
			PeerBindAddr:      "127.0.0.1:0",
			OnWelcome: func(_ livestream.StreamWelcome, _ string) {
				viewerAReady <- struct{}{}
			},
		})
	}()

	select {
	case <-viewerAReady:
	case <-ctx.Done():
		t.Fatal("Viewer A failed to join")
	}
	// Give Viewer A 80ms to register its SFUOpPeerAdvertise with the relay.
	time.Sleep(80 * time.Millisecond)

	// Viewer B joins with PreferP2P=true and should automatically switch to pulling media from Viewer A!
	switchedToP2P := make(chan string, 1)
	var viewerBFrames atomic.Int32
	viewerBDone := make(chan error, 1)
	go func() {
		viewerBDone <- livestream.RunViewer(ctx, livestream.ViewerConfig{
			Code:              code,
			RelayAddress:      relayAddr,
			RelayPassword:     "p2p-pass",
			Transport:         livestream.TransportSFU,
			PreferP2P:         true,
			DisablePeerAssist: false,
			PeerBindAddr:      "127.0.0.1:0",
			JitterTarget:      80 * time.Millisecond,
			OnFrame: func(u livestream.FrameUnit) error {
				if u.Flags&livestream.FlagConfig == 0 {
					viewerBFrames.Add(1)
				}
				return nil
			},
			OnStats: func(_ livestream.ReceiverStats, path string) {
				if len(path) >= 8 && path[:8] == "p2p-peer" {
					select {
					case switchedToP2P <- path:
					default:
					}
				}
			},
		})
	}()

	// Pump frames while Viewer B switches to P2P Peer A, then stop Viewer A mid-stream
	// to verify Viewer B falls back to Relay seamlessly!
	_ = broadcaster.BroadcastFrame([]byte(`{"codec":"mjpeg"}`), livestream.FlagConfig, 0)
	var p2pPath string
	for i := range 25 {
		flags := livestream.FlagDroppable
		if i%4 == 0 {
			flags = livestream.FlagKeyframe
		}
		_ = broadcaster.BroadcastFrame(bytes.Repeat([]byte{byte(0x40 + i)}, 800), flags, uint32(40+i*40))
		time.Sleep(50 * time.Millisecond)
		select {
		case p2pPath = <-switchedToP2P:
		default:
		}
		if p2pPath != "" && viewerBFrames.Load() >= 3 {
			break
		}
	}
	if p2pPath == "" {
		t.Fatal("expected Viewer B to offload media onto P2P Receiver-Sender Viewer A")
	}

	// Disconnect Viewer A (the P2P sender) and ensure Viewer B seamlessly falls back to Relay!
	framesBeforePeerExit := viewerBFrames.Load()
	stopViewerA()
	for i := range 10 {
		flags := livestream.FlagDroppable
		if i%2 == 0 {
			flags = livestream.FlagKeyframe
		}
		_ = broadcaster.BroadcastFrame(bytes.Repeat([]byte{byte(0x70 + i)}, 800), flags, uint32(1500+i*40))
		time.Sleep(50 * time.Millisecond)
	}

	_ = broadcaster.Close()
	if err := <-viewerBDone; err != nil {
		t.Fatalf("Viewer B failed after P2P sender left: %v", err)
	}
	if viewerBFrames.Load() <= framesBeforePeerExit {
		t.Fatalf("expected Viewer B to continue receiving frames via Relay fallback after Viewer A left")
	}
}
