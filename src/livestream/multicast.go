package livestream

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

// ImpairmentConfig configures optional synthetic packet loss and network jitter
// for live classroom demonstrations and protocol resilience benchmarking.
type ImpairmentConfig struct {
	LossPercent float64
	MaxJitter   time.Duration
}

// MulticastSender transmits encrypted live packets to an IPv4 multicast group
// with smooth sub-burst pacing so large keyframes do not overflow NIC/switch queues.
type MulticastSender struct {
	groupAddr *net.UDPAddr
	conns     []*net.UDPConn
	mu        sync.Mutex
	closed    bool
}

// NewMulticastSender opens UDP multicast sockets across eligible local IPv4 interfaces
// (including loopback so multiple local receivers on one machine can also test multicast).
func NewMulticastSender(groupAddress string) (*MulticastSender, error) {
	if groupAddress == "" {
		groupAddress = DefaultMulticastAddr
	}
	groupAddr, err := net.ResolveUDPAddr("udp4", groupAddress)
	if err != nil {
		return nil, fmt.Errorf("resolve multicast address %q: %w", groupAddress, err)
	}
	if groupAddr.IP == nil || !groupAddr.IP.IsMulticast() {
		return nil, fmt.Errorf("address %q is not a valid IPv4 multicast group", groupAddress)
	}

	var conns []*net.UDPConn
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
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
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			localAddr := &net.UDPAddr{IP: ip4, Port: 0}
			conn, dialErr := net.DialUDP("udp4", localAddr, groupAddr)
			if dialErr != nil {
				continue
			}
			_ = conn.SetWriteBuffer(4 * 1024 * 1024)
			pconn := ipv4.NewPacketConn(conn)
			_ = pconn.SetMulticastTTL(2)
			_ = pconn.SetMulticastLoopback(true)
			conns = append(conns, conn)
			break
		}
	}

	if len(conns) == 0 {
		conn, dialErr := net.DialUDP("udp4", nil, groupAddr)
		if dialErr != nil {
			return nil, fmt.Errorf("dial multicast %s: %w", groupAddress, dialErr)
		}
		_ = conn.SetWriteBuffer(4 * 1024 * 1024)
		pconn := ipv4.NewPacketConn(conn)
		_ = pconn.SetMulticastTTL(2)
		_ = pconn.SetMulticastLoopback(true)
		conns = append(conns, conn)
	}

	return &MulticastSender{
		groupAddr: groupAddr,
		conns:     conns,
	}, nil
}

// SendBurst paces and transmits a batch of wire packets across multicast interfaces.
func (ms *MulticastSender) SendBurst(packets [][]byte, interPacketPace time.Duration) error {
	ms.mu.Lock()
	if ms.closed {
		ms.mu.Unlock()
		return net.ErrClosed
	}
	conns := append([]*net.UDPConn(nil), ms.conns...)
	ms.mu.Unlock()

	var firstErr error
	for i, pkt := range packets {
		for _, conn := range conns {
			if _, err := conn.Write(pkt); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if interPacketPace > 0 && i+1 < len(packets) && (i+1)%8 == 0 {
			time.Sleep(interPacketPace)
		}
	}
	return firstErr
}

// Close releases all underlying UDP sockets.
func (ms *MulticastSender) Close() error {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.closed {
		return nil
	}
	ms.closed = true
	var closeErr error
	for _, conn := range ms.conns {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErr = errors.Join(closeErr, err)
		}
	}
	return closeErr
}

// MulticastReceiver listens on a shared IPv4 multicast UDP port and delivers
// matching StreamID wire packets to the caller.
type MulticastReceiver struct {
	conn       net.PacketConn
	pconn      *ipv4.PacketConn
	streamID   uint16
	impairment ImpairmentConfig
}

// NewMulticastReceiver binds a shared UDP socket (SO_REUSEADDR) and joins the
// multicast group on all active multicast-capable interfaces including loopback.
func NewMulticastReceiver(ctx context.Context, groupAddress string, streamID uint16, impairment ImpairmentConfig) (*MulticastReceiver, error) {
	if groupAddress == "" {
		groupAddress = DefaultMulticastAddr
	}
	groupAddr, err := net.ResolveUDPAddr("udp4", groupAddress)
	if err != nil {
		return nil, fmt.Errorf("resolve multicast group %q: %w", groupAddress, err)
	}
	if groupAddr.IP == nil || !groupAddr.IP.IsMulticast() {
		return nil, fmt.Errorf("address %q is not an IPv4 multicast group", groupAddress)
	}

	lc := net.ListenConfig{
		Control: setSocketReuseAddr,
	}
	bindAddr := fmt.Sprintf("0.0.0.0:%d", groupAddr.Port)
	conn, err := lc.ListenPacket(ctx, "udp4", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("listen multicast %s: %w", bindAddr, err)
	}
	if udpConn, ok := conn.(*net.UDPConn); ok {
		_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	}

	pconn := ipv4.NewPacketConn(conn)
	_ = pconn.SetMulticastLoopback(true)

	joined := 0
	ifaces, _ := net.Interfaces()
	for i := range ifaces {
		iface := ifaces[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		if joinErr := pconn.JoinGroup(&iface, &net.UDPAddr{IP: groupAddr.IP}); joinErr == nil {
			joined++
		}
	}
	if joined == 0 {
		if joinErr := pconn.JoinGroup(nil, &net.UDPAddr{IP: groupAddr.IP}); joinErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("join multicast group %s: %w", groupAddr.IP, joinErr)
		}
	}

	return &MulticastReceiver{
		conn:       conn,
		pconn:      pconn,
		streamID:   streamID,
		impairment: impairment,
	}, nil
}

// Run reads UDP datagrams until ctx is cancelled, applying optional simulated
// packet loss/jitter and invoking onPacket for packets matching StreamID.
func (mr *MulticastReceiver) Run(ctx context.Context, onPacket func([]byte)) error {
	stopClose := context.AfterFunc(ctx, func() { _ = mr.conn.Close() })
	defer stopClose()
	defer mr.conn.Close()

	// Deduplicate identical (Flags&FlagFEC, SeqNum, FECIndex) datagrams arriving
	// when a host has multiple interfaces joined to the same multicast group.
	var seenMu sync.Mutex
	seenRing := make(map[uint64]struct{}, 512)
	var seenOrder []uint64

	buf := make([]byte, MaxWirePacketSize+64)
	for {
		n, _, err := mr.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		if n < HeaderSize+GCMTagSize {
			continue
		}
		hdr, decErr := DecodeHeader(buf[:n])
		if decErr != nil {
			continue
		}
		if mr.streamID != 0 && hdr.StreamID != mr.streamID {
			continue
		}

		dedupKey := (uint64(hdr.Flags&FlagFEC) << 40) | (uint64(hdr.FECIndex) << 32) | uint64(hdr.SeqNum)
		seenMu.Lock()
		if _, dup := seenRing[dedupKey]; dup {
			seenMu.Unlock()
			continue
		}
		if len(seenOrder) >= 512 {
			delete(seenRing, seenOrder[0])
			seenOrder = seenOrder[1:]
		}
		seenRing[dedupKey] = struct{}{}
		seenOrder = append(seenOrder, dedupKey)
		seenMu.Unlock()

		if ShouldDropImpaired(mr.impairment) {
			continue
		}

		pktCopy := append([]byte(nil), buf[:n]...)
		if delay := SampleJitterDelay(mr.impairment); delay > 0 {
			time.AfterFunc(delay, func() {
				if ctx.Err() == nil {
					onPacket(pktCopy)
				}
			})
		} else {
			onPacket(pktCopy)
		}
	}
}

// Close closes the underlying UDP multicast socket.
func (mr *MulticastReceiver) Close() error {
	return mr.conn.Close()
}

// ShouldDropImpaired simulates uniform random packet loss when LossPercent > 0.
func ShouldDropImpaired(cfg ImpairmentConfig) bool {
	if cfg.LossPercent <= 0 {
		return false
	}
	if cfg.LossPercent >= 100 {
		return true
	}
	return rand.Float64()*100.0 < cfg.LossPercent
}

// SampleJitterDelay samples a random artificial transit delay in [0, MaxJitter].
func SampleJitterDelay(cfg ImpairmentConfig) time.Duration {
	if cfg.MaxJitter <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(cfg.MaxJitter) + 1))
}
