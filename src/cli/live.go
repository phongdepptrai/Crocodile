package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/schollz/croc/v11/internal/cli"
	"github.com/schollz/croc/v11/src/codephrase"
	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/livestream"
	"github.com/schollz/croc/v11/src/publicrelay"
	"github.com/schollz/croc/v11/src/tcp"
	"github.com/schollz/croc/v11/src/termui"
	"github.com/schollz/croc/v11/src/utils"
	"github.com/skip2/go-qrcode"
)

func liveStreamCommand() *cli.Command {
	return &cli.Command{
		Name:        "stream",
		Aliases:     []string{"live"},
		Usage:       "broadcast 1-to-N end-to-end encrypted live video",
		Description: "stream a live video file, desktop screen, stdin pipe, or synthetic telemetry test card to N viewers via LAN UDP Multicast and Zero-Knowledge Relay SFU",
		ArgsUsage:   "[video-file (.webm, .ts)]",
		HelpName:    "croc stream",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "code", Aliases: []string{"c"}, Usage: "codephrase used to authenticate viewers (at least 6 characters)"},
			&cli.StringFlag{Name: "relays", Usage: "comma-separated relay addresses for multi-relay active-active broadcast", EnvVars: []string{"CROC_RELAYS"}},
			&cli.BoolFlag{Name: "demo", Usage: "broadcast built-in 24 FPS animated telemetry stream (no FFmpeg needed)"},
			&cli.BoolFlag{Name: "screen", Usage: "capture and broadcast live desktop screen via FFmpeg"},
			&cli.BoolFlag{Name: "loop", Usage: "loop media file continuously"},
			&cli.IntFlag{Name: "fps", Value: 24, Usage: "target frame rate for --demo or --screen"},
			&cli.IntFlag{Name: "bitrate", Value: 2500, Usage: "target stream bitrate in kbps"},
			&cli.IntFlag{Name: "fec", Value: livestream.DefaultFECGroupSize, Usage: "XOR FEC parity block size (0 disables FEC)"},
			&cli.StringFlag{Name: "multicast-addr", Value: livestream.DefaultMulticastAddr, Usage: "LAN IPv4 UDP multicast group:port"},
			&cli.BoolFlag{Name: "no-multicast", Usage: "disable LAN UDP multicast transmission"},
			&cli.StringFlag{Name: "title", Value: "Crocodile Live E2EE", Usage: "broadcast stream title"},
			&cli.StringFlag{Name: "web-url", Value: "http://localhost:5173", Usage: "base web URL for browser viewer link and QR code"},
			&cli.BoolFlag{Name: "qrcode", Aliases: []string{"qr"}, Usage: "display a scannable QR code for web viewers"},
		},
		Action: runLiveStream,
	}
}

func liveWatchCommand() *cli.Command {
	return &cli.Command{
		Name:        "watch",
		Usage:       "watch a 1-to-N encrypted live video broadcast",
		Description: "authenticate via PAKE and receive a live broadcast over LAN UDP Multicast or Zero-Knowledge Relay SFU with RFC 3550 jitter buffering and XOR FEC recovery",
		ArgsUsage:   "[codephrase]",
		HelpName:    "croc watch",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "relays", Usage: "comma-separated relay addresses for lowest-RTT selection and hitless failover", EnvVars: []string{"CROC_RELAYS"}},
			&cli.StringFlag{Name: "transport", Value: string(livestream.TransportHybrid), Usage: "viewer media path (auto, multicast, sfu)"},
			&cli.DurationFlag{Name: "jitter", Value: 180 * time.Millisecond, Usage: "playout jitter buffer target delay"},
			&cli.BoolFlag{Name: "no-peer-assist", Usage: "disable acting as an opportunistic P2P sender for nearby viewers"},
			&cli.BoolFlag{Name: "prefer-p2p", Usage: "eagerly offload media stream to any loop-free peer receiver in the room"},
			&cli.StringFlag{Name: "peer-bind", Value: "0.0.0.0:0", Usage: "bind address for local P2P re-stream listener"},
			&cli.IntFlag{Name: "max-peers", Value: 4, Usage: "maximum downstream peers served by this receiver"},
			&cli.BoolFlag{Name: "preview", Usage: "open a local loopback HTTP monitor to watch video and live network telemetry"},
			&cli.StringFlag{Name: "preview-bind", Value: "127.0.0.1:0", Usage: "bind address for --preview HTTP monitor"},
			&cli.StringFlag{Name: "player", Value: "", Usage: "external media player executable to pipe stream into (e.g. ffplay, mpv, vlc)"},
			&cli.StringFlag{Name: "record", Value: "", Usage: "save decrypted live stream to output file"},
			&cli.IntFlag{Name: "sim-loss", Value: 0, Usage: "simulate packet loss percentage (0-50) to benchmark FEC/NACK"},
			&cli.DurationFlag{Name: "sim-jitter", Value: 0, Usage: "simulate random network transit jitter (e.g. 40ms) to benchmark RFC 3550 buffer"},
		},
		Action: runLiveWatch,
	}
}

func resolveLiveStreamRelay(ctx context.Context, c *cli.Context, code string) (relayAddr string, embeddedCleanup func(), lanHint string, err error) {
	if strings.TrimSpace(c.String("relays")) != "" {
		first := strings.TrimSpace(strings.Split(c.String("relays"), ",")[0])
		return first, func() {}, "", nil
	}
	if c.IsSet("relay") {
		return strings.TrimSpace(c.String("relay")), func() {}, "", nil
	}
	if envRelay := strings.TrimSpace(os.Getenv("CROC_RELAY")); envRelay != "" {
		return envRelay, func() {}, "", nil
	}

	// Check if a local croc relay is already listening on 127.0.0.1:9009.
	const defaultLocal = "127.0.0.1:9009"
	if tcp.PingServer(defaultLocal) == nil {
		lanIP := utils.LocalIP()
		if lanIP != "" {
			lanHint = net.JoinHostPort(lanIP, "9009")
		}
		return defaultLocal, func() {}, lanHint, nil
	}

	// Start an embedded in-process Zero-Knowledge SFU Relay so `croc stream`
	// works immediately on any LAN/localhost without external setup.
	listenAddr := "0.0.0.0:9009"
	ln, listenErr := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if listenErr != nil {
		ln, listenErr = (&net.ListenConfig{}).Listen(ctx, "tcp", "0.0.0.0:0")
		if listenErr != nil {
			// Fall back to public relay pool if local socket binding is restricted.
			relays := publicrelay.Relays()
			idx, idxErr := codephrase.RelayIndex(code, len(relays))
			if idxErr != nil {
				return "", nil, "", idxErr
			}
			return relays[idx], func() {}, "", nil
		}
	}

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	relayCtx, cancelRelay := context.WithCancel(ctx)
	pass := determinePass(c)
	go func() {
		stopClose := context.AfterFunc(relayCtx, func() { _ = ln.Close() })
		defer stopClose()
		_ = tcp.RunWithListener(ln, pass, tcp.WithLogLevel("warn"))
	}()

	lanIP := utils.LocalIP()
	if lanIP != "" {
		lanHint = net.JoinHostPort(lanIP, port)
	}
	return net.JoinHostPort("127.0.0.1", port), cancelRelay, lanHint, nil
}

func resolveLiveWatchRelay(c *cli.Context, code string) (string, error) {
	if strings.TrimSpace(c.String("relays")) != "" {
		return strings.TrimSpace(strings.Split(c.String("relays"), ",")[0]), nil
	}
	if c.IsSet("relay") {
		return strings.TrimSpace(c.String("relay")), nil
	}
	if envRelay := strings.TrimSpace(os.Getenv("CROC_RELAY")); envRelay != "" {
		return envRelay, nil
	}
	if c.String("ip") != "" {
		ip := strings.TrimSpace(c.String("ip"))
		if _, _, splitErr := net.SplitHostPort(ip); splitErr != nil {
			ip = net.JoinHostPort(ip, "9009")
		}
		return ip, nil
	}
	const defaultLocal = "127.0.0.1:9009"
	if tcp.PingServer(defaultLocal) == nil {
		return defaultLocal, nil
	}
	relays := publicrelay.Relays()
	idx, err := codephrase.RelayIndex(code, len(relays))
	if err != nil {
		return "", err
	}
	return relays[idx], nil
}

func runLiveStream(c *cli.Context) error {
	setDebugLevel(c)
	comm.Socks5Proxy = c.String("socks5")
	comm.HttpProxy = c.String("connect")

	ctx, stopSignals := signal.NotifyContext(c.Context, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	secret := strings.TrimSpace(os.Getenv("CROC_SECRET"))
	if secret == "" {
		secret = strings.TrimSpace(c.String("code"))
	}
	if secret == "" {
		generated, err := codephrase.Generate()
		if err != nil {
			return err
		}
		secret = generated
	}
	if len(secret) < 6 {
		return codephrase.ErrCodeTooShort
	}

	relayAddr, cleanupRelay, lanHint, err := resolveLiveStreamRelay(ctx, c, secret)
	if err != nil {
		return err
	}
	defer cleanupRelay()

	inputFile := c.Args().First()
	useScreen := c.Bool("screen")
	useDemo := c.Bool("demo")
	hasPipedStdin := false
	if !c.Bool("ignore-stdin") && inputFile == "" && !useScreen && !useDemo {
		if stat, statErr := os.Stdin.Stat(); statErr == nil && (stat.Mode()&os.ModeCharDevice) == 0 {
			hasPipedStdin = true
		} else {
			useDemo = true
		}
	}

	mimeType := livestream.MimeCrocMJPEG
	sourceDesc := "Built-in 24 FPS Telemetry Test Card (Pure Go)"
	if useScreen {
		mimeType = livestream.MimeMPEGTS
		sourceDesc = "Desktop Screen Capture (FFmpeg MPEG-TS)"
	} else if inputFile != "" {
		if !utils.Exists(inputFile) {
			return fmt.Errorf("stream input file %q does not exist", inputFile)
		}
		mimeType = livestream.MimeMPEGTS
		mimeType = livestream.DetectMimeType(inputFile)
		sourceDesc = fmt.Sprintf("Media File (%s, %s)", inputFile, mimeType)
	} else if hasPipedStdin {
		mimeType = livestream.MimeMPEGTS
		sourceDesc = "Standard Input Pipe (MPEG-TS)"
	}

	mcastAddr := strings.TrimSpace(c.String("multicast-addr"))
	if c.Bool("no-multicast") {
		mcastAddr = ""
	}
	fecGroup := c.Int("fec")
	if fecGroup < 0 || fecGroup > 32 {
		return errors.New("--fec block size must be between 0 and 32")
	}

	relayPass := determinePass(c)
	var extraRelays []string
	if rawRelays := strings.TrimSpace(c.String("relays")); rawRelays != "" {
		extraRelays = strings.Split(rawRelays, ",")
	}
	broadcaster, err := livestream.StartBroadcaster(ctx, livestream.BroadcasterConfig{
		Code:           secret,
		RelayAddress:   relayAddr,
		RelayAddresses: extraRelays,
		RelayPassword:  relayPass,
		Curve:          c.String("curve"),
		MimeType:       mimeType,
		Title:          c.String("title"),
		FECGroupSize:   uint8(fecGroup),
		MulticastAddr:  mcastAddr,
	})
	if err != nil {
		return err
	}
	defer broadcaster.Close()

	output, colorEnabled := termui.Output(os.Stderr)
	fmt.Fprintln(output, termui.Emphasis("Crocodile 1-to-N Encrypted Live Broadcast Ready", colorEnabled))
	fmt.Fprintf(output, "  Source:        %s\n", sourceDesc)
	fmt.Fprintf(output, "  Code is:       %s\n", termui.Secret(secret, colorEnabled))
	fmt.Fprintf(output, "  Watch (local): %s\n", termui.Color("croc watch "+secret+" --preview", termui.Cyan, colorEnabled))
	if lanHint != "" {
		fmt.Fprintf(output, "  Watch (LAN):   %s\n", termui.Color(fmt.Sprintf("croc --relay %s watch %s --preview", lanHint, secret), termui.Cyan, colorEnabled))
	}
	webBase := strings.TrimRight(strings.TrimSpace(c.String("web-url")), "/")
	webWatchURL := webBase + "/#live?code=" + url.QueryEscape(secret)
	fmt.Fprintf(output, "  Watch (Web):   %s\n", webWatchURL)
	if mcastAddr != "" && broadcaster.Stats().MulticastReady {
		fmt.Fprintf(output, "  LAN Multicast: %s (MTU-safe CLIV + XOR FEC=%d)\n", mcastAddr, fecGroup)
	} else {
		fmt.Fprintf(output, "  Transport:     Zero-Knowledge Relay SFU (%s, XOR FEC=%d)\n", relayAddr, fecGroup)
	}
	if c.Bool("qrcode") {
		if qr, qrErr := qrcode.New(webWatchURL, qrcode.Medium); qrErr == nil {
			fmt.Fprintln(output)
			fmt.Fprint(output, qr.ToSmallString(false))
		}
	}
	fmt.Fprintln(output, "Press Ctrl-C to end the live broadcast.")

	// Live telemetry status ticker on stderr
	startedAt := time.Now()
	statusDone := make(chan struct{})
	defer close(statusDone)
	if !c.Bool("quiet") {
		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			var prevBytes uint64
			for {
				select {
				case <-statusDone:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					st := broadcaster.Stats()
					deltaBytes := st.BytesSent - prevBytes
					prevBytes = st.BytesSent
					mbps := float64(deltaBytes*8) / 1_000_000.0
					elapsed := time.Since(startedAt).Truncate(time.Second)
					fmt.Fprintf(
						os.Stderr,
						"\r  [LIVE %s | Relays: %d] Viewers: %d | GOP #%d | TX: %d pkts (%s) | %.2f Mbps | SFU Shed: %d   ",
						elapsed,
						st.ActiveRelays,
						st.ActiveViewers,
						st.CurrentGOPID,
						st.PacketsSent,
						utils.ByteCountDecimal(int64(st.BytesSent)),
						mbps,
						st.SFUDropped,
					)
				}
			}
		}()
	}

	var streamErr error
	switch {
	case useDemo:
		streamErr = livestream.StreamSyntheticDemo(ctx, c.String("title"), c.Int("fps"), broadcaster.BroadcastFrame)
	case useScreen:
		streamErr = streamDesktopScreenFFmpeg(ctx, c.Int("fps"), c.Int("bitrate"), broadcaster.BroadcastFrame)
	case inputFile != "":
		streamErr = livestream.StreamMediaFile(ctx, inputFile, c.Bool("loop"), c.Int("bitrate"), broadcaster.BroadcastFrame)
	case hasPipedStdin:
		streamErr = livestream.StreamReader(ctx, os.Stdin, mimeType, c.Int("bitrate"), broadcaster.BroadcastFrame)
	}

	if !c.Bool("quiet") {
		fmt.Fprintln(os.Stderr)
	}
	return streamErr
}

func runLiveWatch(c *cli.Context) error {
	setDebugLevel(c)
	comm.Socks5Proxy = c.String("socks5")
	comm.HttpProxy = c.String("connect")

	ctx, stopSignals := signal.NotifyContext(c.Context, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	secret := strings.TrimSpace(os.Getenv("CROC_SECRET"))
	if secret == "" && c.Args().Present() {
		secret = strings.Join(c.Args().Slice(), "-")
	}
	if secret == "" {
		input, err := utils.GetInputContext(ctx, "Enter live stream code: ")
		if err != nil {
			return err
		}
		secret = strings.TrimSpace(input)
	}
	if len(secret) < 6 {
		return codephrase.ErrCodeTooShort
	}

	mode := livestream.TransportPolicy(strings.ToLower(strings.TrimSpace(c.String("transport"))))
	switch mode {
	case livestream.TransportHybrid, livestream.TransportMulticast, livestream.TransportSFU:
	default:
		return fmt.Errorf("invalid --transport %q (choose auto, multicast, or sfu)", c.String("transport"))
	}

	relayAddr, err := resolveLiveWatchRelay(c, secret)
	if err != nil {
		return err
	}

	var recordFile *os.File
	if recordPath := strings.TrimSpace(c.String("record")); recordPath != "" {
		recordFile, err = os.Create(recordPath)
		if err != nil {
			return fmt.Errorf("create --record file: %w", err)
		}
		defer recordFile.Close()
	}

	var playerCmd *exec.Cmd
	var playerStdin io.WriteCloser
	if playerBin := strings.TrimSpace(c.String("player")); playerBin != "" {
		args := defaultPlayerStdinArgs(playerBin)
		playerCmd = exec.CommandContext(ctx, playerBin, args...)
		playerStdin, err = playerCmd.StdinPipe()
		if err != nil {
			return fmt.Errorf("open player stdin: %w", err)
		}
		if err := playerCmd.Start(); err != nil {
			return fmt.Errorf("start player %q: %w", playerBin, err)
		}
		defer func() {
			_ = playerStdin.Close()
			_ = playerCmd.Wait()
		}()
	}

	var preview *livestream.LocalPreviewServer
	var latestStats livestream.ReceiverStats
	output, colorEnabled := termui.Output(os.Stderr)

	var extraWatchRelays []string
	if rawRelays := strings.TrimSpace(c.String("relays")); rawRelays != "" {
		extraWatchRelays = strings.Split(rawRelays, ",")
	}
	err = livestream.RunViewer(ctx, livestream.ViewerConfig{
		Code:              secret,
		RelayAddress:      relayAddr,
		RelayAddresses:    extraWatchRelays,
		RelayPassword:     determinePass(c),
		Curve:             c.String("curve"),
		Transport:         mode,
		JitterTarget:      c.Duration("jitter"),
		DisablePeerAssist: c.Bool("no-peer-assist"),
		PreferP2P:         c.Bool("prefer-p2p"),
		PeerBindAddr:      c.String("peer-bind"),
		MaxPeerChildren:   c.Int("max-peers"),
		Impairment: livestream.ImpairmentConfig{
			LossPercent: float64(c.Int("sim-loss")),
			MaxJitter:   c.Duration("sim-jitter"),
		},
		OnWelcome: func(welcome livestream.StreamWelcome, initialPath string) {
			if c.Bool("preview") {
				srv, srvErr := livestream.StartLocalPreviewServer(
					ctx,
					c.String("preview-bind"),
					welcome.MimeType,
					func() livestream.ReceiverStats { return latestStats },
				)
				if srvErr == nil {
					preview = srv
				}
			}
			if !c.Bool("quiet") && !c.Bool("stdout") {
				fmt.Fprintf(output, "Connected to %s (%s, E2EE verified via PAKE)\n", termui.Emphasis(welcome.Title, colorEnabled), welcome.MimeType)
				if preview != nil {
					fmt.Fprintf(output, "  Live Preview UI: %s\n", termui.Color(preview.URL(), termui.Cyan, colorEnabled))
				}
				if c.Int("sim-loss") > 0 || c.Duration("sim-jitter") > 0 {
					fmt.Fprintf(output, "  Impairment Sim:  loss=%d%% jitter=%s\n", c.Int("sim-loss"), c.Duration("sim-jitter"))
				}
			}
		},
		OnFrame: func(unit livestream.FrameUnit) error {
			if preview != nil {
				preview.PushFrame(unit)
			}
			if unit.Flags&livestream.FlagConfig != 0 && unit.Data != nil && strings.HasPrefix(string(unit.Data), "{") {
				// JSON config header used by x-croc-mjpeg is metadata rather than raw media bytes.
				return nil
			}
			if recordFile != nil && len(unit.Data) > 0 {
				if _, wErr := recordFile.Write(unit.Data); wErr != nil {
					return wErr
				}
			}
			if playerStdin != nil && len(unit.Data) > 0 {
				if _, wErr := playerStdin.Write(unit.Data); wErr != nil {
					return wErr
				}
			}
			if c.Bool("stdout") && len(unit.Data) > 0 {
				if _, wErr := os.Stdout.Write(unit.Data); wErr != nil {
					return wErr
				}
			}
			return nil
		},
		OnStats: func(st livestream.ReceiverStats, path string) {
			latestStats = st
			if !c.Bool("quiet") && !c.Bool("stdout") {
				fmt.Fprintf(
					os.Stderr,
					"\r  [%s] Viewers: %d | P2P Kids: %d | RX: %d pkts | FEC: %d | Lost: %d | Jitter: %.2f ms | Frames: %d   ",
					path,
					max(st.ActiveViewers, 1),
					st.DownstreamPeers,
					st.PacketsReceived,
					st.FECRecovered,
					st.PacketsLost,
					st.JitterMS,
					st.FramesAssembled,
				)
			}
		},
	})

	if preview != nil {
		_ = preview.Close()
	}
	if !c.Bool("quiet") && !c.Bool("stdout") {
		fmt.Fprintln(os.Stderr)
	}
	return err
}

func defaultPlayerStdinArgs(playerBin string) []string {
	lower := strings.ToLower(playerBin)
	switch {
	case strings.Contains(lower, "ffplay"):
		return []string{"-fflags", "nobuffer", "-flags", "low_delay", "-i", "pipe:0"}
	case strings.Contains(lower, "mpv"):
		return []string{"--profile=low-latency", "--no-cache", "-"}
	default:
		return []string{"-"}
	}
}

func streamDesktopScreenFFmpeg(ctx context.Context, fps, bitrateKbps int, emit livestream.EmitFrameFunc) error {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		return errors.New("ffmpeg was not found on PATH (use `croc stream --demo` for built-in zero-dependency live video, or install ffmpeg)")
	}
	if fps <= 0 {
		fps = 24
	}
	if bitrateKbps <= 0 {
		bitrateKbps = 2500
	}
	fpsStr := strconv.Itoa(fps)
	brStr := strconv.Itoa(bitrateKbps) + "k"

	var args []string
	switch runtime.GOOS {
	case "windows":
		args = []string{"-loglevel", "error", "-f", "gdigrab", "-framerate", fpsStr, "-i", "desktop"}
	case "darwin":
		args = []string{"-loglevel", "error", "-f", "avfoundation", "-framerate", fpsStr, "-i", "1:none"}
	default:
		display := os.Getenv("DISPLAY")
		if display == "" {
			display = ":0.0"
		}
		args = []string{"-loglevel", "error", "-f", "x11grab", "-framerate", fpsStr, "-i", display}
	}
	args = append(args,
		"-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2",
		"-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency",
		"-pix_fmt", "yuv420p", "-g", fpsStr, "-b:v", brStr,
		"-f", "mpegts", "pipe:1",
	)

	cmd := exec.CommandContext(ctx, "ffmpeg", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start ffmpeg screen capture: %w", err)
	}
	streamErr := livestream.StreamReader(ctx, stdout, livestream.MimeMPEGTS, bitrateKbps*2, emit)
	_ = cmd.Wait()
	return streamErr
}
