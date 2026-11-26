package livestream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	MimeCrocMJPEG = "video/x-croc-mjpeg"
	MimeWebM      = "video/webm"
	MimeMPEGTS    = "video/mp2t"
)

// EmitFrameFunc delivers one access unit from a media source into the live broadcaster.
type EmitFrameFunc func(data []byte, flags uint8, timestampMS uint32) error

// DetectMimeType infers the wire media container from a file extension.
func DetectMimeType(filename string) string {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".webm":
		return MimeWebM
	case ".ts", ".mts", ".m2ts":
		return MimeMPEGTS
	case ".mjpg", ".mjpeg":
		return MimeCrocMJPEG
	default:
		return MimeMPEGTS
	}
}

// StreamSyntheticDemo generates a real-time 24 FPS animated telemetry test card
// in pure Go (zero FFmpeg dependency) with keyframe/delta GOP structure.
func StreamSyntheticDemo(ctx context.Context, title string, fps int, emit EmitFrameFunc) error {
	if fps <= 0 || fps > 60 {
		fps = 24
	}
	if title == "" {
		title = "CROCODILE LIVE E2EE"
	}
	configJSON, _ := json.Marshal(map[string]any{
		"codec":  "mjpeg",
		"width":  640,
		"height": 360,
		"fps":    fps,
		"title":  title,
	})
	if err := emit(configJSON, FlagConfig, 0); err != nil {
		return err
	}

	const width, height = 640, 360
	rgba := image.NewRGBA(image.Rect(0, 0, width, height))
	interval := time.Second / time.Duration(fps)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	started := time.Now()
	var frameNum uint64
	var jpegBuf bytes.Buffer

	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			elapsed := now.Sub(started)
			tsMS := uint32(elapsed / time.Millisecond)
			isKey := frameNum%uint64(fps) == 0

			renderTelemetryFrame(rgba, title, frameNum, tsMS, isKey)
			jpegBuf.Reset()
			quality := 72
			if isKey {
				quality = 84
			}
			if err := jpeg.Encode(&jpegBuf, rgba, &jpeg.Options{Quality: quality}); err != nil {
				return err
			}

			flags := FlagDroppable
			if isKey {
				flags = FlagKeyframe
			}
			payload := append([]byte(nil), jpegBuf.Bytes()...)
			if err := emit(payload, flags, tsMS); err != nil {
				return err
			}
			frameNum++
		}
	}
}

// StreamMediaFile reads a .webm or .ts media file at paced real-time bitrate,
// optionally looping seamlessly for continuous broadcast testing.
func StreamMediaFile(ctx context.Context, path string, loop bool, bitrateKbps int, emit EmitFrameFunc) error {
	mime := DetectMimeType(path)
	if bitrateKbps <= 0 {
		bitrateKbps = 2500
	}
	started := time.Now()
	sentInit := false

	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("open stream media %q: %w", path, err)
		}

		var streamErr error
		if mime == MimeWebM {
			streamErr = streamWebMOnce(ctx, f, started, bitrateKbps, !sentInit, emit)
			sentInit = true
		} else {
			streamErr = streamMPEGTSOnce(ctx, f, started, bitrateKbps, emit)
		}
		_ = f.Close()
		if streamErr != nil {
			return streamErr
		}
		if !loop || ctx.Err() != nil {
			return nil
		}
	}
}

// StreamReader paces an arbitrary stdin/FFmpeg pipe as MPEG-TS or WebM packets.
func StreamReader(ctx context.Context, r io.Reader, mime string, bitrateKbps int, emit EmitFrameFunc) error {
	if bitrateKbps <= 0 {
		bitrateKbps = 2500
	}
	started := time.Now()
	if mime == MimeWebM {
		return streamWebMOnce(ctx, r, started, bitrateKbps, true, emit)
	}
	return streamMPEGTSOnce(ctx, r, started, bitrateKbps, emit)
}

var webmClusterID = []byte{0x1F, 0x43, 0xB6, 0x75}

func streamWebMOnce(ctx context.Context, r io.Reader, started time.Time, bitrateKbps int, emitConfig bool, emit EmitFrameFunc) error {
	data, err := io.ReadAll(io.LimitReader(r, 256*1024*1024))
	if err != nil {
		return err
	}
	firstCluster := bytes.Index(data, webmClusterID)
	if firstCluster < 0 {
		ts := uint32(time.Since(started) / time.Millisecond)
		return emit(data, FlagKeyframe, ts)
	}
	if emitConfig && firstCluster > 0 {
		if err := emit(data[:firstCluster], FlagConfig, 0); err != nil {
			return err
		}
	}

	bytesPerSec := float64(bitrateKbps*1000) / 8.0
	pos := firstCluster
	for pos < len(data) {
		if ctx.Err() != nil {
			return nil
		}
		nextRel := bytes.Index(data[pos+4:], webmClusterID)
		end := len(data)
		if nextRel >= 0 {
			end = pos + 4 + nextRel
		}
		cluster := data[pos:end]
		pos = end

		// Emit cluster header slice as Keyframe and subsequent 16 KB slices as Droppable
		// while pacing according to target media bitrate.
		const sliceSize = 16 * 1024
		for offset := 0; offset < len(cluster); offset += sliceSize {
			if ctx.Err() != nil {
				return nil
			}
			sliceEnd := min(offset+sliceSize, len(cluster))
			chunk := cluster[offset:sliceEnd]
			flags := FlagDroppable
			if offset == 0 {
				flags = FlagKeyframe
			}
			ts := uint32(time.Since(started) / time.Millisecond)
			if err := emit(chunk, flags, ts); err != nil {
				return err
			}
			sleepDur := time.Duration(float64(len(chunk)) / bytesPerSec * float64(time.Second))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(min(max(sleepDur, 5*time.Millisecond), 250*time.Millisecond)):
			}
		}
	}
	return nil
}

func streamMPEGTSOnce(ctx context.Context, r io.Reader, started time.Time, bitrateKbps int, emit EmitFrameFunc) error {
	bytesPerSec := float64(bitrateKbps*1000) / 8.0
	buf := make([]byte, MaxPayloadSize)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			flags := classifyMPEGTSChunk(chunk)
			ts := uint32(time.Since(started) / time.Millisecond)
			if emitErr := emit(chunk, flags, ts); emitErr != nil {
				return emitErr
			}
			sleepDur := time.Duration(float64(n) / bytesPerSec * float64(time.Second))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(min(max(sleepDur, 2*time.Millisecond), 100*time.Millisecond)):
			}
		}
		if err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}
	}
}

func classifyMPEGTSChunk(chunk []byte) uint8 {
	flags := FlagDroppable
	for i := 0; i+188 <= len(chunk); i += 188 {
		pkt := chunk[i : i+188]
		if pkt[0] != 0x47 {
			continue
		}
		pid := (uint16(pkt[1]&0x1F) << 8) | uint16(pkt[2])
		// PID 0 is Program Association Table (PAT).
		if pid == 0 {
			flags = FlagKeyframe
		}
		afc := (pkt[3] >> 4) & 0x03
		// Check Adaptation Field Random Access Indicator (RAI bit 0x40).
		if (afc == 2 || afc == 3) && pkt[4] > 0 && (pkt[5]&0x40) != 0 {
			return FlagKeyframe
		}
	}
	// Fallback Annex-B H.264 SPS (0x67) or IDR slice (0x65) scan.
	if bytes.Contains(chunk, []byte{0x00, 0x00, 0x01, 0x67}) ||
		bytes.Contains(chunk, []byte{0x00, 0x00, 0x01, 0x65}) {
		return FlagKeyframe
	}
	return flags
}

// LocalPreviewServer exposes an instant loopback HTTP viewer for CLI `croc watch --preview`
// so users on machines without ffplay/mpv can inspect the decrypted live video and RFC 3550 stats.
type LocalPreviewServer struct {
	listener  net.Listener
	server    *http.Server
	mimeType  string
	statsFunc func() ReceiverStats

	mu          sync.RWMutex
	initSegment []byte
	latestJPEG  []byte
	subscribers map[chan []byte]struct{}
}

// StartLocalPreviewServer starts a localhost-only live preview web UI on an ephemeral port.
func StartLocalPreviewServer(ctx context.Context, listenAddr, mimeType string, statsFunc func() ReceiverStats) (*LocalPreviewServer, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	p := &LocalPreviewServer{
		listener:    ln,
		mimeType:    mimeType,
		statsFunc:   statsFunc,
		subscribers: make(map[chan []byte]struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleIndex)
	mux.HandleFunc("/stats.json", p.handleStats)
	mux.HandleFunc("/stream.mjpeg", p.handleMJPEG)
	mux.HandleFunc("/stream.media", p.handleMediaStream)
	p.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = p.server.Serve(ln)
	}()
	context.AfterFunc(ctx, func() { _ = p.Close() })
	return p, nil
}

// URL returns the local preview HTTP URL.
func (p *LocalPreviewServer) URL() string {
	return "http://" + p.listener.Addr().String()
}

// PushFrame feeds a decrypted media frame to connected browser preview tabs.
func (p *LocalPreviewServer) PushFrame(unit FrameUnit) {
	if len(unit.Data) == 0 {
		return
	}
	p.mu.Lock()
	if unit.Flags&FlagConfig != 0 {
		if p.mimeType == MimeWebM {
			p.initSegment = append([]byte(nil), unit.Data...)
		}
		p.mu.Unlock()
		return
	}
	if p.mimeType == MimeCrocMJPEG {
		p.latestJPEG = append([]byte(nil), unit.Data...)
	}
	for ch := range p.subscribers {
		select {
		case ch <- unit.Data:
		default:
		}
	}
	p.mu.Unlock()
}

// Close shuts down the local preview HTTP listener.
func (p *LocalPreviewServer) Close() error {
	return p.listener.Close()
}

func (p *LocalPreviewServer) handleStats(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	var st ReceiverStats
	if p.statsFunc != nil {
		st = p.statsFunc()
	}
	_ = json.NewEncoder(w).Encode(st)
}

func (p *LocalPreviewServer) handleMJPEG(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=crocframe")
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch := make(chan []byte, 32)
	p.mu.Lock()
	latest := p.latestJPEG
	p.subscribers[ch] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.subscribers, ch)
		p.mu.Unlock()
	}()

	writeJPEG := func(img []byte) error {
		if _, err := fmt.Fprintf(w, "--crocframe\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", len(img)); err != nil {
			return err
		}
		if _, err := w.Write(img); err != nil {
			return err
		}
		_, err := io.WriteString(w, "\r\n")
		flusher.Flush()
		return err
	}
	if len(latest) > 0 {
		_ = writeJPEG(latest)
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case frame := <-ch:
			if writeJPEG(frame) != nil {
				return
			}
		}
	}
}

func (p *LocalPreviewServer) handleMediaStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	contentType := p.mimeType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch := make(chan []byte, 128)
	p.mu.Lock()
	initSeg := p.initSegment
	p.subscribers[ch] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.subscribers, ch)
		p.mu.Unlock()
	}()
	if len(initSeg) > 0 {
		_, _ = w.Write(initSeg)
		flusher.Flush()
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case chunk := <-ch:
			if _, err := w.Write(chunk); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (p *LocalPreviewServer) handleIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	playerTag := `<img id="v" src="/stream.mjpeg" alt="Crocodile Live E2EE Stream" style="width:100%;border:1px solid #fff;display:block;background:#000" />`
	if p.mimeType == MimeWebM {
		playerTag = `<video id="v" src="/stream.media" autoplay muted controls playsinline style="width:100%;border:1px solid #fff;display:block;background:#000"></video>`
	} else if p.mimeType != MimeCrocMJPEG {
		playerTag = `<div style="padding:32px;border:1px solid #fff;text-align:center">Receiving encrypted ` + p.mimeType + ` stream — download or pipe via <code>/stream.media</code> or <code>--player ffplay</code></div>`
	}
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Crocodile Live Monitor</title>
<style>body{margin:0;padding:24px;background:#0d100d;color:#fff;font-family:ui-monospace,Consolas,monospace}
.wrap{max-width:860px;margin:0 auto;display:grid;gap:16px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.card{border:1px solid #3c443c;padding:10px 12px;background:#050605}.card small{display:block;color:#9aa39a;font-size:11px;text-transform:uppercase}.card strong{font-size:18px}</style></head>
<body><div class="wrap"><h2>CROCODILE E2EE LIVE MONITOR (%s)</h2>%s
<div class="grid" id="stats"></div></div>
<script>setInterval(async()=>{try{const r=await fetch('/stats.json');const s=await r.json();
document.getElementById('stats').innerHTML=[
['Viewers (1-N)',s.activeViewers||1],['Packets RX',s.packetsReceived],['FEC Healed',s.fecRecovered],
['Packets Lost',s.packetsLost],['RFC3550 Jitter',s.jitterMs+' ms'],['GOP ID','#'+s.lastGopId],
['Frames OK',s.framesAssembled],['SFU Shed',s.sfuDroppedForPeer||0]
].map(([k,v])=>'<div class="card"><small>'+k+'</small><strong>'+v+'</strong></div>').join('');}catch{}},400);</script></body></html>`, p.mimeType, playerTag)
}

// Minimalist built-in 5x7 bitmap font renderer for the zero-dependency synthetic live stream.
var bitmapGlyphs = map[rune][7]uint8{
	' ': {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	'-': {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	':': {0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00},
	'.': {0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06},
	'#': {0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00},
	'/': {0x01, 0x02, 0x04, 0x08, 0x10, 0x00, 0x00},
	'0': {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1': {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2': {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F},
	'3': {0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E},
	'4': {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5': {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6': {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8': {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9': {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	'A': {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B': {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C': {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D': {0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E},
	'E': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G': {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H': {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I': {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J': {0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C},
	'K': {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L': {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M': {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N': {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O': {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P': {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q': {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R': {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S': {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T': {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U': {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V': {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W': {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X': {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y': {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
}

func drawBitmapText(img *image.RGBA, x, y, scale int, text string, col color.RGBA) {
	upper := strings.ToUpper(text)
	cursorX := x
	for _, ch := range upper {
		glyph, ok := bitmapGlyphs[ch]
		if !ok {
			glyph = bitmapGlyphs['-']
		}
		for row := range 7 {
			bits := glyph[row]
			for bit := range 5 {
				if (bits & (1 << (4 - bit))) != 0 {
					for dy := range scale {
						for dx := range scale {
							px := cursorX + bit*scale + dx
							py := y + row*scale + dy
							if px >= 0 && px < img.Bounds().Dx() && py >= 0 && py < img.Bounds().Dy() {
								img.SetRGBA(px, py, col)
							}
						}
					}
				}
			}
		}
		cursorX += 6 * scale
	}
}

func renderTelemetryFrame(img *image.RGBA, title string, frameNum uint64, tsMS uint32, isKeyframe bool) {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	bg := color.RGBA{R: 12, G: 16, B: 12, A: 255}
	gridCol := color.RGBA{R: 26, G: 36, B: 26, A: 255}
	for y := range h {
		for x := range w {
			if x%40 == 0 || y%40 == 0 {
				img.SetRGBA(x, y, gridCol)
			} else {
				img.SetRGBA(x, y, bg)
			}
		}
	}

	// Animated green crocodile sine waveform across the frame
	phase := float64(tsMS) / 220.0
	waveCol := color.RGBA{R: 187, G: 214, B: 107, A: 255}
	for x := 24; x < w-24; x++ {
		norm := float64(x) / float64(w)
		yCenter := int(float64(h)*0.56 + 68.0*math.Sin(norm*4.0*math.Pi+phase)*math.Cos(norm*math.Pi-phase*0.4))
		for dy := -2; dy <= 2; dy++ {
			if yCenter+dy >= 0 && yCenter+dy < h {
				img.SetRGBA(x, yCenter+dy, waveCol)
			}
		}
	}

	// Moving sweep bar to visually reveal frame smoothness and low latency
	sweepX := 24 + int((frameNum*9)%uint64(w-48))
	sweepCol := color.RGBA{R: 82, G: 196, B: 120, A: 255}
	for y := 96; y < h-44; y++ {
		img.SetRGBA(sweepX, y, sweepCol)
		if sweepX+1 < w {
			img.SetRGBA(sweepX+1, y, sweepCol)
		}
	}

	// Header banner
	badgeCol := color.RGBA{R: 48, G: 72, B: 38, A: 255}
	if isKeyframe {
		badgeCol = color.RGBA{R: 187, G: 214, B: 107, A: 255}
	}
	for y := 16; y < 52; y++ {
		for x := 20; x < 168; x++ {
			img.SetRGBA(x, y, badgeCol)
		}
	}
	labelCol := color.RGBA{R: 255, G: 255, B: 255, A: 255}
	if isKeyframe {
		labelCol = color.RGBA{R: 12, G: 16, B: 12, A: 255}
		drawBitmapText(img, 30, 26, 2, "KEYFRAME I", labelCol)
	} else {
		drawBitmapText(img, 30, 26, 2, "DELTA P", labelCol)
	}

	white := color.RGBA{R: 235, G: 240, B: 230, A: 255}
	muted := color.RGBA{R: 155, G: 170, B: 150, A: 255}
	drawBitmapText(img, 184, 24, 2, title, white)
	drawBitmapText(img, 24, 68, 2, fmt.Sprintf("FRAME #%06d   PTS %02d:%02d.%03d", frameNum, (tsMS/60000)%60, (tsMS/1000)%60, tsMS%1000), waveCol)
	drawBitmapText(img, 24, h-28, 2, "AES-256-GCM AAD / XOR FEC / 1-TO-N SFU + MULTICAST", muted)
}
