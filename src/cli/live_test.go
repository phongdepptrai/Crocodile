package cli

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/tcp"
)

func TestLiveStreamAndWatchCLIEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAddr := ln.Addr().String()
	go func() {
		_ = tcp.RunWithListener(ln, "cli-live-pass", tcp.WithLogLevel("error"))
	}()

	streamCtx, stopStream := context.WithCancel(ctx)
	defer stopStream()

	const code = "echo-foxtrot-golf"
	streamDone := make(chan error, 1)
	go func() {
		app := newApp()
		streamDone <- app.RunContext(streamCtx, []string{
			"croc",
			"--quiet",
			"--relay", relayAddr,
			"--pass", "cli-live-pass",
			"stream",
			"--demo",
			"--no-multicast",
			"--fps", "20",
			"--code", code,
		})
	}()

	// Give broadcaster a brief moment to register room on relay.
	time.Sleep(150 * time.Millisecond)

	recordPath := filepath.Join(t.TempDir(), "captured.mjpeg")
	watchCtx, stopWatch := context.WithTimeout(ctx, 900*time.Millisecond)
	defer stopWatch()

	watchApp := newApp()
	if err := watchApp.RunContext(watchCtx, []string{
		"croc",
		"--quiet",
		"--relay", relayAddr,
		"--pass", "cli-live-pass",
		"watch",
		"--transport", "sfu",
		"--sim-loss", "10",
		"--record", recordPath,
		code,
	}); err != nil && watchCtx.Err() == nil {
		t.Fatalf("croc watch failed: %v", err)
	}

	stopStream()
	<-streamDone

	captured, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatalf("read recorded stream: %v", err)
	}
	// Verify valid JPEG SOI marker (0xFF 0xD8) was decrypted and recorded under 10% packet loss!
	if !bytes.Contains(captured, []byte{0xFF, 0xD8}) {
		t.Fatalf("recorded stream (%d bytes) did not contain valid decrypted JPEG frames", len(captured))
	}
}
