import { useEffect, useRef, useState } from "react";
import {
  Activity,
  Camera,
  Check,
  Copy,
  Monitor,
  Play,
  Radio,
  ShieldCheck,
  Sliders,
  Users,
  X,
} from "lucide-react";
import { formatBytes } from "./protocol/bytes";
import {
  LIVE_FLAG_CONFIG,
  LIVE_FLAG_DROPPABLE,
  LIVE_FLAG_KEYFRAME,
  LiveBroadcasterSession,
  LiveViewerSession,
  MIME_CROC_MJPEG,
  MIME_WEBM,
  type LiveBroadcasterStats,
  type LiveFrameUnit,
  type LiveReceiverStats,
  type LiveStreamWelcome,
} from "./protocol/live";
import type { TransferSettings } from "./protocol/types";
import { ShareQRCode } from "./share-qr";

type Props = {
  initialCode?: string;
  settings: TransferSettings;
  onActiveChange(active: boolean): void;
};

type Mode = "watch" | "broadcast";
type BroadcastSource = "demo" | "screen" | "camera";

export default function LivePanel({
  initialCode = "",
  settings,
  onActiveChange,
}: Props) {
  const [mode, setMode] = useState<Mode>("watch");

  // Viewer state
  const [watchCode, setWatchCode] = useState(initialCode);
  const [watching, setWatching] = useState(false);
  const [watchStatus, setWatchStatus] = useState("");
  const [watchError, setWatchError] = useState("");
  const [welcome, setWelcome] = useState<LiveStreamWelcome>();
  const [rxStats, setRxStats] = useState<LiveReceiverStats>();
  const [bitrateMbps, setBitrateMbps] = useState(0);
  const [simLoss, setSimLoss] = useState(0);
  const [simJitter, setSimJitter] = useState(0);
  const [mjpegURL, setMjpegURL] = useState("");

  // Broadcaster state
  const [source, setSource] = useState<BroadcastSource>("demo");
  const [streamTitle, setStreamTitle] = useState("Crocodile Live E2EE");
  const [fecGroup, setFecGroup] = useState(4);
  const [broadcasting, setBroadcasting] = useState(false);
  const [liveCode, setLiveCode] = useState("");
  const [txStats, setTxStats] = useState<LiveBroadcasterStats>();
  const [txError, setTxError] = useState("");
  const [copied, setCopied] = useState(false);

  const viewerRef = useRef<LiveViewerSession | null>(null);
  const broadcasterRef = useRef<LiveBroadcasterSession | null>(null);
  const prevBytesRef = useRef<{ bytes: number; time: number }>({ bytes: 0, time: 0 });
  const lastBlobURLRef = useRef("");
  const autoJoinedRef = useRef(false);

  const videoRef = useRef<HTMLVideoElement>(null);
  const previewCanvasRef = useRef<HTMLCanvasElement>(null);
  const mediaSourceRef = useRef<MediaSource | null>(null);
  const sourceBufferRef = useRef<SourceBuffer | null>(null);
  const mseQueueRef = useRef<Uint8Array[]>([]);
  const captureStopRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    viewerRef.current?.setImpairment({
      lossPercent: simLoss,
      maxJitterMs: simJitter,
    });
  }, [simLoss, simJitter]);

  useEffect(() => {
    if (initialCode && !autoJoinedRef.current) {
      autoJoinedRef.current = true;
      setWatchCode(initialCode);
      void startWatching(initialCode);
    }
    return () => {
      stopWatching();
      void stopBroadcasting();
    };
  }, []);

  function cleanupMediaPlayback() {
    if (lastBlobURLRef.current) {
      URL.revokeObjectURL(lastBlobURLRef.current);
      lastBlobURLRef.current = "";
    }
    setMjpegURL("");
    mseQueueRef.current = [];
    sourceBufferRef.current = null;
    mediaSourceRef.current = null;
    if (videoRef.current) {
      videoRef.current.removeAttribute("src");
      videoRef.current.load();
    }
  }

  function setupWebMMediaSource() {
    if (typeof MediaSource === "undefined" || !videoRef.current) return;
    const ms = new MediaSource();
    mediaSourceRef.current = ms;
    videoRef.current.src = URL.createObjectURL(ms);
    ms.addEventListener(
      "sourceopen",
      () => {
        const candidates = [
          'video/webm; codecs="vp8, opus"',
          'video/webm; codecs="vp8"',
          'video/webm; codecs="vp9, opus"',
        ];
        const supported = candidates.find((c) => MediaSource.isTypeSupported(c));
        if (!supported) return;
        const sb = ms.addSourceBuffer(supported);
        sb.mode = "sequence";
        sourceBufferRef.current = sb;
        const pump = () => {
          if (!sb.updating && mseQueueRef.current.length > 0 && ms.readyState === "open") {
            const next = mseQueueRef.current.shift()!;
            try {
              sb.appendBuffer(next.slice());
            } catch {
              // Ignore transient quota/decode error
            }
          }
        };
        sb.addEventListener("updateend", pump);
        pump();
        void videoRef.current?.play().catch(() => undefined);
      },
      { once: true },
    );
  }

  function handleIncomingFrame(unit: LiveFrameUnit, mime: string) {
    if (unit.data.byteLength === 0) return;
    if (mime === MIME_CROC_MJPEG) {
      if ((unit.flags & LIVE_FLAG_CONFIG) !== 0) return;
      const blob = new Blob([unit.data.slice()], { type: "image/jpeg" });
      const nextURL = URL.createObjectURL(blob);
      if (lastBlobURLRef.current) {
        URL.revokeObjectURL(lastBlobURLRef.current);
      }
      lastBlobURLRef.current = nextURL;
      setMjpegURL(nextURL);
      return;
    }

    if (mime.startsWith(MIME_WEBM)) {
      const sb = sourceBufferRef.current;
      if (sb && !sb.updating && mseQueueRef.current.length === 0) {
        try {
          sb.appendBuffer(unit.data.slice());
          void videoRef.current?.play().catch(() => undefined);
          return;
        } catch {
          // Queue fallback below
        }
      }
      if (mseQueueRef.current.length < 120) {
        mseQueueRef.current.push(unit.data.slice());
      }
    }
  }

  async function startWatching(explicitCode?: string) {
    const code = (explicitCode ?? watchCode).trim();
    if (code.length < 6 || watching) return;

    cleanupMediaPlayback();
    setWatching(true);
    setWatchError("");
    setWelcome(undefined);
    setRxStats(undefined);
    setBitrateMbps(0);
    prevBytesRef.current = { bytes: 0, time: performance.now() };
    onActiveChange(true);

    let activeMime = MIME_CROC_MJPEG;
    const session = new LiveViewerSession({
      code,
      settings,
      callbacks: {
        onStatus: setWatchStatus,
        onWelcome: (info) => {
          activeMime = info.mimeType;
          setWelcome(info);
          if (info.mimeType.startsWith(MIME_WEBM)) {
            setupWebMMediaSource();
          }
        },
        onFrame: (unit) => handleIncomingFrame(unit, activeMime),
        onStats: (st) => {
          setRxStats(st);
          const now = performance.now();
          const elapsedSec = (now - prevBytesRef.current.time) / 1000;
          if (elapsedSec >= 0.8) {
            const deltaBytes = st.bytesDecrypted - prevBytesRef.current.bytes;
            prevBytesRef.current = { bytes: st.bytesDecrypted, time: now };
            setBitrateMbps(Math.max(0, (deltaBytes * 8) / (elapsedSec * 1_000_000)));
          }
        },
        onEnded: () => {
          setWatchStatus("Live broadcast ended by host.");
          setWatching(false);
          onActiveChange(false);
        },
        onError: (msg) => {
          setWatchError(msg);
          setWatching(false);
          onActiveChange(false);
        },
      },
    });
    session.setImpairment({ lossPercent: simLoss, maxJitterMs: simJitter });
    viewerRef.current = session;
    await session.run();
  }

  function stopWatching() {
    viewerRef.current?.stop();
    viewerRef.current = null;
    cleanupMediaPlayback();
    setWatching(false);
    setWatchStatus("");
    onActiveChange(false);
  }

  async function startBroadcasting() {
    if (broadcasting) return;
    setTxError("");
    setTxStats(undefined);
    setBroadcasting(true);
    onActiveChange(true);

    try {
      let mediaStream: MediaStream | undefined;
      if (source === "screen") {
        mediaStream = await navigator.mediaDevices.getDisplayMedia({
          video: { frameRate: 24 },
          audio: false,
        });
      } else if (source === "camera") {
        mediaStream = await navigator.mediaDevices.getUserMedia({
          video: { width: 640, height: 360, frameRate: 24 },
          audio: false,
        });
      }

      const session = new LiveBroadcasterSession({
        title: streamTitle.trim() || "Crocodile Web Broadcast",
        mimeType: MIME_CROC_MJPEG,
        fecGroupSize: fecGroup,
        settings,
        onStats: setTxStats,
        onError: (msg) => {
          setTxError(msg);
          void stopBroadcasting();
        },
      });
      broadcasterRef.current = session;
      const { code } = await session.start();
      setLiveCode(code);

      const canvas = previewCanvasRef.current;
      if (!canvas) throw new Error("Broadcast canvas unavailable");
      canvas.width = 640;
      canvas.height = 360;
      const ctx2d = canvas.getContext("2d")!;

      let hiddenVideo: HTMLVideoElement | undefined;
      if (mediaStream) {
        hiddenVideo = document.createElement("video");
        hiddenVideo.muted = true;
        hiddenVideo.playsInline = true;
        hiddenVideo.srcObject = mediaStream;
        await hiddenVideo.play();
      }

      let frameNum = 0;
      const startedAt = performance.now();
      const fps = 20;

      await session.broadcastFrame(
        new TextEncoder().encode(
          JSON.stringify({ codec: "mjpeg", width: 640, height: 360, fps }),
        ),
        LIVE_FLAG_CONFIG,
        0,
      );

      const timer = window.setInterval(() => {
        const tsMs = Math.floor(performance.now() - startedAt);
        const isKeyframe = frameNum % fps === 0;
        if (hiddenVideo && hiddenVideo.readyState >= 2) {
          ctx2d.drawImage(hiddenVideo, 0, 0, 640, 360);
          ctx2d.fillStyle = "rgba(0,0,0,0.65)";
          ctx2d.fillRect(12, 12, 260, 28);
          ctx2d.fillStyle = "#bbd66b";
          ctx2d.font = "12px monospace";
          ctx2d.fillText(
            `${isKeyframe ? "[I-KEY]" : "[P-DLT]"} #${frameNum}  ${(tsMs / 1000).toFixed(2)}s`,
            20,
            30,
          );
        } else {
          drawDemoCanvasFrame(ctx2d, streamTitle, frameNum, tsMs, isKeyframe);
        }

        canvas.toBlob(
          (blob) => {
            if (!blob) return;
            void blob.arrayBuffer().then((ab) => {
              const flags = isKeyframe ? LIVE_FLAG_KEYFRAME : LIVE_FLAG_DROPPABLE;
              void session.broadcastFrame(new Uint8Array(ab), flags, tsMs);
            });
          },
          "image/jpeg",
          isKeyframe ? 0.82 : 0.68,
        );
        frameNum += 1;
      }, Math.round(1000 / fps));

      captureStopRef.current = () => {
        window.clearInterval(timer);
        mediaStream?.getTracks().forEach((track) => track.stop());
      };
    } catch (err) {
      setTxError(err instanceof Error ? err.message : String(err));
      setBroadcasting(false);
      onActiveChange(false);
    }
  }

  async function stopBroadcasting() {
    captureStopRef.current?.();
    captureStopRef.current = null;
    await broadcasterRef.current?.stop();
    broadcasterRef.current = null;
    setBroadcasting(false);
    setLiveCode("");
    onActiveChange(false);
  }

  const shareURL = liveCode
    ? `${window.location.origin}/#live?code=${encodeURIComponent(liveCode)}`
    : "";

  return (
    <section className="live-workspace" aria-label="Encrypted 1-to-N Live Video">
      <div className="panel live-panel">
        <div className="panel-heading">
          <span className="step">
            <Radio aria-hidden="true" />
          </span>
          <div>
            <h2>Live Stream (1-to-N E2EE)</h2>
            <p>
              Zero-Knowledge SFU + LAN UDP Multicast with AES-256-GCM AAD, Block XOR
              FEC, and RFC 3550 Jitter Buffer.
            </p>
          </div>
        </div>

        <div className="live-mode-tabs" role="tablist" aria-label="Live stream mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "watch"}
            className={mode === "watch" ? "active" : ""}
            disabled={watching || broadcasting}
            onClick={() => setMode("watch")}
          >
            <Play aria-hidden="true" /> Watch stream
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "broadcast"}
            className={mode === "broadcast" ? "active" : ""}
            disabled={watching || broadcasting}
            onClick={() => setMode("broadcast")}
          >
            <Radio aria-hidden="true" /> Broadcast live
          </button>
        </div>

        {mode === "watch" ? (
          <div className="live-section">
            {!watching && (
              <form
                className="live-join-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void startWatching();
                }}
              >
                <label className="field-label" htmlFor="live-watch-code">
                  Live stream code
                </label>
                <input
                  id="live-watch-code"
                  value={watchCode}
                  placeholder="word-word-word"
                  spellCheck={false}
                  autoComplete="off"
                  onChange={(e) => setWatchCode(e.target.value.replace(/\s+/g, "-"))}
                />
                <button
                  type="submit"
                  className="primary-button"
                  disabled={watchCode.trim().length < 6}
                >
                  <Play aria-hidden="true" /> Join live broadcast
                </button>
              </form>
            )}

            {watchError && (
              <p className="live-error" role="alert">
                {watchError}
              </p>
            )}
            {watchStatus && !watchError && (
              <p className="live-status">
                <ShieldCheck aria-hidden="true" /> {watchStatus}
                {welcome ? ` — ${welcome.title} (${welcome.mimeType})` : ""}
              </p>
            )}

            {watching && (
              <>
                <div className="live-stage">
                  {welcome?.mimeType === MIME_CROC_MJPEG ? (
                    mjpegURL ? (
                      <img
                        src={mjpegURL}
                        alt={welcome.title}
                        className="live-video-frame"
                      />
                    ) : (
                      <div className="live-placeholder">
                        Waiting for GOP Keyframe…
                      </div>
                    )
                  ) : (
                    <video
                      ref={videoRef}
                      className="live-video-frame"
                      controls
                      autoPlay
                      playsInline
                    />
                  )}
                </div>

                <div className="live-telemetry-grid" aria-label="Network telemetry">
                  <div>
                    <small>Viewers (1-N)</small>
                    <strong>{rxStats?.activeViewers ?? 1}</strong>
                  </div>
                  <div>
                    <small>Bitrate</small>
                    <strong>{bitrateMbps.toFixed(2)} Mbps</strong>
                  </div>
                  <div>
                    <small>Packets RX</small>
                    <strong>{rxStats?.packetsReceived ?? 0}</strong>
                  </div>
                  <div>
                    <small>XOR FEC Healed</small>
                    <strong>{rxStats?.fecRecovered ?? 0}</strong>
                  </div>
                  <div>
                    <small>Lost / Reordered</small>
                    <strong>
                      {rxStats?.packetsLost ?? 0} / {rxStats?.packetsReordered ?? 0}
                    </strong>
                  </div>
                  <div>
                    <small>RFC 3550 Jitter</small>
                    <strong>{(rxStats?.jitterMs ?? 0).toFixed(2)} ms</strong>
                  </div>
                  <div>
                    <small>GOP / Seq</small>
                    <strong>
                      #{rxStats?.lastGopId ?? 0} / {rxStats?.lastSeqNum ?? 0}
                    </strong>
                  </div>
                  <div>
                    <small>SFU Shed</small>
                    <strong>{rxStats?.sfuDroppedForPeer ?? 0}</strong>
                  </div>
                </div>

                <div className="live-chaos-box">
                  <div className="live-chaos-header">
                    <Sliders aria-hidden="true" />
                    <span>Network Impairment Lab (Test XOR FEC & Jitter Buffer live)</span>
                  </div>
                  <div className="live-chaos-controls">
                    <label>
                      <span>Simulated Packet Loss: {simLoss}%</span>
                      <input
                        type="range"
                        min={0}
                        max={25}
                        step={1}
                        value={simLoss}
                        onChange={(e) => setSimLoss(Number(e.target.value))}
                      />
                    </label>
                    <label>
                      <span>Simulated Transit Jitter: {simJitter} ms</span>
                      <input
                        type="range"
                        min={0}
                        max={120}
                        step={5}
                        value={simJitter}
                        onChange={(e) => setSimJitter(Number(e.target.value))}
                      />
                    </label>
                  </div>
                </div>

                <button
                  type="button"
                  className="primary-button inverted"
                  onClick={stopWatching}
                >
                  <X aria-hidden="true" /> Leave stream
                </button>
              </>
            )}
          </div>
        ) : (
          <div className="live-section">
            {!broadcasting && (
              <div className="live-broadcast-setup">
                <label className="field-label" htmlFor="live-title-input">
                  Broadcast title
                </label>
                <input
                  id="live-title-input"
                  value={streamTitle}
                  onChange={(e) => setStreamTitle(e.target.value)}
                />

                <div className="live-source-grid">
                  <button
                    type="button"
                    className={source === "demo" ? "active" : ""}
                    onClick={() => setSource("demo")}
                  >
                    <Activity aria-hidden="true" /> Telemetry Pattern
                  </button>
                  <button
                    type="button"
                    className={source === "screen" ? "active" : ""}
                    onClick={() => setSource("screen")}
                  >
                    <Monitor aria-hidden="true" /> Share Screen
                  </button>
                  <button
                    type="button"
                    className={source === "camera" ? "active" : ""}
                    onClick={() => setSource("camera")}
                  >
                    <Camera aria-hidden="true" /> Webcam
                  </button>
                </div>

                <label className="field-label" htmlFor="fec-select">
                  XOR FEC Parity Block Size: {fecGroup === 0 ? "Off" : `${fecGroup} data + 1 parity`}
                </label>
                <input
                  id="fec-select"
                  type="range"
                  min={0}
                  max={8}
                  step={2}
                  value={fecGroup}
                  onChange={(e) => setFecGroup(Number(e.target.value))}
                />

                <button
                  type="button"
                  className="primary-button"
                  onClick={() => void startBroadcasting()}
                >
                  <Radio aria-hidden="true" /> Start 1-to-N E2EE Broadcast
                </button>
              </div>
            )}

            {txError && (
              <p className="live-error" role="alert">
                {txError}
              </p>
            )}

            <canvas
              ref={previewCanvasRef}
              className={broadcasting ? "live-video-frame" : "visually-hidden"}
            />

            {broadcasting && liveCode && (
              <>
                <div className="live-share-box">
                  <div>
                    <small>Stream Code (share with N viewers)</small>
                    <strong className="live-code-badge">{liveCode}</strong>
                    <code>croc watch {liveCode} --preview</code>
                    <div className="live-share-actions">
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() => {
                          void navigator.clipboard.writeText(shareURL);
                          setCopied(true);
                          window.setTimeout(() => setCopied(false), 1800);
                        }}
                      >
                        {copied ? <Check /> : <Copy />}
                        {copied ? "Copied link" : "Copy viewer link"}
                      </button>
                    </div>
                  </div>
                  <ShareQRCode value={shareURL} description="Scan to watch live stream" />
                </div>

                <div className="live-telemetry-grid">
                  <div>
                    <small>
                      <Users aria-hidden="true" /> Active Viewers
                    </small>
                    <strong>{txStats?.activeViewers ?? 0}</strong>
                  </div>
                  <div>
                    <small>Current GOP</small>
                    <strong>#{txStats?.currentGopId ?? 0}</strong>
                  </div>
                  <div>
                    <small>Packets TX</small>
                    <strong>{txStats?.packetsSent ?? 0}</strong>
                  </div>
                  <div>
                    <small>Encrypted TX</small>
                    <strong>{formatBytes(txStats?.bytesSent ?? 0)}</strong>
                  </div>
                </div>

                <button
                  type="button"
                  className="primary-button inverted"
                  onClick={() => void stopBroadcasting()}
                >
                  <X aria-hidden="true" /> End broadcast
                </button>
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

function drawDemoCanvasFrame(
  ctx: CanvasRenderingContext2D,
  title: string,
  frameNum: number,
  tsMs: number,
  isKeyframe: boolean,
) {
  const w = 640;
  const h = 360;
  ctx.fillStyle = "#0c100c";
  ctx.fillRect(0, 0, w, h);

  ctx.strokeStyle = "#1c261c";
  ctx.lineWidth = 1;
  for (let x = 0; x < w; x += 40) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, h);
    ctx.stroke();
  }
  for (let y = 0; y < h; y += 40) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  ctx.strokeStyle = "#bbd66b";
  ctx.lineWidth = 3;
  ctx.beginPath();
  const phase = tsMs / 220;
  for (let x = 24; x < w - 24; x += 2) {
    const norm = x / w;
    const y =
      h * 0.56 +
      65 * Math.sin(norm * Math.PI * 4 + phase) * Math.cos(norm * Math.PI - phase * 0.4);
    if (x === 24) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.stroke();

  const sweepX = 24 + ((frameNum * 9) % (w - 48));
  ctx.fillStyle = "#52c478";
  ctx.fillRect(sweepX, 88, 3, h - 128);

  ctx.fillStyle = isKeyframe ? "#bbd66b" : "#2f4627";
  ctx.fillRect(20, 18, 132, 30);
  ctx.fillStyle = isKeyframe ? "#0c100c" : "#ffffff";
  ctx.font = "bold 13px monospace";
  ctx.fillText(isKeyframe ? "KEYFRAME [I]" : "DELTA [P]", 30, 38);

  ctx.fillStyle = "#ffffff";
  ctx.font = "bold 16px monospace";
  ctx.fillText(title, 168, 39);

  ctx.fillStyle = "#bbd66b";
  ctx.font = "14px monospace";
  ctx.fillText(
    `FRAME #${String(frameNum).padStart(6, "0")}   PTS ${(tsMs / 1000).toFixed(3)}s`,
    22,
    72,
  );

  ctx.fillStyle = "#9aa59a";
  ctx.font = "12px monospace";
  ctx.fillText("CLIV v1 • AES-256-GCM AAD • BLOCK XOR FEC • 1-TO-N SFU", 22, h - 16);
}
