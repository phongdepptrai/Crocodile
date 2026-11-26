# Crocodile 1-to-N Encrypted Live Video Streaming (`croc stream` / `croc watch`)

## 1. Motivation & Network Architecture

Standard `croc send` is engineered for **1-to-1 reliable file transfer** over TCP (`roomInfo` in `src/tcp/tcp.go` pairs exactly two sockets: `first` and `second`). Applying a 1-to-1 TCP file pipe to real-time 1-to-N video streaming introduces four classic networking bottlenecks:

1. **Sender Upload Amplification ($O(N)$ Unicast):** Streaming a 3 Mbps video to $N = 20$ receivers over unicast requires 60 Mbps of upstream bandwidth at the sender.
2. **TCP Head-of-Line (HoL) Blocking:** Under 2%–5% packet loss, TCP stalls delivery of all subsequent video frames while retransmitting an already-expired P-frame, causing playout latency to drift into seconds.
3. **Stream-Coupled Encryption:** Stream framing over TCP assumes reliable in-order byte delivery; over lossy UDP or frame-shedding relays, losing packet $k$ must never prevent decrypting packet $k+1$.
4. **Late-Joiner Black Screen & Slow-Consumer Contagion:** Viewers joining mid-stream need immediate codec headers (`SPS/PPS` or WebM `EBML Tracks`) plus the latest `I-Frame` (`Keyframe`), and one congested viewer must never stall healthy viewers.

Crocodile solves all four problems with the **`CLIV` v1 Real-Time Streaming Protocol**, combining **LAN IPv4 UDP Multicast** with a **Zero-Knowledge Relay SFU (Selective Forwarding Unit)**.

```mermaid
flowchart LR
    subgraph Broadcaster["Broadcaster (croc stream / Web Studio)"]
        SRC["Video Source (Demo / WebM / MPEG-TS / Screen)"] --> PKT["MTU Packetizer (<=1316B) + AES-256-GCM (AAD) + Block XOR FEC"]
    end

    PKT -->|"1 UDP Multicast Stream (239.255.77.88:9099)"| LAN["LAN Switch / Wi-Fi"]
    PKT -->|"1 Encrypted Upstream (live-sfu:<room>)"| SFU["Crocodile Zero-Knowledge SFU Relay"]

    LAN --> V1["LAN Viewer 1 (croc watch)"]
    LAN --> V2["LAN Viewer 2 (croc watch)"]

    SFU -->|"GOP Burst + Per-Peer Slow-Consumer Isolation"| V3["WAN CLI Viewer 3"]
    SFU -->|"WebSocket /ws Bridge"| V4["Browser Viewer 4..N (WebCrypto + MSE/Canvas)"]
```

---

## 2. Binary Wire Format (`CLIV` 24-Byte Header)

Every media and FEC packet carries a fixed **24-byte big-endian cleartext routing header** followed by an **AES-256-GCM ciphertext + 16-byte authentication tag**:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          Magic "CLIV"                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (1)  |     Flags     |           StreamID            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             GOPID             |            SeqNum             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         SeqNum (cont.)        |          TimestampMS          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      TimestampMS (cont.)      |            FrameID            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   FragIndex   |   FragTotal   |  FECGroupSize |   FECIndex    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             AES-256-GCM Ciphertext (<= 1316 bytes)            |
|                     + 16-byte GCM Auth Tag                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

* **MTU Alignment (`Zero IP Fragmentation`):** `MaxPayloadSize = 7 * 188 = 1316 bytes` (exact multiple of 188-byte MPEG-TS packets). A full data packet is `24 + 1316 + 16 = 1356 bytes`, and a full XOR FEC parity packet is `1398 bytes` — strictly under the `1400-byte` safe Internet/VPN UDP MTU.
* **Stateless Per-Packet AEAD + AAD:** Each packet derives a deterministic 96-bit nonce by XORing the 12-byte session `NonceSalt` with `(StreamID, Flags&FlagFEC, FECIndex, GOPID, SeqNum, FrameID)`. The 24-byte header is passed as **Additional Authenticated Data (`AAD`)** so relays can inspect `Flags` and `GOPID` for routing without possessing the key, while any bit modification in the header fails GCM verification.

---

## 3. Key Networking Mechanisms

### 3.1 Mutual SPAKE2 Group Key Distribution (`pakekey.PurposeLive`)
Viewers authenticate directly with the Broadcaster through multiplexed `SFUOpAuthReq` / `SFUOpAuthRes` control frames using identity-bound SPAKE2 (`croc/spake2/channel/v2`, purpose `"peer-live"`). Only after mutual key confirmation succeeds does the Broadcaster set `Authorized = 1` on the SFU and deliver the encrypted `StreamWelcome` (`StreamKey`, `NonceSalt`, `StreamID`, `MulticastAddr`).

### 3.2 Block XOR Forward Error Correction (`src/livestream/fec.go`)
For every $K$ data packets (default $K = 4$), `FECEncoder` computes an authenticated parity packet over length-prefixed wire packets `[uint16_be(len(W_i)) || W_i]`. Any single lost packet in a group of $K$ is reconstructed in **0 RTT** with exact header and payload length, then cryptographically verified via AES-GCM before entering the jitter buffer.

### 3.3 Playout Reorder Buffer, RFC 3550 Jitter & Deadline Selective NACK (`src/livestream/jitter.go`)
* Computes real-time inter-arrival jitter per **RFC 3550 Section 6.4.1**:
  $$J_i = J_{i-1} + \frac{|D(i-1, i)| - J_{i-1}}{16}$$
* Buffers out-of-order packets up to `--jitter` (default `180ms`), issuing rate-limited **Selective NACKs** answered directly from the **SFU 256-Packet Edge Retransmission Ring** (1-hop repair) or the Broadcaster.
* Once a missing delta packet's playout deadline expires, the buffer advances immediately to prevent Head-of-Line blocking.

### 3.4 Zero-Knowledge SFU: Instant GOP Catch-Up & Slow-Consumer Isolation (`src/tcp/live_sfu.go`)
* **GOP Cache:** The SFU caches `FlagConfig` packets and all packets of the active `GOPID` starting from the latest `FlagKeyframe`. Late-joining viewers receive an immediate burst upon PAKE authorization and render video in `< 200ms`.
* **Slow-Consumer Frame Shedding:** Each subscriber has an isolated ring queue. If a viewer's queue exceeds ~68% occupancy, the SFU drops `FlagDroppable` (P/B delta) packets for **only that viewer** until the next `GOPID` keyframe, keeping healthy viewers at full frame rate.
* **Hybrid LAN Multicast $\leftrightarrow$ SFU Failover:** In `--transport auto` mode, CLI viewers automatically switch to LAN UDP Multicast (`SFUOpSubMode = pause`) when multicast datagrams arrive, and seamlessly fail back to SFU forwarding if multicast stops for `> 1.2s`.

---

## 4. Quick Start & Classroom Demo Commands

### Terminal 1 — Start 1-to-N Encrypted Broadcast (Zero FFmpeg Needed)
```bash
croc stream --demo --qr
```
*(Or stream a `.webm` / `.ts` video file in a loop: `croc stream --loop lecture.webm`, or live desktop screen with FFmpeg: `croc stream --screen`)*

### Terminal 2, 3, ... N — Join from Multiple CLI Viewers (with Live Browser Monitor & Chaos Sim)
```bash
# Viewer 1: Automatic LAN Multicast + Local HTTP Monitor
croc watch <code-phrase> --preview

# Viewer 2: Simulate 10% packet loss + 35ms network jitter to verify XOR FEC & RFC 3550 Jitter Buffer
croc watch <code-phrase> --transport sfu --sim-loss 10 --sim-jitter 35ms --preview
```

### Web Studio & Browser Viewers (`croc-web`)
```bash
# Start local web client bridged to local relay
go run ./cmd/croc-web --relays 127.0.0.1 localhost:5173
```
Open `http://localhost:5173/#live` in multiple browser tabs or phones to **Watch** (with interactive Packet Loss & Jitter sliders) or **Broadcast** (Telemetry Pattern, Screen Share, or Webcam) end-to-end encrypted!


---

## 5. Multi-Relay Federation, Hitless Failover & P2P Receiver-as-Sender Overlay

Crocodile scales beyond a single relay server into a **Hybrid CDN + P2P Overlay** with three cooperating mechanisms:

```mermaid
flowchart TD
    PUB["Broadcaster (croc stream --relays R1,R2)"]
    R1["Origin SFU Relay 1 (:9009)"]
    R2["Backup / Edge SFU Relay 2 (:9019 --peers :9009)"]
    PA["Viewer A (Receiver-as-Sender, Hop=1)"]
    PB["Viewer B (Opportunistic P2P Child, Hop=2)"]
    PC["Viewer C (Edge Viewer on Relay 2)"]

    PUB -->|"Stream + ResumeVerifier"| R1
    R1 -.->|"1-Stream Cascaded Trunk (SFUOpTrunkHello)"| R2
    R1 --> PA
    PA -->|"Low-RTT Local P2P Offload (SFUOpResume)"| PB
    R2 --> PC
    R2 -.->|"1-RTT Hitless Failover if R1 Crashes"| PA
```

### 5.1 Cascaded Inter-Relay SFU (`croc relay --peers`)
Edge relays configured with `--peers <origin-host:port>` dial upstream on demand (`SFUOpTrunkHello = 0x0C`) when the first local subscriber requests `live-sfu:<room>`. The Origin SFU streams **one** encrypted feed down the trunk while multiplexing PAKE handshakes and caching GOPs at the edge—preserving end-to-end encryption (neither Origin nor Edge knows `StreamKey`).

### 5.2 Multi-Relay Active-Active & 1-RTT Hitless Failover (`SFUOpResume`)
* During `StartBroadcaster`, the sender generates a random 32-byte `ResumeToken`, registers only `SHA-256(ResumeToken)` (`ResumeVerifier`) on relays, and delivers `ResumeToken` + `BackupRelays` inside the PAKE-encrypted `StreamWelcome`.
* Viewers probe candidate relays in parallel (`MeasureServerLatencyContext`) to pick the lowest-RTT relay.
* If the active relay crashes mid-stream, the viewer dials the next lowest-RTT backup relay (or surviving P2P peer!) and presents `[SFUOpResume][ResumeToken]`, resuming into the **same `JitterBuffer` in 1 RTT** without re-running PAKE or interrupting playback.

### 5.3 Opportunistic Receiver-as-Sender P2P Tree (`src/livestream/peer_relay.go`)
* Every `croc watch` viewer (unless `--no-peer-assist` is passed) embeds a lightweight local `PeerRelayNode` listener and advertises its reachable LAN endpoints, capacity (`Load / MaxLoad`), and tree **`HopDepth`** to the room (`SFUOpPeerAdvertise` / `SFUOpPeerList`).
* Nearby viewers probe advertised peer endpoints and offload media directly from a peer receiver (pausing redundant relay media via `SFUOpSubMode = 0x00`) whenever the peer has lower RTT (`peerRTT + 5ms < relayRTT`), when `--prefer-p2p` is enabled, or when relays fail.
* **Loop-Free Tree Invariant:** Nodes strictly enforce bounded `HopDepth` (`Relay=0 -> PeerA=1 -> PeerB=2`), preventing routing cycles ($A \leftrightarrow B$). If an upstream peer disconnects, downstream viewers automatically unpause their warm relay connection with zero stream loss.

### Multi-Relay & P2P Demo Commands
```bash
# Terminal 1 & 2: Start Origin Relay (:9009) and Federated Edge Relay (:9019)
croc relay --ports 9009,9010
croc relay --ports 9019,9020 --peers 127.0.0.1:9009

# Terminal 3: Broadcast across both relays (or only :9009 via federation)
croc stream --demo --relays 127.0.0.1:9009,127.0.0.1:9019

# Terminal 4: Viewer A joins :9009 and automatically exposes P2P Receiver-Sender
croc watch <code> --relay 127.0.0.1:9009 --transport sfu --preview

# Terminal 5: Viewer B joins and offloads directly onto P2P Peer Viewer A (p2p-peer hop=2)!
croc watch <code> --relays 127.0.0.1:9009,127.0.0.1:9019 --transport sfu --prefer-p2p --preview
# Now press Ctrl-C on Terminal 1 (kill Relay :9009!) or Terminal 4 (kill Peer A!) -> Viewer B survives hitlessly!
```
