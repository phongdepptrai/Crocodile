import { codeComponents, generateCode, relayIndex } from "../codephrase";
import {
  bytesEqual,
  concatBytes,
  errorMessage,
  randomBytes,
  textDecoder,
  textEncoder,
} from "./bytes";
import {
  confirmPeerKey,
  decryptAEAD,
  derivePeerKeys,
  encryptAEAD,
  importCipher,
  sha256,
} from "./key";
import { Pake } from "./pake";
import { connectRelay, controlPort, relayAddress } from "./relay";
import type { CrocSocket } from "./transport";
import type { TransferSettings } from "./types";

export const LIVE_MAGIC = new Uint8Array([0x43, 0x4c, 0x49, 0x56]); // "CLIV"
export const LIVE_PROTOCOL_VERSION = 1;
export const LIVE_HEADER_SIZE = 24;
export const LIVE_GCM_TAG_SIZE = 16;
export const LIVE_NONCE_SIZE = 12;
export const LIVE_STREAM_KEY_SIZE = 32;
export const LIVE_MAX_PAYLOAD_SIZE = 7 * 188; // 1316 bytes (MTU-safe)
export const LIVE_DEFAULT_FEC_GROUP = 4;

export const LIVE_FLAG_KEYFRAME = 1 << 0;
export const LIVE_FLAG_CONFIG = 1 << 1;
export const LIVE_FLAG_FEC = 1 << 2;
export const LIVE_FLAG_AUDIO = 1 << 3;
export const LIVE_FLAG_EOS = 1 << 4;
export const LIVE_FLAG_DROPPABLE = 1 << 5;

export const SFU_OP_PUB_HELLO = 0x01;
export const SFU_OP_SUB_HELLO = 0x02;
export const SFU_OP_AUTH_REQ = 0x03;
export const SFU_OP_AUTH_RES = 0x04;
export const SFU_OP_MEDIA = 0x05;
export const SFU_OP_NACK = 0x06;
export const SFU_OP_TELEMETRY = 0x07;
export const SFU_OP_EOS = 0x08;
export const SFU_OP_ACK = 0x09;
export const SFU_OP_SUB_WELCOME = 0x0a;
export const SFU_OP_SUB_MODE = 0x0b;
export const SFU_OP_RESUME = 0x0d;
export const SFU_OP_PEER_LIST = 0x0f;

export const MIME_CROC_MJPEG = "video/x-croc-mjpeg";
export const MIME_WEBM = "video/webm";
export const MIME_MPEGTS = "video/mp2t";

export type LiveHeader = {
  version: number;
  flags: number;
  streamId: number;
  gopId: number;
  seqNum: number;
  timestampMs: number;
  frameId: number;
  fragIndex: number;
  fragTotal: number;
  fecGroupSize: number;
  fecIndex: number;
};

export type LiveFrameUnit = {
  frameId: number;
  gopId: number;
  flags: number;
  timestampMs: number;
  data: Uint8Array;
};

export type LiveStreamWelcome = {
  streamKey: Uint8Array;
  nonceSalt: Uint8Array;
  resumeToken?: Uint8Array;
  streamId: number;
  mimeType: string;
  title: string;
  fecGroupSize: number;
  multicastAddr?: string;
  backupRelays?: string[];
};

export type LiveReceiverStats = {
  packetsReceived: number;
  packetsLost: number;
  packetsLate: number;
  packetsReordered: number;
  fecRecovered: number;
  nacksSent: number;
  framesAssembled: number;
  framesDropped: number;
  bytesDecrypted: number;
  jitterMs: number;
  bufferedPackets: number;
  lastGopId: number;
  lastSeqNum: number;
  activeViewers: number;
  sfuDroppedForPeer: number;
};

export type LiveBroadcasterStats = {
  activeViewers: number;
  packetsSent: number;
  bytesSent: number;
  currentGopId: number;
  sfuDropped: number;
};

export type LiveImpairment = {
  lossPercent: number;
  maxJitterMs: number;
};

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(encoded: string): Uint8Array {
  const binary = atob(encoded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function encodeLiveHeader(h: LiveHeader): Uint8Array {
  const out = new Uint8Array(LIVE_HEADER_SIZE);
  out.set(LIVE_MAGIC, 0);
  const view = new DataView(out.buffer);
  view.setUint8(4, h.version || LIVE_PROTOCOL_VERSION);
  view.setUint8(5, h.flags);
  view.setUint16(6, h.streamId, false);
  view.setUint16(8, h.gopId, false);
  view.setUint32(10, h.seqNum >>> 0, false);
  view.setUint32(14, h.timestampMs >>> 0, false);
  view.setUint16(18, h.frameId, false);
  view.setUint8(20, h.fragIndex);
  view.setUint8(21, h.fragTotal);
  view.setUint8(22, h.fecGroupSize);
  view.setUint8(23, h.fecIndex);
  return out;
}

export function decodeLiveHeader(raw: Uint8Array): LiveHeader {
  if (raw.byteLength < LIVE_HEADER_SIZE) {
    throw new Error("Live packet shorter than 24-byte header");
  }
  if (!bytesEqual(raw.subarray(0, 4), LIVE_MAGIC)) {
    throw new Error("Live packet magic mismatch");
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const version = view.getUint8(4);
  if (version !== LIVE_PROTOCOL_VERSION) {
    throw new Error(`Unsupported live packet version ${version}`);
  }
  return {
    version,
    flags: view.getUint8(5),
    streamId: view.getUint16(6, false),
    gopId: view.getUint16(8, false),
    seqNum: view.getUint32(10, false),
    timestampMs: view.getUint32(14, false),
    frameId: view.getUint16(18, false),
    fragIndex: view.getUint8(20),
    fragTotal: view.getUint8(21),
    fecGroupSize: view.getUint8(22),
    fecIndex: view.getUint8(23),
  };
}

export function deriveLiveNonce(
  salt: Uint8Array,
  h: LiveHeader,
): Uint8Array<ArrayBuffer> {
  const block = new Uint8Array(LIVE_NONCE_SIZE);
  const view = new DataView(block.buffer);
  view.setUint16(0, h.streamId, false);
  view.setUint8(2, h.flags & LIVE_FLAG_FEC);
  view.setUint8(3, h.fecIndex);
  view.setUint16(4, h.gopId, false);
  view.setUint32(6, h.seqNum >>> 0, false);
  view.setUint16(10, h.frameId, false);

  const nonce = new Uint8Array(LIVE_NONCE_SIZE);
  for (let i = 0; i < LIVE_NONCE_SIZE; i += 1) {
    nonce[i] = salt[i] ^ block[i];
  }
  return nonce;
}

export class LiveStreamCipher {
  private constructor(
    private cryptoKey: CryptoKey,
    private salt: Uint8Array,
  ) {}

  static async create(key: Uint8Array, salt: Uint8Array) {
    if (key.byteLength !== LIVE_STREAM_KEY_SIZE || salt.byteLength !== LIVE_NONCE_SIZE) {
      throw new Error("Live cipher requires 32-byte key and 12-byte salt");
    }
    const imported = await crypto.subtle.importKey(
      "raw",
      key.slice(),
      "AES-GCM",
      false,
      ["encrypt", "decrypt"],
    );
    return new LiveStreamCipher(imported, salt.slice());
  }

  async sealPacket(h: LiveHeader, plaintext: Uint8Array): Promise<Uint8Array> {
    const headerBytes = encodeLiveHeader({
      ...h,
      version: h.version || LIVE_PROTOCOL_VERSION,
    });
    const nonce = deriveLiveNonce(this.salt, h);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: headerBytes.slice(),
        },
        this.cryptoKey,
        plaintext.slice(),
      ),
    );
    return concatBytes(headerBytes, ciphertext);
  }

  async openPacket(raw: Uint8Array): Promise<{ header: LiveHeader; payload: Uint8Array }> {
    const header = decodeLiveHeader(raw);
    if (raw.byteLength < LIVE_HEADER_SIZE + LIVE_GCM_TAG_SIZE) {
      throw new Error("Truncated live GCM packet");
    }
    const nonce = deriveLiveNonce(this.salt, header);
    const headerSlice = raw.subarray(0, LIVE_HEADER_SIZE).slice();
    const bodySlice = raw.subarray(LIVE_HEADER_SIZE).slice();
    const plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: headerSlice,
        },
        this.cryptoKey,
        bodySlice,
      ),
    );
    return { header, payload: plaintext };
  }
}

export class LiveFECEncoder {
  private baseSeq = 0;
  private lastGopId = 0;
  private lastTs = 0;
  private lastFrameId = 0;
  private count = 0;
  private maxWireLen = 0;
  private xorBuf = new Uint8Array(
    2 + LIVE_HEADER_SIZE + LIVE_MAX_PAYLOAD_SIZE + LIVE_GCM_TAG_SIZE,
  );

  constructor(
    private cipher: LiveStreamCipher,
    private streamId: number,
    private groupSize: number,
  ) {}

  nextIndex() {
    return this.count;
  }

  async pushDataPacket(h: LiveHeader, wirePacket: Uint8Array): Promise<Uint8Array | undefined> {
    if (this.count === 0) {
      this.baseSeq = h.seqNum;
      this.maxWireLen = 0;
      this.xorBuf.fill(0);
    }
    this.lastGopId = h.gopId;
    this.lastTs = h.timestampMs;
    this.lastFrameId = h.frameId;

    const lenHi = (wirePacket.byteLength >>> 8) & 0xff;
    const lenLo = wirePacket.byteLength & 0xff;
    this.xorBuf[0] ^= lenHi;
    this.xorBuf[1] ^= lenLo;
    for (let i = 0; i < wirePacket.byteLength; i += 1) {
      this.xorBuf[2 + i] ^= wirePacket[i];
    }
    if (wirePacket.byteLength > this.maxWireLen) {
      this.maxWireLen = wirePacket.byteLength;
    }
    this.count += 1;

    if (this.count < this.groupSize) {
      return undefined;
    }
    return this.emitParity(this.groupSize);
  }

  async flush(): Promise<Uint8Array | undefined> {
    if (this.count === 0) return undefined;
    return this.emitParity(this.count);
  }

  private async emitParity(effectiveGroupSize: number): Promise<Uint8Array> {
    const parityBody = this.xorBuf.subarray(0, 2 + this.maxWireLen).slice();
    const fecHeader: LiveHeader = {
      version: LIVE_PROTOCOL_VERSION,
      flags: LIVE_FLAG_FEC,
      streamId: this.streamId,
      gopId: this.lastGopId,
      seqNum: this.baseSeq,
      timestampMs: this.lastTs,
      frameId: this.lastFrameId,
      fragIndex: 0,
      fragTotal: 0,
      fecGroupSize: effectiveGroupSize,
      fecIndex: effectiveGroupSize,
    };
    this.count = 0;
    this.maxWireLen = 0;
    return this.cipher.sealPacket(fecHeader, parityBody);
  }
}

type FECGroupState = {
  baseSeq: number;
  groupSize: number;
  dataWires: Array<Uint8Array | undefined>;
  haveData: number;
  parityBody?: Uint8Array;
  recovered: boolean;
};

export class LiveFECDecoder {
  private groups = new Map<number, FECGroupState>();
  private order: number[] = [];
  public recoveredCount = 0;

  constructor(
    private cipher: LiveStreamCipher,
    private maxGroups = 96,
  ) {}

  async observe(h: LiveHeader, rawWire: Uint8Array): Promise<Uint8Array | undefined> {
    if (h.fecGroupSize === 0) return undefined;

    if ((h.flags & LIVE_FLAG_FEC) !== 0) {
      try {
        const { payload: parityBody } = await this.cipher.openPacket(rawWire);
        if (parityBody.byteLength < 2 + LIVE_HEADER_SIZE) return undefined;
        const grp = this.getOrCreateGroup(h.seqNum, h.fecGroupSize);
        if (h.fecGroupSize < grp.groupSize) {
          grp.groupSize = h.fecGroupSize;
          grp.dataWires = grp.dataWires.slice(0, h.fecGroupSize);
          grp.haveData = grp.dataWires.filter(Boolean).length;
        } else if (h.fecGroupSize !== grp.groupSize) {
          return undefined;
        }
        grp.parityBody = parityBody;
        return this.tryRecover(grp);
      } catch {
        return undefined;
      }
    }

    if (h.fecIndex >= h.fecGroupSize || h.seqNum < h.fecIndex) return undefined;
    const baseSeq = h.seqNum - h.fecIndex;
    const grp = this.getOrCreateGroup(baseSeq, h.fecGroupSize);
    if (h.fecIndex >= grp.dataWires.length) return undefined;
    if (!grp.dataWires[h.fecIndex]) {
      grp.dataWires[h.fecIndex] = rawWire.slice();
      grp.haveData += 1;
    }
    return this.tryRecover(grp);
  }

  private getOrCreateGroup(baseSeq: number, groupSize: number): FECGroupState {
    const existing = this.groups.get(baseSeq);
    if (existing) return existing;
    if (this.order.length >= this.maxGroups) {
      const oldest = this.order.shift()!;
      this.groups.delete(oldest);
    }
    const created: FECGroupState = {
      baseSeq,
      groupSize,
      dataWires: new Array<Uint8Array | undefined>(groupSize),
      haveData: 0,
      recovered: false,
    };
    this.groups.set(baseSeq, created);
    this.order.push(baseSeq);
    return created;
  }

  private async tryRecover(grp: FECGroupState): Promise<Uint8Array | undefined> {
    if (grp.recovered || !grp.parityBody || grp.haveData !== grp.groupSize - 1) {
      return undefined;
    }
    const missingIdx = grp.dataWires.findIndex((item) => item === undefined);
    if (missingIdx < 0) return undefined;

    const buf = grp.parityBody.slice();
    for (let i = 0; i < grp.dataWires.length; i += 1) {
      if (i === missingIdx) continue;
      const w = grp.dataWires[i];
      if (!w || 2 + w.byteLength > buf.byteLength) return undefined;
      buf[0] ^= (w.byteLength >>> 8) & 0xff;
      buf[1] ^= w.byteLength & 0xff;
      for (let j = 0; j < w.byteLength; j += 1) {
        buf[2 + j] ^= w[j];
      }
    }

    const recoveredLen = (buf[0] << 8) | buf[1];
    if (
      recoveredLen < LIVE_HEADER_SIZE + LIVE_GCM_TAG_SIZE ||
      2 + recoveredLen > buf.byteLength
    ) {
      return undefined;
    }
    const candidate = buf.subarray(2, 2 + recoveredLen).slice();
    try {
      const { header } = await this.cipher.openPacket(candidate);
      if (header.seqNum !== grp.baseSeq + missingIdx) return undefined;
      grp.dataWires[missingIdx] = candidate;
      grp.haveData += 1;
      grp.recovered = true;
      this.recoveredCount += 1;
      return candidate;
    } catch {
      return undefined;
    }
  }
}

export class LivePacketizer {
  private gopId = 0;
  private nextSeq = 1;
  private nextFrameId = 1;
  private fecEnc?: LiveFECEncoder;

  constructor(
    private cipher: LiveStreamCipher,
    private streamId: number,
    private fecGroupSize: number,
  ) {
    if (fecGroupSize >= 2) {
      this.fecEnc = new LiveFECEncoder(cipher, streamId, fecGroupSize);
    }
  }

  get currentGopId() {
    return this.gopId;
  }

  async packetizeFrame(
    frame: Uint8Array,
    flags: number,
    timestampMs: number,
  ): Promise<Uint8Array[]> {
    if ((flags & LIVE_FLAG_KEYFRAME) !== 0) {
      this.gopId = (this.gopId + 1) & 0xffff;
      if (this.gopId === 0) this.gopId = 1;
    } else if (this.gopId === 0 && (flags & LIVE_FLAG_CONFIG) === 0) {
      this.gopId = 1;
    }

    const maxFrameChunk = 255 * LIVE_MAX_PAYLOAD_SIZE;
    const out: Uint8Array[] = [];
    let offset = 0;

    do {
      const subFrame = frame.subarray(offset, Math.min(offset + maxFrameChunk, frame.byteLength));
      offset += subFrame.byteLength;

      const fragTotal =
        subFrame.byteLength > 0
          ? Math.ceil(subFrame.byteLength / LIVE_MAX_PAYLOAD_SIZE)
          : 1;
      const frameId = this.nextFrameId & 0xffff;
      this.nextFrameId = (this.nextFrameId + 1) & 0xffff;

      for (let fragIndex = 0; fragIndex < fragTotal; fragIndex += 1) {
        const slice =
          subFrame.byteLength > 0
            ? subFrame.subarray(
                fragIndex * LIVE_MAX_PAYLOAD_SIZE,
                Math.min((fragIndex + 1) * LIVE_MAX_PAYLOAD_SIZE, subFrame.byteLength),
              )
            : new Uint8Array(0);
        const seqNum = this.nextSeq++;
        const fecGroupSize = this.fecEnc ? this.fecGroupSize : 0;
        const fecIndex = this.fecEnc ? this.fecEnc.nextIndex() : 0;

        const header: LiveHeader = {
          version: LIVE_PROTOCOL_VERSION,
          flags,
          streamId: this.streamId,
          gopId: this.gopId,
          seqNum,
          timestampMs,
          frameId,
          fragIndex,
          fragTotal,
          fecGroupSize,
          fecIndex,
        };
        const wire = await this.cipher.sealPacket(header, slice);
        out.push(wire);

        if (this.fecEnc) {
          const parity = await this.fecEnc.pushDataPacket(header, wire);
          if (parity) out.push(parity);
        }
      }
    } while (offset < frame.byteLength);

    if (this.fecEnc && (flags & (LIVE_FLAG_CONFIG | LIVE_FLAG_EOS)) !== 0) {
      const parity = await this.fecEnc.flush();
      if (parity) out.push(parity);
    }
    return out;
  }
}

type BufferedSlot = {
  header: LiveHeader;
  payload: Uint8Array;
  fromFec: boolean;
  deadlineMs: number;
};

export class LiveJitterBuffer {
  private fec: LiveFECDecoder;
  private slots = new Map<number, BufferedSlot>();
  private nacks = new Map<number, { lastSentMs: number; attempts: number }>();
  private initialized = false;
  private nextExpected = 1;

  private hasTransit = false;
  private lastTransit = 0;
  private jitterMs = 0;

  private hasFrame = false;
  private currentFrameId = 0;
  private frameFrags: Array<Uint8Array | undefined> = [];
  private frameGot = 0;
  private frameHdr!: LiveHeader;
  private needKeyframe = false;

  public stats: LiveReceiverStats = {
    packetsReceived: 0,
    packetsLost: 0,
    packetsLate: 0,
    packetsReordered: 0,
    fecRecovered: 0,
    nacksSent: 0,
    framesAssembled: 0,
    framesDropped: 0,
    bytesDecrypted: 0,
    jitterMs: 0,
    bufferedPackets: 0,
    lastGopId: 0,
    lastSeqNum: 0,
    activeViewers: 1,
    sfuDroppedForPeer: 0,
  };

  constructor(
    private cipher: LiveStreamCipher,
    private targetDelayMs = 180,
  ) {
    this.fec = new LiveFECDecoder(cipher, 128);
  }

  async ingest(
    rawWire: Uint8Array,
    nowMs = performance.now(),
  ): Promise<{ frames: LiveFrameUnit[]; nacks: number[] }> {
    let hdr: LiveHeader;
    try {
      hdr = decodeLiveHeader(rawWire);
    } catch {
      return { frames: [], nacks: [] };
    }

    const frames: LiveFrameUnit[] = [];
    if ((hdr.flags & LIVE_FLAG_FEC) !== 0) {
      const healed = await this.fec.observe(hdr, rawWire);
      if (healed) {
        this.stats.fecRecovered = this.fec.recoveredCount;
        try {
          const opened = await this.cipher.openPacket(healed);
          this.insertVerified(opened.header, opened.payload, true, nowMs);
        } catch {
          // Ignore invalid candidate
        }
      }
      frames.push(...this.drainReady(nowMs));
      return { frames, nacks: this.collectNacks(nowMs) };
    }

    let verified: { header: LiveHeader; payload: Uint8Array };
    try {
      verified = await this.cipher.openPacket(rawWire);
    } catch {
      return { frames: [], nacks: [] };
    }

    this.stats.packetsReceived += 1;
    this.stats.bytesDecrypted += verified.payload.byteLength;
    this.stats.lastGopId = verified.header.gopId;
    if (verified.header.seqNum > this.stats.lastSeqNum) {
      this.stats.lastSeqNum = verified.header.seqNum;
    }
    this.updateJitter(verified.header.timestampMs, nowMs);

    if ((verified.header.flags & LIVE_FLAG_CONFIG) !== 0 && verified.header.fragTotal <= 1) {
      frames.push({
        frameId: verified.header.frameId,
        gopId: verified.header.gopId,
        flags: verified.header.flags,
        timestampMs: verified.header.timestampMs,
        data: verified.payload,
      });
      this.stats.framesAssembled += 1;
      if (!this.initialized) {
        this.initialized = true;
        this.nextExpected = verified.header.seqNum + 1;
      } else if (verified.header.seqNum === this.nextExpected) {
        this.nextExpected += 1;
      }
    } else {
      this.insertVerified(verified.header, verified.payload, false, nowMs);
    }

    const healed = await this.fec.observe(verified.header, rawWire);
    if (healed) {
      this.stats.fecRecovered = this.fec.recoveredCount;
      try {
        const opened = await this.cipher.openPacket(healed);
        this.insertVerified(opened.header, opened.payload, true, nowMs);
      } catch {
        // Ignore invalid candidate
      }
    }

    frames.push(...this.drainReady(nowMs));
    this.stats.bufferedPackets = this.slots.size;
    return { frames, nacks: this.collectNacks(nowMs) };
  }

  flushExpired(nowMs = performance.now()): { frames: LiveFrameUnit[]; nacks: number[] } {
    const frames = this.drainReady(nowMs);
    this.stats.bufferedPackets = this.slots.size;
    return { frames, nacks: this.collectNacks(nowMs) };
  }

  snapshotStats(): LiveReceiverStats {
    return {
      ...this.stats,
      fecRecovered: this.fec.recoveredCount,
      bufferedPackets: this.slots.size,
      jitterMs: Math.round(this.jitterMs * 100) / 100,
    };
  }

  private updateJitter(pktTimestampMs: number, arrivalMs: number) {
    const transit = arrivalMs - pktTimestampMs;
    if (!this.hasTransit) {
      this.hasTransit = true;
      this.lastTransit = transit;
      return;
    }
    const d = Math.abs(transit - this.lastTransit);
    this.lastTransit = transit;
    this.jitterMs += (d - this.jitterMs) / 16;
  }

  private insertVerified(
    header: LiveHeader,
    payload: Uint8Array,
    fromFec: boolean,
    nowMs: number,
  ) {
    const seq = header.seqNum;
    if (!this.initialized) {
      this.initialized = true;
      const backtrack = Math.max(
        header.fragIndex,
        header.fecGroupSize > 0 ? header.fecIndex : 0,
      );
      this.nextExpected = seq > backtrack ? Math.max(1, seq - backtrack) : seq;
    }
    if (seq < this.nextExpected) {
      if (!fromFec) this.stats.packetsLate += 1;
      return;
    }
    if (this.slots.has(seq)) return;
    if (seq > this.nextExpected && !fromFec) {
      this.stats.packetsReordered += 1;
    }
    this.nacks.delete(seq);

    if (this.slots.size > 1024 && (header.flags & LIVE_FLAG_KEYFRAME) !== 0) {
      this.slots.clear();
      this.nacks.clear();
      this.nextExpected = seq;
    }

    this.slots.set(seq, {
      header,
      payload,
      fromFec,
      deadlineMs: nowMs + this.targetDelayMs,
    });
  }

  private drainReady(nowMs: number): LiveFrameUnit[] {
    if (!this.initialized) return [];
    const ready: LiveFrameUnit[] = [];

    while (this.slots.size > 0) {
      const exact = this.slots.get(this.nextExpected);
      if (exact) {
        this.slots.delete(this.nextExpected);
        this.nacks.delete(this.nextExpected);
        this.nextExpected += 1;
        const unit = this.pushToAssembler(exact.header, exact.payload);
        if (unit) ready.push(unit);
        continue;
      }

      let minSeq = Number.MAX_SAFE_INTEGER;
      let minSlot: BufferedSlot | undefined;
      let hasKeyframeJump = false;

      for (const [seq, slot] of this.slots.entries()) {
        if (seq < minSeq) {
          minSeq = seq;
          minSlot = slot;
        }
        if ((slot.header.flags & LIVE_FLAG_KEYFRAME) !== 0 && slot.header.fragIndex === 0) {
          hasKeyframeJump = true;
        }
      }
      if (!minSlot) break;

      const gap = minSeq - this.nextExpected;
      if ((hasKeyframeJump && gap > 16) || nowMs >= minSlot.deadlineMs || this.slots.size > 384) {
        this.stats.packetsLost += gap;
        for (let s = this.nextExpected; s < minSeq; s += 1) {
          this.nacks.delete(s);
        }
        this.abandonPartialFrame();
        this.nextExpected = minSeq;
        continue;
      }
      break;
    }
    return ready;
  }

  private collectNacks(nowMs: number): number[] {
    if (!this.initialized || this.slots.size === 0) return [];
    let maxSeq = this.nextExpected;
    for (const seq of this.slots.keys()) {
      if (seq > maxSeq) maxSeq = seq;
    }
    const gap = maxSeq - this.nextExpected;
    if (gap === 0 || gap > 64) return [];

    const out: number[] = [];
    const minInterval = Math.max(this.targetDelayMs / 4, 25);
    for (let seq = this.nextExpected; seq < maxSeq; seq += 1) {
      if (this.slots.has(seq)) continue;
      const tr = this.nacks.get(seq) ?? { lastSentMs: 0, attempts: 0 };
      if (tr.attempts >= 3) continue;
      if (tr.attempts === 0 || nowMs - tr.lastSentMs >= minInterval) {
        tr.attempts += 1;
        tr.lastSentMs = nowMs;
        this.nacks.set(seq, tr);
        this.stats.nacksSent += 1;
        out.push(seq);
        if (out.length >= 16) break;
      }
    }
    return out;
  }

  private abandonPartialFrame() {
    if (this.hasFrame) {
      this.stats.framesDropped += 1;
      const isDroppable =
        (this.frameHdr.flags & LIVE_FLAG_DROPPABLE) !== 0 &&
        (this.frameHdr.flags & LIVE_FLAG_KEYFRAME) === 0;
      if (!isDroppable) {
        this.needKeyframe = true;
      }
      this.hasFrame = false;
      this.frameFrags = [];
      this.frameGot = 0;
    }
  }

  private pushToAssembler(h: LiveHeader, payload: Uint8Array): LiveFrameUnit | undefined {
    if ((h.flags & LIVE_FLAG_EOS) !== 0) {
      this.abandonPartialFrame();
      return {
        frameId: h.frameId,
        gopId: h.gopId,
        flags: h.flags,
        timestampMs: h.timestampMs,
        data: new Uint8Array(0),
      };
    }

    if ((h.flags & (LIVE_FLAG_KEYFRAME | LIVE_FLAG_CONFIG)) !== 0) {
      this.needKeyframe = false;
    } else if (this.needKeyframe) {
      return undefined;
    }

    if (h.fragTotal <= 1) {
      this.abandonPartialFrame();
      this.stats.framesAssembled += 1;
      return {
        frameId: h.frameId,
        gopId: h.gopId,
        flags: h.flags,
        timestampMs: h.timestampMs,
        data: payload,
      };
    }

    if (!this.hasFrame || this.currentFrameId !== h.frameId) {
      this.abandonPartialFrame();
      this.hasFrame = true;
      this.currentFrameId = h.frameId;
      this.frameFrags = new Array<Uint8Array | undefined>(h.fragTotal);
      this.frameGot = 0;
      this.frameHdr = h;
    }
    if (h.fragIndex >= this.frameFrags.length) return undefined;
    if (!this.frameFrags[h.fragIndex]) {
      this.frameFrags[h.fragIndex] = payload;
      this.frameGot += 1;
    }
    if (this.frameGot < this.frameFrags.length) return undefined;

    const assembled = concatBytes(...(this.frameFrags as Uint8Array[]));
    const hdr = this.frameHdr;
    this.hasFrame = false;
    this.frameFrags = [];
    this.frameGot = 0;
    this.stats.framesAssembled += 1;
    return {
      frameId: hdr.frameId,
      gopId: hdr.gopId,
      flags: hdr.flags,
      timestampMs: hdr.timestampMs,
      data: assembled,
    };
  }
}

type WireAuthMessage = {
  step: number;
  curve?: string;
  pakeA?: string;
  pakeB?: string;
  salt?: string;
  confirmA?: string;
  confirmB?: string;
  welcome?: string;
  error?: string;
};

type WireWelcome = {
  streamKey: string;
  nonceSalt: string;
  resumeToken?: string;
  streamId: number;
  mimeType: string;
  title: string;
  fecGroupSize: number;
  multicastAddr?: string;
  backupRelays?: string[];
};

export type LiveViewerCallbacks = {
  onStatus?(status: string): void;
  onWelcome?(welcome: LiveStreamWelcome): void;
  onFrame?(unit: LiveFrameUnit): void;
  onStats?(stats: LiveReceiverStats): void;
  onEnded?(): void;
  onError?(message: string): void;
};

export class LiveViewerSession {
  private abort = new AbortController();
  private socket?: CrocSocket;
  private impairment: LiveImpairment = { lossPercent: 0, maxJitterMs: 0 };

  constructor(
    private config: {
      code: string;
      settings: TransferSettings;
      jitterMs?: number;
      callbacks: LiveViewerCallbacks;
    },
  ) {}

  setImpairment(next: LiveImpairment) {
    this.impairment = { ...next };
  }

  stop() {
    this.abort.abort();
    this.socket?.close();
  }

  async run() {
    const { code, settings, callbacks } = this.config;
    try {
      callbacks.onStatus?.("Resolving stream room and connecting to SFU relay…");
      const components = await codeComponents(code);
      const rIdx =
        settings.relayAddresses.length > 1
          ? await relayIndex(code, settings.relayAddresses.length)
          : 0;
      const port = controlPort(relayAddress(settings, rIdx));

      const relay = await connectRelay(
        settings,
        `live-sfu:${components.room}`,
        port,
        rIdx,
        this.abort.signal,
      );
      this.socket = relay.socket;

      await relay.socket.send(new Uint8Array([SFU_OP_SUB_HELLO]));
      const subWelcome = await relay.socket.receive();
      if (subWelcome.byteLength < 1 || subWelcome[0] !== SFU_OP_SUB_WELCOME) {
        throw new Error("No active live broadcast was found for this code.");
      }

      callbacks.onStatus?.("Performing mutual SPAKE2 key agreement with broadcaster…");
      const welcome = await this.authenticateViewer(
        relay.socket,
        components.room,
        components.passphrase,
      );
      callbacks.onWelcome?.(welcome);
      callbacks.onStatus?.("Live E2EE stream active");

      const cipher = await LiveStreamCipher.create(welcome.streamKey, welcome.nonceSalt);
      const jitter = new LiveJitterBuffer(cipher, this.config.jitterMs ?? 180);

      const sendNacks = async (seqs: number[]) => {
        if (seqs.length === 0 || this.abort.signal.aborted) return;
        const count = Math.min(seqs.length, 16);
        const pkt = new Uint8Array(2 + count * 4);
        pkt[0] = SFU_OP_NACK;
        pkt[1] = count;
        const view = new DataView(pkt.buffer);
        for (let i = 0; i < count; i += 1) {
          view.setUint32(2 + i * 4, seqs[i] >>> 0, false);
        }
        await relay.socket.send(pkt).catch(() => undefined);
      };

      const flushTimer = window.setInterval(() => {
        const { frames, nacks } = jitter.flushExpired(performance.now());
        void sendNacks(nacks);
        for (const unit of frames) {
          if ((unit.flags & LIVE_FLAG_EOS) !== 0) {
            callbacks.onEnded?.();
            this.stop();
            return;
          }
          callbacks.onFrame?.(unit);
        }
        callbacks.onStats?.(jitter.snapshotStats());
      }, 40);

      try {
        let activeSocket = relay.socket;
        let currentRelayIdx = rIdx;
        while (!this.abort.signal.aborted) {
          let frame: Uint8Array;
          try {
            frame = await activeSocket.receive();
          } catch (recvErr) {
            if (this.abort.signal.aborted) break;
            if (
              welcome.resumeToken &&
              welcome.resumeToken.byteLength === 32 &&
              settings.relayAddresses.length > 1
            ) {
              callbacks.onStatus?.("Relay interrupted — executing 1-RTT hitless failover…");
              const nextSocket = await this.tryBrowserFailover(
                settings,
                components.room,
                currentRelayIdx,
                welcome.resumeToken,
              );
              if (nextSocket) {
                activeSocket = nextSocket.socket;
                this.socket = nextSocket.socket;
                currentRelayIdx = nextSocket.relayIdx;
                callbacks.onStatus?.(
                  `Live E2EE stream active (failover -> relay #${currentRelayIdx + 1})`,
                );
                continue;
              }
            }
            throw recvErr;
          }
          if (frame.byteLength === 0) continue;
          const op = frame[0];
          if (op === SFU_OP_MEDIA) {
            const rawWire = frame.subarray(1);
            if (
              this.impairment.lossPercent > 0 &&
              Math.random() * 100 < this.impairment.lossPercent
            ) {
              continue;
            }
            const processPacket = async (pkt: Uint8Array) => {
              const { frames, nacks } = await jitter.ingest(pkt, performance.now());
              void sendNacks(nacks);
              for (const unit of frames) {
                if ((unit.flags & LIVE_FLAG_EOS) !== 0) {
                  callbacks.onEnded?.();
                  this.stop();
                  return;
                }
                callbacks.onFrame?.(unit);
              }
            };
            if (this.impairment.maxJitterMs > 0) {
              const delay = Math.floor(Math.random() * (this.impairment.maxJitterMs + 1));
              const copy = rawWire.slice();
              window.setTimeout(() => {
                if (!this.abort.signal.aborted) void processPacket(copy);
              }, delay);
            } else {
              await processPacket(rawWire);
            }
          } else if (op === SFU_OP_TELEMETRY) {
            try {
              const tel = JSON.parse(textDecoder.decode(frame.subarray(1))) as {
                activeViewers?: number;
                sfuDropped?: number;
              };
              jitter.stats.activeViewers = tel.activeViewers ?? 1;
              jitter.stats.sfuDroppedForPeer = tel.sfuDropped ?? 0;
            } catch {
              // Ignore malformed telemetry
            }
          } else if (op === SFU_OP_EOS) {
            callbacks.onEnded?.();
            break;
          }
        }
      } finally {
        window.clearInterval(flushTimer);
      }
    } catch (error) {
      if (!this.abort.signal.aborted) {
        callbacks.onError?.(errorMessage(error));
      }
    } finally {
      this.socket?.close();
    }
  }

  private async authenticateViewer(
    socket: CrocSocket,
    room: string,
    passphrase: string,
  ): Promise<LiveStreamWelcome> {
    const curve = "p256";
    const pake = new Pake(textEncoder.encode(passphrase), 0, curve, "peer-live", room);
    try {
      const initBytes = pake.bytes();
      const step1: WireAuthMessage = {
        step: 1,
        curve,
        pakeA: bytesToBase64(initBytes),
      };
      await socket.send(
        concatBytes(new Uint8Array([SFU_OP_AUTH_REQ]), textEncoder.encode(JSON.stringify(step1))),
      );

      const step2Frame = await socket.receive();
      if (step2Frame.byteLength < 2 || step2Frame[0] !== SFU_OP_AUTH_RES) {
        throw new Error("Invalid PAKE response from live broadcaster");
      }
      const step2 = JSON.parse(textDecoder.decode(step2Frame.subarray(1))) as WireAuthMessage;
      if (step2.error) throw new Error(step2.error);
      if (!step2.pakeB || !step2.salt || !step2.confirmB) {
        throw new Error("Incomplete PAKE step 2 challenge");
      }

      const pakeB = base64ToBytes(step2.pakeB);
      const salt = base64ToBytes(step2.salt);
      const confirmB = base64ToBytes(step2.confirmB);

      const updated = await pake.update(pakeB);
      const derived = await derivePeerKeys(
        updated.key,
        salt,
        "peer-live",
        room,
        curve,
        initBytes,
        pakeB,
      );
      if (!confirmPeerKey(derived.confirmationB, confirmB)) {
        throw new Error("Authentication failed: incorrect live stream code.");
      }

      const step3: WireAuthMessage = {
        step: 3,
        confirmA: bytesToBase64(derived.confirmationA),
      };
      await socket.send(
        concatBytes(new Uint8Array([SFU_OP_AUTH_REQ]), textEncoder.encode(JSON.stringify(step3))),
      );

      const step4Frame = await socket.receive();
      if (step4Frame.byteLength < 2 || step4Frame[0] !== SFU_OP_AUTH_RES) {
        throw new Error("Broadcaster did not complete session authorization");
      }
      const step4 = JSON.parse(textDecoder.decode(step4Frame.subarray(1))) as WireAuthMessage;
      if (step4.error) throw new Error(step4.error);
      if (!step4.welcome) throw new Error("Missing encrypted stream welcome");

      const channelCipher = await importCipher(derived.key);
      const welcomePlain = await decryptAEAD(base64ToBytes(step4.welcome), channelCipher);
      const wireWelcome = JSON.parse(textDecoder.decode(welcomePlain)) as WireWelcome;
      return {
        streamKey: base64ToBytes(wireWelcome.streamKey),
        nonceSalt: base64ToBytes(wireWelcome.nonceSalt),
        resumeToken: wireWelcome.resumeToken
          ? base64ToBytes(wireWelcome.resumeToken)
          : undefined,
        streamId: wireWelcome.streamId,
        mimeType: wireWelcome.mimeType,
        title: wireWelcome.title,
        fecGroupSize: wireWelcome.fecGroupSize,
        multicastAddr: wireWelcome.multicastAddr,
        backupRelays: wireWelcome.backupRelays,
      };
    } finally {
      pake.release();
    }
  }

  private async tryBrowserFailover(
    settings: TransferSettings,
    room: string,
    failedIdx: number,
    resumeToken: Uint8Array,
  ): Promise<{ socket: CrocSocket; relayIdx: number } | undefined> {
    for (let offset = 1; offset <= settings.relayAddresses.length; offset += 1) {
      if (this.abort.signal.aborted) return undefined;
      const candidateIdx = (failedIdx + offset) % settings.relayAddresses.length;
      const port = controlPort(relayAddress(settings, candidateIdx));
      try {
        const nextRelay = await connectRelay(
          settings,
          `live-sfu:${room}`,
          port,
          candidateIdx,
          this.abort.signal,
        );
        await nextRelay.socket.send(new Uint8Array([SFU_OP_SUB_HELLO]));
        const subWelcome = await nextRelay.socket.receive();
        if (subWelcome.byteLength < 1 || subWelcome[0] !== SFU_OP_SUB_WELCOME) {
          nextRelay.socket.close();
          continue;
        }
        await nextRelay.socket.send(
          concatBytes(new Uint8Array([SFU_OP_RESUME]), resumeToken),
        );
        const ack = await nextRelay.socket.receive();
        if (ack.byteLength >= 2 && ack[0] === SFU_OP_ACK && ack[1] === 0x00) {
          return { socket: nextRelay.socket, relayIdx: candidateIdx };
        }
        nextRelay.socket.close();
      } catch {
        // Try next relay in pool
      }
    }
    return undefined;
  }
}

export class LiveBroadcasterSession {
  private abort = new AbortController();
  private socket?: CrocSocket;
  private packetizer?: LivePacketizer;
  private pendingAuth = new Map<
    number,
    { key: Uint8Array; expectedConfirmA: Uint8Array; createdAt: number }
  >();
  private retransmitRing = new Map<number, Uint8Array>();
  public stats: LiveBroadcasterStats = {
    activeViewers: 0,
    packetsSent: 0,
    bytesSent: 0,
    currentGopId: 0,
    sfuDropped: 0,
  };

  constructor(
    private config: {
      code?: string;
      title: string;
      mimeType: string;
      fecGroupSize?: number;
      settings: TransferSettings;
      onStats?(stats: LiveBroadcasterStats): void;
      onError?(message: string): void;
    },
  ) {}

  async start(): Promise<{ code: string }> {
    const { settings } = this.config;
    const code = this.config.code?.trim() || generateCode();
    const components = await codeComponents(code);
    const rIdx =
      settings.relayAddresses.length > 1
        ? await relayIndex(code, settings.relayAddresses.length)
        : 0;
    const port = controlPort(relayAddress(settings, rIdx));

    const relay = await connectRelay(
      settings,
      `live-sfu:${components.room}`,
      port,
      rIdx,
      this.abort.signal,
    );
    this.socket = relay.socket;

    const streamKey = randomBytes(LIVE_STREAM_KEY_SIZE);
    const nonceSalt = randomBytes(LIVE_NONCE_SIZE);
    const resumeToken = randomBytes(32);
    const resumeVerifier = await sha256(resumeToken);
    const idBytes = randomBytes(2);
    const streamId = ((idBytes[0] << 8) | idBytes[1]) || 1;
    const fecGroupSize = this.config.fecGroupSize ?? LIVE_DEFAULT_FEC_GROUP;

    await relay.socket.send(
      concatBytes(new Uint8Array([SFU_OP_PUB_HELLO]), resumeVerifier),
    );
    const ack = await relay.socket.receive();
    if (ack.byteLength < 2 || ack[0] !== SFU_OP_ACK || ack[1] !== 0x00) {
      relay.socket.close();
      throw new Error("Relay rejected live publisher (code may already be in use).");
    }

    const cipher = await LiveStreamCipher.create(streamKey, nonceSalt);
    this.packetizer = new LivePacketizer(cipher, streamId, fecGroupSize);

    const wireWelcome: WireWelcome = {
      streamKey: bytesToBase64(streamKey),
      nonceSalt: bytesToBase64(nonceSalt),
      resumeToken: bytesToBase64(resumeToken),
      streamId,
      mimeType: this.config.mimeType,
      title: this.config.title || "Crocodile Web Broadcast",
      fecGroupSize,
      backupRelays: settings.relayAddresses,
    };

    void this.controlLoop(relay.socket, components.room, components.passphrase, wireWelcome);
    return { code };
  }

  async broadcastFrame(data: Uint8Array, flags: number, timestampMs: number) {
    if (!this.socket || !this.packetizer || this.abort.signal.aborted) return;
    const packets = await this.packetizer.packetizeFrame(data, flags, timestampMs);
    this.stats.currentGopId = this.packetizer.currentGopId;

    for (const wire of packets) {
      const hdr = decodeLiveHeader(wire);
      if ((hdr.flags & LIVE_FLAG_FEC) === 0) {
        this.retransmitRing.set(hdr.seqNum, wire);
        if (this.retransmitRing.size > 256) {
          const firstKey = this.retransmitRing.keys().next().value;
          if (firstKey !== undefined) this.retransmitRing.delete(firstKey);
        }
      }
      const sfuFrame = new Uint8Array(1 + wire.byteLength);
      sfuFrame[0] = SFU_OP_MEDIA;
      sfuFrame.set(wire, 1);
      await this.socket.send(sfuFrame);
      this.stats.packetsSent += 1;
      this.stats.bytesSent += wire.byteLength;
    }
    this.config.onStats?.({ ...this.stats });
  }

  async stop() {
    if (this.abort.signal.aborted) return;
    if (this.socket && this.packetizer) {
      try {
        const eos = await this.packetizer.packetizeFrame(new Uint8Array(0), LIVE_FLAG_EOS, 0);
        for (const wire of eos) {
          await this.socket.send(concatBytes(new Uint8Array([SFU_OP_MEDIA]), wire));
        }
        await this.socket.send(new Uint8Array([SFU_OP_EOS]));
      } catch {
        // Ignore shutdown errors
      }
    }
    this.abort.abort();
    this.socket?.close();
  }

  private async controlLoop(
    socket: CrocSocket,
    room: string,
    passphrase: string,
    welcome: WireWelcome,
  ) {
    try {
      while (!this.abort.signal.aborted) {
        const frame = await socket.receive();
        if (frame.byteLength === 0) continue;
        const op = frame[0];
        if (op === SFU_OP_AUTH_REQ && frame.byteLength >= 6) {
          const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
          const viewerId = view.getUint32(1, false);
          const rawJson = textDecoder.decode(frame.subarray(5));
          await this.handleViewerAuth(socket, viewerId, rawJson, room, passphrase, welcome);
        } else if (op === SFU_OP_NACK && frame.byteLength >= 7) {
          const count = frame[5];
          const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
          for (let i = 0; i < count && 6 + (i + 1) * 4 <= frame.byteLength; i += 1) {
            const seq = view.getUint32(6 + i * 4, false);
            const cached = this.retransmitRing.get(seq);
            if (cached) {
              await socket.send(concatBytes(new Uint8Array([SFU_OP_MEDIA]), cached));
            }
          }
        } else if (op === SFU_OP_TELEMETRY) {
          try {
            const tel = JSON.parse(textDecoder.decode(frame.subarray(1))) as {
              activeViewers?: number;
              sfuDropped?: number;
            };
            this.stats.activeViewers = tel.activeViewers ?? 0;
            this.stats.sfuDropped = tel.sfuDropped ?? 0;
            this.config.onStats?.({ ...this.stats });
          } catch {
            // Ignore malformed telemetry
          }
        }
      }
    } catch (error) {
      if (!this.abort.signal.aborted) {
        this.config.onError?.(errorMessage(error));
      }
    }
  }

  private async handleViewerAuth(
    socket: CrocSocket,
    viewerId: number,
    rawJson: string,
    room: string,
    passphrase: string,
    welcome: WireWelcome,
  ) {
    let req: WireAuthMessage;
    try {
      req = JSON.parse(rawJson) as WireAuthMessage;
    } catch {
      return;
    }

    const sendRes = async (granted: boolean, resp: WireAuthMessage) => {
      const body = textEncoder.encode(JSON.stringify(resp));
      const out = new Uint8Array(6 + body.byteLength);
      out[0] = SFU_OP_AUTH_RES;
      new DataView(out.buffer).setUint32(1, viewerId >>> 0, false);
      out[5] = granted ? 1 : 0;
      out.set(body, 6);
      await socket.send(out);
    };

    if (req.step === 1 && req.pakeA) {
      const curve = req.curve || "p256";
      const pake = new Pake(textEncoder.encode(passphrase), 1, curve, "peer-live", room);
      try {
        const initBytes = base64ToBytes(req.pakeA);
        const updated = await pake.update(initBytes);
        const salt = randomBytes(32);
        const derived = await derivePeerKeys(
          updated.key,
          salt,
          "peer-live",
          room,
          curve,
          initBytes,
          updated.bytes,
        );
        this.pendingAuth.set(viewerId, {
          key: derived.key,
          expectedConfirmA: derived.confirmationA,
          createdAt: Date.now(),
        });
        await sendRes(false, {
          step: 2,
          curve,
          pakeB: bytesToBase64(updated.bytes),
          salt: bytesToBase64(salt),
          confirmB: bytesToBase64(derived.confirmationB),
        });
      } catch {
        await sendRes(false, { step: 2, error: "Invalid PAKE handshake" });
      } finally {
        pake.release();
      }
    } else if (req.step === 3 && req.confirmA) {
      const pending = this.pendingAuth.get(viewerId);
      this.pendingAuth.delete(viewerId);
      if (!pending || !confirmPeerKey(pending.expectedConfirmA, base64ToBytes(req.confirmA))) {
        await sendRes(false, { step: 4, error: "Incorrect stream codephrase" });
        return;
      }
      const cipher = await importCipher(pending.key);
      const encryptedWelcome = await encryptAEAD(
        textEncoder.encode(JSON.stringify(welcome)),
        cipher,
      );
      await sendRes(true, {
        step: 4,
        welcome: bytesToBase64(encryptedWelcome),
      });
    }
  }
}
