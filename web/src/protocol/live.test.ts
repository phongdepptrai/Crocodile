import { describe, expect, it } from "vitest";
import { randomBytes } from "./bytes";
import {
  LIVE_FLAG_CONFIG,
  LIVE_FLAG_DROPPABLE,
  LIVE_FLAG_FEC,
  LIVE_FLAG_KEYFRAME,
  LIVE_HEADER_SIZE,
  LIVE_NONCE_SIZE,
  LIVE_STREAM_KEY_SIZE,
  LiveJitterBuffer,
  LivePacketizer,
  LiveStreamCipher,
  decodeLiveHeader,
  encodeLiveHeader,
} from "./live";

describe("CLIV 1-to-N live streaming protocol", () => {
  it("encodes 24-byte header, seals with AES-256-GCM AAD, and rejects header tampering", async () => {
    const key = randomBytes(LIVE_STREAM_KEY_SIZE);
    const salt = randomBytes(LIVE_NONCE_SIZE);
    const cipher = await LiveStreamCipher.create(key, salt);

    const header = {
      version: 1,
      flags: LIVE_FLAG_KEYFRAME,
      streamId: 0x1234,
      gopId: 7,
      seqNum: 42,
      timestampMs: 1500,
      frameId: 9,
      fragIndex: 0,
      fragTotal: 2,
      fecGroupSize: 4,
      fecIndex: 1,
    };

    const encodedHdr = encodeLiveHeader(header);
    expect(encodedHdr.byteLength).toBe(LIVE_HEADER_SIZE);
    expect(decodeLiveHeader(encodedHdr)).toEqual(header);

    const payload = new Uint8Array([10, 20, 30, 40, 50]);
    const wire = await cipher.sealPacket(header, payload);
    const opened = await cipher.openPacket(wire);
    expect(opened.header).toEqual(header);
    expect(opened.payload).toEqual(payload);

    // Flip GOPID in cleartext header and verify AEAD AAD authentication rejects it.
    const tampered = wire.slice();
    tampered[9] ^= 0x01;
    await expect(cipher.openPacket(tampered)).rejects.toThrow();
  });

  it("heals single-packet loss per block via XOR FEC and reorders out-of-order packets", async () => {
    const key = randomBytes(LIVE_STREAM_KEY_SIZE);
    const salt = randomBytes(LIVE_NONCE_SIZE);
    const cipher = await LiveStreamCipher.create(key, salt);

    const packetizer = new LivePacketizer(cipher, 777, 4);
    const jitter = new LiveJitterBuffer(cipher, 120);

    // Create a multi-fragment keyframe (~4500 bytes => 4 data packets + 1 XOR FEC parity packet).
    const bigKeyframe = new Uint8Array(4500);
    for (let i = 0; i < bigKeyframe.length; i += 1) {
      bigKeyframe[i] = (i * 31 + 7) & 0xff;
    }

    const packets = await packetizer.packetizeFrame(bigKeyframe, LIVE_FLAG_KEYFRAME, 250);
    expect(packets.length).toBe(5);
    expect(decodeLiveHeader(packets[4]).flags & LIVE_FLAG_FEC).toBe(LIVE_FLAG_FEC);

    // Drop packet #1 (the 2nd fragment of the keyframe!) and deliver remaining packets out of order.
    const networkOrder = [packets[3], packets[0], packets[4], packets[2]];
    const assembledFrames = [];
    let now = 1000;
    for (const pkt of networkOrder) {
      now += 8;
      const { frames } = await jitter.ingest(pkt, now);
      assembledFrames.push(...frames);
    }

    expect(assembledFrames.length).toBe(1);
    expect(assembledFrames[0].data).toEqual(bigKeyframe);
    const stats = jitter.snapshotStats();
    expect(stats.fecRecovered).toBe(1);
    expect(stats.packetsLost).toBe(0);
    expect(stats.framesAssembled).toBe(1);
  });

  it("delivers config headers immediately and advances past unrecoverable droppable loss", async () => {
    const key = randomBytes(LIVE_STREAM_KEY_SIZE);
    const salt = randomBytes(LIVE_NONCE_SIZE);
    const cipher = await LiveStreamCipher.create(key, salt);

    const packetizer = new LivePacketizer(cipher, 99, 0); // FEC disabled
    const jitter = new LiveJitterBuffer(cipher, 100);

    const cfgPkts = await packetizer.packetizeFrame(new Uint8Array([1, 2, 3]), LIVE_FLAG_CONFIG, 0);
    const dropPkts = await packetizer.packetizeFrame(new Uint8Array([9, 9, 9]), LIVE_FLAG_DROPPABLE, 40);
    const keyPkts = await packetizer.packetizeFrame(new Uint8Array([5, 6, 7, 8]), LIVE_FLAG_KEYFRAME, 80);

    const r1 = await jitter.ingest(cfgPkts[0], 100);
    expect(r1.frames.length).toBe(1);
    expect(r1.frames[0].flags).toBe(LIVE_FLAG_CONFIG);

    // Drop `dropPkts[0]` completely and feed `keyPkts[0]`.
    const r2 = await jitter.ingest(keyPkts[0], 120);
    expect(r2.frames.length).toBe(0); // Waiting within 100ms playout window

    // Advance clock past playout deadline (120 + 105 = 225ms) => zero HoL blocking!
    const r3 = jitter.flushExpired(225);
    expect(r3.frames.length).toBe(1);
    expect(r3.frames[0].data).toEqual(new Uint8Array([5, 6, 7, 8]));
    expect(jitter.snapshotStats().packetsLost).toBe(1);
  });
});
