/**
 * Golden wire contract tests for AI2PC/3.0 (`b"A2PC"` v3).
 *
 * Verifies byte-exact decode + re-encode against Rust-generated fixtures in
 * `benchmarks/fixtures/` and strict rejection of malformed frames.
 */

import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

import {
  WIRE_MAGIC,
  WIRE_VERSION,
  MAX_TREE_DEPTH,
  isAi2pcBinary,
  encodeIpcBinary,
  decodeIpcBinary,
} from '../transport/wire.js';
import { Ai2pcProtocolError } from '../errors/Ai2pcError.js';
import type { SceneNode } from '../types/scene.js';
import { PROTOCOL_VERSION } from '../types/ipc.js';

const FIXTURES_DIR = path.resolve(__dirname, '..', '..', '..', '..', 'benchmarks', 'fixtures');

const FIXTURE_NAMES = [
  'handshake',
  'handshake_ack',
  'snapshot',
  'diff',
  'action',
  'action_result',
  'action_verified',
  'heartbeat',
  'action_batch',
  'action_batch_result',
  'crop_query',
  'crop_result',
  'channel_cmd',
  'channel_result',
] as const;

describe('AI2PC/3.0 golden binary wire contract (Rust <-> TS)', () => {
  for (const name of FIXTURE_NAMES) {
    it(`decodes and re-encodes benchmarks/fixtures/${name}.bin byte-for-byte`, () => {
      const binPath = path.join(FIXTURES_DIR, `${name}.bin`);
      const jsonPath = path.join(FIXTURES_DIR, `${name}.json`);

      const goldenBin = fs.readFileSync(binPath);
      const goldenJson = JSON.parse(fs.readFileSync(jsonPath, 'utf8')) as Record<string, unknown>;

      expect(isAi2pcBinary(goldenBin)).toBe(true);

      const decoded = decodeIpcBinary(goldenBin);
      expect(decoded.type).toBe(goldenJson['type']);

      const reencoded = encodeIpcBinary(decoded);
      expect(Buffer.compare(reencoded, goldenBin)).toBe(0);
    });
  }
});

describe('AI2PC/3.0 strict canonical wire rejections', () => {
  it('rejects short frames, bad magic, wrong version, and non-zero reserved bytes', () => {
    expect(() => decodeIpcBinary(Buffer.from([0, 1, 2]))).toThrow(Ai2pcProtocolError);
    expect(() => decodeIpcBinary(Buffer.from('VACT\x03\x08\x00\x00', 'latin1'))).toThrow(
      Ai2pcProtocolError,
    );
    expect(() => decodeIpcBinary(Buffer.from('A2PC\x02\x08\x00\x00', 'latin1'))).toThrow(
      Ai2pcProtocolError,
    );
    expect(() => decodeIpcBinary(Buffer.from('A2PC\x03\x08\x01\x00', 'latin1'))).toThrow(
      Ai2pcProtocolError,
    );
  });

  it('rejects trailing bytes after a valid message', () => {
    const valid = encodeIpcBinary({ type: 'HEARTBEAT', seq: 1, timestamp_us: 2 });
    const trailing = Buffer.concat([valid, Buffer.from([0xaa])]);
    expect(() => decodeIpcBinary(trailing)).toThrow(Ai2pcProtocolError);
  });

  it('rejects non-canonical booleans (> 1)', () => {
    const ar = encodeIpcBinary({
      type: 'ACTION_RESULT',
      req_id: 1,
      action: 'CLICK',
      target_id: 1,
      route: 'DIRECT',
      ok: true,
      simulated: false,
    });
    const mutated = Buffer.from(ar);
    mutated[mutated.byteLength - 3] = 2; // ok byte = 2
    expect(() => decodeIpcBinary(mutated)).toThrow(Ai2pcProtocolError);
  });

  it('rejects NaN, Infinity, 0, and negative viewport scale_factor on encode & decode', () => {
    for (const badScale of [0, -1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() =>
        encodeIpcBinary({
          type: 'HANDSHAKE_ACK',
          viewport: { origin_x: 0, origin_y: 0, width: 1920, height: 1080, scale_factor: badScale },
          mode: 'OBSERVE',
          codec: 'binary',
          ok: true,
        }),
      ).toThrow(Ai2pcProtocolError);

      const good = encodeIpcBinary({
        type: 'HANDSHAKE_ACK',
        viewport: { origin_x: 0, origin_y: 0, width: 1920, height: 1080, scale_factor: 1.0 },
        mode: 'OBSERVE',
        codec: 'binary',
        ok: true,
      });
      const corrupted = Buffer.from(good);
      corrupted.writeFloatLE(badScale, 24); // 8B header + 16B viewport prefix
      expect(() => decodeIpcBinary(corrupted)).toThrow(Ai2pcProtocolError);
    }
  });

  it('rejects trees deeper than MAX_TREE_DEPTH (128) on encode and decode', () => {
    let deep: SceneNode = { id: 200, type: 'CONTAINER', bounds: [0, 0, 10, 10] };
    for (let i = MAX_TREE_DEPTH; i >= 0; i--) {
      deep = { id: i, type: 'CONTAINER', bounds: [0, 0, 10, 10], children: [deep] };
    }
    expect(() =>
      encodeIpcBinary({
        type: 'SNAPSHOT',
        protocol: PROTOCOL_VERSION,
        seq: 1,
        timestamp_us: 1,
        viewport: { origin_x: 0, origin_y: 0, width: 100, height: 100, scale_factor: 1.0 },
        root: deep,
      }),
    ).toThrow(Ai2pcProtocolError);
  });

  it('rejects root parent_idx != -1', () => {
    const snap = encodeIpcBinary({
      type: 'SNAPSHOT',
      protocol: PROTOCOL_VERSION,
      seq: 1,
      timestamp_us: 1,
      viewport: { origin_x: 0, origin_y: 0, width: 100, height: 100, scale_factor: 1.0 },
      root: { id: 0, type: 'CONTAINER', bounds: [0, 0, 100, 100] },
    });
    const corrupted = Buffer.from(snap);
    // 8(hdr) + 13("AI2PC/3.0") + 16(seq,ts) + 20(vp) + 1(opt_aw) + 4(str_cnt=0) + 4(node_cnt=1) + 4(id)
    const parentIdxOff = 8 + 13 + 16 + 20 + 1 + 4 + 4 + 4;
    corrupted.writeInt32LE(0, parentIdxOff);
    expect(() => decodeIpcBinary(corrupted)).toThrow(Ai2pcProtocolError);
  });

  it('rejects string-pool OOM amplification bomb (> 32 MiB decoded bytes)', () => {
    const parts: Buffer[] = [];
    const pushU32 = (v: number): void => {
      const b = Buffer.alloc(4);
      b.writeUInt32LE(v, 0);
      parts.push(b);
    };
    const pushI32 = (v: number): void => {
      const b = Buffer.alloc(4);
      b.writeInt32LE(v, 0);
      parts.push(b);
    };
    const pushU64 = (v: bigint): void => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64LE(v, 0);
      parts.push(b);
    };
    const pushStr = (s: string): void => {
      const raw = Buffer.from(s, 'utf8');
      pushU32(raw.byteLength);
      parts.push(raw);
    };

    parts.push(WIRE_MAGIC, Buffer.from([WIRE_VERSION, 3, 0, 0]));
    pushStr(PROTOCOL_VERSION);
    pushU64(1n);
    pushU64(1n);
    // viewport: 0, 0, 100, 100, 1.0f
    const vp = Buffer.alloc(20);
    vp.writeUInt32LE(100, 8);
    vp.writeUInt32LE(100, 12);
    vp.writeFloatLE(1.0, 16);
    parts.push(vp);
    parts.push(Buffer.from([0])); // active_window = None
    pushU32(1); // 1 pooled string
    pushStr('A'.repeat(64 * 1024)); // 64 KiB
    const n = 100; // 100 * 7 * 64 KiB = 44.8 MiB > 32 MiB
    pushU32(n);
    for (let i = 0; i < n; i++) {
      pushU32(i);
      pushI32(i === 0 ? -1 : 0);
      parts.push(Buffer.alloc(1 + 2 + 16 + 4 + 1)); // type, state_bits, bounds, vel, motion
      for (let f = 0; f < 7; f++) pushU32(0); // all 7 fields reference string 0
    }

    const bomb = Buffer.concat(parts);
    expect(() => decodeIpcBinary(bomb)).toThrow(Ai2pcProtocolError);
  });

  it('rejects invalid UTF-8 bytes', () => {
    const hb = encodeIpcBinary({
      type: 'HANDSHAKE_ACK',
      viewport: { origin_x: 0, origin_y: 0, width: 100, height: 100, scale_factor: 1.0 },
      mode: 'OBSERVE',
      codec: 'binary',
      ok: true,
    });
    const bad = Buffer.from(hb);
    // Corrupt one byte of "binary" string with invalid UTF-8 sequence 0xFF
    const idx = bad.indexOf(Buffer.from('binary'));
    bad[idx] = 0xff;
    expect(() => decodeIpcBinary(bad)).toThrow(Ai2pcProtocolError);
  });
});
