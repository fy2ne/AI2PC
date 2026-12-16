/**
 * Tests for the AI2PC/3.0 wire framing codec — encodeFrame + FrameDecoder + RawFrameDecoder
 */

import { describe, it, expect, vi } from 'vitest';
import {
  MAX_FRAME_BYTES,
  encodeFrame,
  encodeRawFrame,
  FrameDecoder,
  RawFrameDecoder,
} from '../transport/framing.js';
import { Ai2pcProtocolError } from '../errors/Ai2pcError.js';

describe('encodeFrame', () => {
  it('aligns MAX_FRAME_BYTES to 10 MiB', () => {
    expect(MAX_FRAME_BYTES).toBe(10 * 1024 * 1024);
  });

  it('produces a 4-byte LE length header followed by UTF-8 JSON', () => {
    const payload = { type: 'HANDSHAKE', protocol: 'AI2PC/3.0', capabilities: [], mode: 'OBSERVE' };
    const frame = encodeFrame(payload);
    const expectedJson = JSON.stringify(payload);
    const expectedBody = Buffer.from(expectedJson, 'utf8');

    expect(frame.readUInt32LE(0)).toBe(expectedBody.byteLength);
    expect(frame.subarray(4).toString('utf8')).toBe(expectedJson);
  });

  it('correctly encodes payload with unicode characters', () => {
    const payload = { text: '你好 emoji 🚀' };
    const frame = encodeFrame(payload);
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    expect(frame.readUInt32LE(0)).toBe(body.byteLength);
    expect(frame.subarray(4).toString('utf8')).toBe(JSON.stringify(payload));
  });

  it('rejects outbound frames exceeding 10 MiB', () => {
    const oversized = Buffer.alloc(MAX_FRAME_BYTES + 1);
    expect(() => encodeRawFrame(oversized)).toThrow(Ai2pcProtocolError);
  });
});

describe('FrameDecoder — single and fragmented frames', () => {
  it('emits a complete frame when all bytes arrive at once', () => {
    const frames: string[] = [];
    const decoder = new FrameDecoder((json) => frames.push(json));

    const payload = { type: 'HANDSHAKE_ACK', viewport: { width: 1920, height: 1080, scale_factor: 1.0 } };
    decoder.push(encodeFrame(payload));

    expect(frames).toHaveLength(1);
    expect(JSON.parse(frames[0] ?? '')).toEqual(payload);
    expect(decoder.bufferedBytes).toBe(0);
  });

  it('reassembles a frame split across two chunks and split headers', () => {
    const frames: string[] = [];
    const decoder = new FrameDecoder((json) => frames.push(json));

    const payload = { seq: 42, type: 'DIFF' };
    const full = encodeFrame(payload);

    decoder.push(full.subarray(0, 2));
    expect(frames).toHaveLength(0);
    decoder.push(full.subarray(2, 6));
    expect(frames).toHaveLength(0);
    decoder.push(full.subarray(6));
    expect(frames).toHaveLength(1);
    expect(JSON.parse(frames[0] ?? '')).toEqual(payload);
  });

  it('handles multiple frames coalesced in one chunk', () => {
    const frames: string[] = [];
    const decoder = new FrameDecoder((json) => frames.push(json));

    const combined = Buffer.concat([
      encodeFrame({ seq: 1 }),
      encodeFrame({ seq: 2 }),
      encodeFrame({ seq: 3 }),
    ]);

    decoder.push(combined);
    expect(frames).toHaveLength(3);
    expect(JSON.parse(frames[2] ?? '')).toEqual({ seq: 3 });
  });

  it('handles a frame split across single-byte pushes', () => {
    const rawFrames: Buffer[] = [];
    const decoder = new RawFrameDecoder((buf) => rawFrames.push(Buffer.from(buf)));

    const payload = Buffer.from('A2PC\x03\x08\x00\x00', 'latin1');
    const full = encodeRawFrame(payload);

    for (let i = 0; i < full.byteLength; i++) {
      decoder.push(full.subarray(i, i + 1));
    }

    expect(rawFrames).toHaveLength(1);
    expect(rawFrames[0]).toEqual(payload);
  });
});

describe('FrameDecoder — error handling', () => {
  it('throws Ai2pcProtocolError for frames exceeding 10 MiB and resets buffer', () => {
    const decoder = new FrameDecoder(() => undefined);

    const fakeHeader = Buffer.allocUnsafe(4);
    fakeHeader.writeUInt32LE(MAX_FRAME_BYTES + 1, 0);

    expect(() => {
      decoder.push(fakeHeader);
    }).toThrow(Ai2pcProtocolError);
    expect(decoder.bufferedBytes).toBe(0);
  });

  it('calls onFrame callback with the exact JSON string', () => {
    const cb = vi.fn();
    const decoder = new FrameDecoder(cb);

    const json = '{"type":"SNAPSHOT"}';
    const body = Buffer.from(json, 'utf8');
    const header = Buffer.allocUnsafe(4);
    header.writeUInt32LE(body.byteLength, 0);

    decoder.push(Buffer.concat([header, body]));
    expect(cb).toHaveBeenCalledOnce();
    expect(cb).toHaveBeenCalledWith(json);
  });
});
