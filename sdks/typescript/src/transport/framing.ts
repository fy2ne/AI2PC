/**
 * AI2PC/3.0 wire-framing codec.
 *
 * 4-byte little-endian u32 length prefix + payload (binary `b"A2PC"` v3 or UTF-8 JSON).
 */

import { Ai2pcProtocolError } from '../errors/Ai2pcError.js';

/** Maximum allowed frame payload size (10 MiB), matching Rust `MAX_FRAME_BYTES`. */
export const MAX_FRAME_BYTES = 10 * 1024 * 1024;

/** Size of the length prefix header in bytes. */
export const HEADER_SIZE = 4;

/**
 * Encode a JavaScript object into a length-prefixed UTF-8 JSON frame.
 */
export function encodeFrame(payload: unknown): Buffer {
  const json = JSON.stringify(payload);
  const body = Buffer.from(json, 'utf8');
  return encodeRawFrame(body);
}

/**
 * Wrap raw payload bytes (JSON or `b"A2PC"` binary) with a 4-byte LE length prefix.
 */
export function encodeRawFrame(body: Buffer | Uint8Array): Buffer {
  if (body.byteLength > MAX_FRAME_BYTES) {
    throw new Ai2pcProtocolError(
      `Frame size ${String(body.byteLength)} exceeds maximum allowed ${String(MAX_FRAME_BYTES)} bytes.`,
    );
  }
  const frame = Buffer.allocUnsafe(HEADER_SIZE + body.byteLength);
  frame.writeUInt32LE(body.byteLength, 0);
  if (Buffer.isBuffer(body)) {
    body.copy(frame, HEADER_SIZE);
  } else {
    Buffer.from(body.buffer, body.byteOffset, body.byteLength).copy(frame, HEADER_SIZE);
  }
  return frame;
}

/**
 * Stateful streaming decoder emitting raw payload Buffers for each complete frame.
 */
export class RawFrameDecoder {
  private _buffer: Buffer = Buffer.alloc(0);
  private readonly _onFrame: (payload: Buffer) => void;

  public constructor(onFrame: (payload: Buffer) => void) {
    this._onFrame = onFrame;
  }

  public push(chunk: Buffer): void {
    this._buffer = Buffer.concat([this._buffer, chunk]);

    while (this._buffer.byteLength >= HEADER_SIZE) {
      const payloadLen = this._buffer.readUInt32LE(0);

      if (payloadLen > MAX_FRAME_BYTES) {
        this.reset();
        throw new Ai2pcProtocolError(
          `Frame size ${String(payloadLen)} exceeds maximum allowed ${String(MAX_FRAME_BYTES)} bytes — ` +
            'possible protocol corruption or rogue sender.',
        );
      }

      const totalLen = HEADER_SIZE + payloadLen;
      if (this._buffer.byteLength < totalLen) {
        break;
      }

      const payloadBuf = this._buffer.subarray(HEADER_SIZE, totalLen);
      this._buffer = this._buffer.subarray(totalLen);
      this._onFrame(payloadBuf);
    }
  }

  public reset(): void {
    this._buffer = Buffer.alloc(0);
  }

  public get bufferedBytes(): number {
    return this._buffer.byteLength;
  }
}

/**
 * Stateful streaming decoder emitting UTF-8 JSON strings for each complete frame.
 */
export class FrameDecoder {
  private readonly _raw: RawFrameDecoder;

  public constructor(onFrame: (jsonPayload: string) => void) {
    this._raw = new RawFrameDecoder((buf) => {
      onFrame(buf.toString('utf8'));
    });
  }

  public push(chunk: Buffer): void {
    this._raw.push(chunk);
  }

  public reset(): void {
    this._raw.reset();
  }

  public get bufferedBytes(): number {
    return this._raw.bufferedBytes;
  }
}
