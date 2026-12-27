/**
 * AI2PC/3.0 canonical binary wire codec (`b"A2PC"` v3).
 *
 * Byte-exact mirror of `crates/ai2pc-protocol/src/wire.rs`.
 */

import { Ai2pcProtocolError } from '../errors/Ai2pcError.js';
import {
  VALID_MODIFIERS,
  type CapabilityMode,
  type CodecKind,
  type CropFormat,
  type ChannelKind,
  type WaitPredicate,
  type ActionStep,
  type BatchStepResult,
  type IpcMessage,
  type ActionKind,
  type ActionMessage,
  type ActionResultMessage,
  type ActionVerifiedMessage,
  type ActionBatchResultMessage,
  type CropResultMessage,
  type ChannelResultMessage,
  type HandshakeMessage,
  type HandshakeAckMessage,
  type HeartbeatMessage,
  type SnapshotMessage,
  type DiffMessage,
} from '../types/ipc.js';
import type {
  Bounds,
  ConfidentialityLevel,
  IntegrityLevel,
  NodeType,
  SceneGraph,
  SceneNode,
  Taint,
  Viewport,
} from '../types/scene.js';
import type { DiffFrame, Mutation, NodePatch } from '../types/diff.js';
import {
  DIRTY_BOUNDS,
  DIRTY_TYPE,
  DIRTY_LABEL,
  DIRTY_VALUE,
  DIRTY_FOCUSED,
  DIRTY_INTERACTABLE,
  DIRTY_DISABLED,
  DIRTY_SOURCE,
  DIRTY_CLASS_NAME,
  DIRTY_PHASH,
  DIRTY_COLOR,
  DIRTY_COLOR_HEX,
  DIRTY_HOVERED,
  DIRTY_PRESSED,
  DIRTY_ANIMATING,
  DIRTY_VELOCITY,
  DIRTY_MOTION,
  DIRTY_TAINT,
  VALID_DIRTY_MASK,
} from '../types/diff.js';
import { MAX_FRAME_BYTES } from './framing.js';

export const WIRE_MAGIC = Buffer.from('A2PC', 'ascii');
export const WIRE_VERSION = 3;

export const MAX_NODES = 16_384;
export const MAX_TREE_DEPTH = 128;
export const MAX_STRING_POOL = 16_384;
export const MAX_DECODED_BYTES = 32 * 1024 * 1024;
export const MAX_MUTATIONS = 65_536;
export const MAX_CAPABILITIES = 256;
export const MAX_BATCH_STEPS = 64;
export const MAX_CROP_BYTES = 4 * 1024 * 1024;
export const MAX_CHANNEL_ARGS = 64;
export const MAX_CHANNEL_OUTPUT_BYTES = 1024 * 1024;

const KIND_HANDSHAKE = 1;
const KIND_HANDSHAKE_ACK = 2;
const KIND_SNAPSHOT = 3;
const KIND_DIFF = 4;
const KIND_ACTION = 5;
const KIND_ACTION_RESULT = 6;
const KIND_ACTION_VERIFIED = 7;
const KIND_HEARTBEAT = 8;
const KIND_ACTION_BATCH = 9;
const KIND_ACTION_BATCH_RESULT = 10;
const KIND_CROP_QUERY = 11;
const KIND_CROP_RESULT = 12;
const KIND_CHANNEL_CMD = 13;
const KIND_CHANNEL_RESULT = 14;

const MUT_INSERT = 1;
const MUT_REMOVE = 2;
const MUT_UPDATE = 3;
const MUT_REPARENT = 4;
const MUT_MOVE_BATCH = 5;

const WAIT_NONE = 0;
const WAIT_NODE_EXISTS = 1;
const WAIT_NODE_GONE = 2;
const WAIT_LABEL_CONTAINS = 3;
const WAIT_VALUE_EQUALS = 4;
const WAIT_SEQ_CHANGED = 5;
const WAIT_DHASH_CHANGED = 6;

const VALID_HANDSHAKE_FLAGS = 0b0000_0011;
const VALID_DIFF_META_FLAGS = 0b0000_0011;
const VALID_ACTION_FLAGS = (1 << 13) - 1;
const VALID_STEP_FLAGS = (1 << 15) - 1;
const VALID_BATCH_FLAGS = 0b0000_0111;
const VALID_CROP_QUERY_FLAGS = 0b0000_1111;
const VALID_CHANNEL_CMD_FLAGS = 0b0011_1111;
const VALID_STATE_BITS = (1 << 15) - 1;
const NONE_STR_IDX = 0xffff_ffff;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const utf8Fatal = new TextDecoder('utf-8', { fatal: true });

export function isAi2pcBinary(buf: Buffer | Uint8Array): boolean {
  return (
    buf.byteLength >= 8 &&
    buf[0] === 0x41 &&
    buf[1] === 0x32 &&
    buf[2] === 0x50 &&
    buf[3] === 0x43 &&
    buf[4] === WIRE_VERSION
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Writer
// ─────────────────────────────────────────────────────────────────────────────

class WireWriter {
  private _buf: Buffer = Buffer.allocUnsafe(256);
  private _pos = 0;

  private _ensure(n: number): void {
    const needed = this._pos + n;
    if (needed > MAX_FRAME_BYTES) {
      throw new Ai2pcProtocolError('Encoded frame exceeds MAX_FRAME_BYTES');
    }
    if (needed <= this._buf.byteLength) return;
    let nextLen = this._buf.byteLength * 2;
    while (nextLen < needed) nextLen *= 2;
    const grown = Buffer.allocUnsafe(Math.min(nextLen, MAX_FRAME_BYTES));
    this._buf.copy(grown, 0, 0, this._pos);
    this._buf = grown;
  }

  public putBytes(b: Buffer | Uint8Array): void {
    this._ensure(b.byteLength);
    if (Buffer.isBuffer(b)) {
      b.copy(this._buf, this._pos);
    } else {
      Buffer.from(b.buffer, b.byteOffset, b.byteLength).copy(this._buf, this._pos);
    }
    this._pos += b.byteLength;
  }

  public putU8(v: number): void {
    this._ensure(1);
    this._buf.writeUInt8(v, this._pos);
    this._pos += 1;
  }

  public putU16(v: number): void {
    this._ensure(2);
    this._buf.writeUInt16LE(v, this._pos);
    this._pos += 2;
  }

  public putI16(v: number): void {
    this._ensure(2);
    this._buf.writeInt16LE(v, this._pos);
    this._pos += 2;
  }

  public putU32(v: number): void {
    if (!Number.isInteger(v) || v < 0 || v > 0xffff_ffff) {
      throw new Ai2pcProtocolError(`u32 overflow: ${String(v)}`);
    }
    this._ensure(4);
    this._buf.writeUInt32LE(v, this._pos);
    this._pos += 4;
  }

  public putI32(v: number): void {
    this._ensure(4);
    this._buf.writeInt32LE(v, this._pos);
    this._pos += 4;
  }

  public putU64(v: number | bigint): void {
    const big = typeof v === 'bigint' ? v : BigInt(v);
    if (big < 0n || big > 0xffff_ffff_ffff_ffffn) {
      throw new Ai2pcProtocolError(`u64 overflow: ${big.toString()}`);
    }
    this._ensure(8);
    this._buf.writeBigUInt64LE(big, this._pos);
    this._pos += 8;
  }

  public putF32(v: number): void {
    this._ensure(4);
    this._buf.writeFloatLE(v, this._pos);
    this._pos += 4;
  }

  public putStr(s: string): void {
    const bytes = Buffer.from(s, 'utf8');
    this.putU32(bytes.byteLength);
    this.putBytes(bytes);
  }

  public putOptStr(s: string | undefined): void {
    if (s !== undefined) {
      this.putU8(1);
      this.putStr(s);
    } else {
      this.putU8(0);
    }
  }

  public putOptBool(v: boolean | undefined): void {
    if (v === undefined) this.putU8(0);
    else if (!v) this.putU8(1);
    else this.putU8(2);
  }

  public putViewport(vp: Viewport): void {
    if (!Number.isFinite(vp.scale_factor) || vp.scale_factor <= 0) {
      throw new Ai2pcProtocolError(`Invalid viewport scale_factor: ${String(vp.scale_factor)}`);
    }
    this.putI32(vp.origin_x ?? 0);
    this.putI32(vp.origin_y ?? 0);
    this.putU32(vp.width);
    this.putU32(vp.height);
    this.putF32(vp.scale_factor);
  }

  public putTaint(t: Taint): void {
    this.putU8(integrityToU8(t.integrity));
    this.putU8(confidentialityToU8(t.confidentiality));
  }

  public finish(): Buffer {
    return Buffer.from(this._buf.subarray(0, this._pos));
  }
}

function modeToU8(m: CapabilityMode): number {
  switch (m) {
    case 'OBSERVE':
      return 0;
    case 'PLAN':
      return 1;
    case 'ASSIST':
      return 2;
    case 'ACT':
      return 3;
  }
}

function u8ToMode(v: number): CapabilityMode {
  switch (v) {
    case 0:
      return 'OBSERVE';
    case 1:
      return 'PLAN';
    case 2:
      return 'ASSIST';
    case 3:
      return 'ACT';
    default:
      throw new Ai2pcProtocolError(`Invalid capability mode tag: ${String(v)}`);
  }
}

function cropFormatToU8(f: CropFormat): number {
  return f === 'BGRA8' ? 0 : 1;
}

function u8ToCropFormat(v: number): CropFormat {
  if (v === 0) return 'BGRA8';
  if (v === 1) return 'RGBA8';
  throw new Ai2pcProtocolError(`Invalid crop format tag: ${String(v)}`);
}

function channelKindToU8(k: ChannelKind): number {
  if (k === 'EXEC_READ') return 0;
  if (k === 'EXEC_WRITE') return 1;
  return 2;
}

function u8ToChannelKind(v: number): ChannelKind {
  if (v === 0) return 'EXEC_READ';
  if (v === 1) return 'EXEC_WRITE';
  if (v === 2) return 'FS_READ';
  throw new Ai2pcProtocolError(`Invalid channel kind tag: ${String(v)}`);
}

function putWaitPredicate(w: WireWriter, pred: WaitPredicate): void {
  switch (pred.kind) {
    case 'NONE':
      w.putU8(WAIT_NONE);
      break;
    case 'NODE_EXISTS':
      w.putU8(WAIT_NODE_EXISTS);
      w.putU32(pred.target_id);
      break;
    case 'NODE_GONE':
      w.putU8(WAIT_NODE_GONE);
      w.putU32(pred.target_id);
      break;
    case 'LABEL_CONTAINS':
      w.putU8(WAIT_LABEL_CONTAINS);
      w.putU32(pred.target_id);
      w.putStr(pred.text);
      break;
    case 'VALUE_EQUALS':
      w.putU8(WAIT_VALUE_EQUALS);
      w.putU32(pred.target_id);
      w.putStr(pred.text);
      break;
    case 'SEQ_CHANGED':
      w.putU8(WAIT_SEQ_CHANGED);
      w.putU64(pred.min_seq);
      break;
    case 'DHASH_CHANGED':
      w.putU8(WAIT_DHASH_CHANGED);
      w.putU32(pred.target_id);
      w.putU64(pred.prev_dhash);
      break;
  }
}

function putActionStep(w: WireWriter, s: ActionStep): void {
  if (s.modifiers !== undefined && (s.modifiers & ~VALID_MODIFIERS) !== 0) {
    throw new Ai2pcProtocolError('Unknown modifier flag bits');
  }
  w.putStr(s.action);
  w.putU32(s.target_id);
  let flags = 0;
  if (s.text !== undefined) flags |= 1 << 0;
  if (s.delta_y !== undefined) flags |= 1 << 1;
  if (s.vk !== undefined) flags |= 1 << 2;
  if (s.label !== undefined) flags |= 1 << 3;
  if (s.action_result !== undefined) flags |= 1 << 4;
  if (s.expected_seq !== undefined) flags |= 1 << 5;
  if (s.expected_dhash !== undefined) flags |= 1 << 6;
  if (s.humanize !== undefined) flags |= 1 << 7;
  if (s.verify_ms !== undefined) flags |= 1 << 8;
  if (s.key_code !== undefined) flags |= 1 << 9;
  if (s.hid_usage !== undefined) flags |= 1 << 10;
  if (s.modifiers !== undefined) flags |= 1 << 11;
  if (s.to_target_id !== undefined) flags |= 1 << 12;
  if (s.wait_until !== undefined) flags |= 1 << 13;
  if (s.wait_timeout_ms !== undefined) flags |= 1 << 14;
  w.putU16(flags);
  if (s.text !== undefined) w.putStr(s.text);
  if (s.delta_y !== undefined) w.putI32(s.delta_y);
  if (s.vk !== undefined) w.putU16(s.vk);
  if (s.label !== undefined) w.putStr(s.label);
  if (s.action_result !== undefined) w.putStr(s.action_result);
  if (s.expected_seq !== undefined) w.putU64(s.expected_seq);
  if (s.expected_dhash !== undefined) w.putU64(s.expected_dhash);
  if (s.humanize !== undefined) w.putU8(s.humanize ? 1 : 0);
  if (s.verify_ms !== undefined) w.putU16(s.verify_ms);
  if (s.key_code !== undefined) w.putStr(s.key_code);
  if (s.hid_usage !== undefined) w.putU16(s.hid_usage);
  if (s.modifiers !== undefined) w.putU8(s.modifiers);
  if (s.to_target_id !== undefined) w.putU32(s.to_target_id);
  if (s.wait_until !== undefined) putWaitPredicate(w, s.wait_until);
  if (s.wait_timeout_ms !== undefined) w.putU16(s.wait_timeout_ms);
}

function integrityToU8(v: IntegrityLevel): number {
  switch (v) {
    case 'TRUSTED':
      return 0;
    case 'UNTRUSTED':
      return 1;
  }
}

function confidentialityToU8(v: ConfidentialityLevel): number {
  switch (v) {
    case 'PUBLIC':
      return 0;
    case 'INTERNAL':
      return 1;
    case 'SECRET':
      return 2;
  }
}

function nodeTypeToU8(nt: NodeType): number {
  switch (nt) {
    case 'CONTAINER':
      return 0;
    case 'BUTTON':
      return 1;
    case 'INPUT_FIELD':
      return 2;
    case 'TEXT':
      return 3;
    case 'IMAGE':
      return 4;
    case 'LIST':
      return 5;
    case 'ICON':
      return 6;
  }
}

function u8ToNodeType(v: number): NodeType {
  switch (v) {
    case 0:
      return 'CONTAINER';
    case 1:
      return 'BUTTON';
    case 2:
      return 'INPUT_FIELD';
    case 3:
      return 'TEXT';
    case 4:
      return 'IMAGE';
    case 5:
      return 'LIST';
    case 6:
      return 'ICON';
    default:
      throw new Ai2pcProtocolError(`Invalid node type tag: ${String(v)}`);
  }
}

function packOptBoolBits(bits: number, shift: number, v: boolean | undefined): number {
  if (v === undefined) return bits;
  let out = bits | (1 << shift);
  if (v) out |= 1 << (shift + 1);
  return out;
}

function unpackOptBoolBits(bits: number, shift: number): boolean | undefined {
  const present = (bits & (1 << shift)) !== 0;
  const value = (bits & (1 << (shift + 1))) !== 0;
  if (!present && value) {
    throw new Ai2pcProtocolError('Non-canonical unset state bit value');
  }
  return present ? value : undefined;
}

function putFlatSubtree(w: WireWriter, root: SceneNode): void {
  const entries: { parentIdx: number; node: SceneNode }[] = [];
  const stack: { node: SceneNode; parentIdx: number; depth: number }[] = [
    { node: root, parentIdx: -1, depth: 0 },
  ];

  while (stack.length > 0) {
    const item = stack.pop();
    if (!item) break;
    if (item.depth > MAX_TREE_DEPTH) {
      throw new Ai2pcProtocolError('Tree depth exceeds MAX_TREE_DEPTH');
    }
    if (entries.length >= MAX_NODES) {
      throw new Ai2pcProtocolError('Node count exceeds MAX_NODES');
    }
    const myIdx = entries.length;
    entries.push({ parentIdx: item.parentIdx, node: item.node });
    const children = item.node.children;
    if (children && children.length > 0) {
      for (let i = children.length - 1; i >= 0; i--) {
        const c = children[i];
        if (c) stack.push({ node: c, parentIdx: myIdx, depth: item.depth + 1 });
      }
    }
  }

  const poolList: string[] = [];
  const poolMap = new Map<string, number>();
  const intern = (s: string | undefined): number => {
    if (s === undefined) return NONE_STR_IDX;
    const existing = poolMap.get(s);
    if (existing !== undefined) return existing;
    if (poolList.length >= MAX_STRING_POOL) {
      throw new Ai2pcProtocolError('String pool exceeds MAX_STRING_POOL');
    }
    const idx = poolList.length;
    poolList.push(s);
    poolMap.set(s, idx);
    return idx;
  };

  const strIndices: number[][] = [];
  for (const e of entries) {
    const n = e.node;
    strIndices.push([
      intern(n.label),
      intern(n.value),
      intern(n.source),
      intern(n.class_name),
      intern(n.phash),
      intern(n.color),
      intern(n.color_hex),
    ]);
  }

  w.putU32(poolList.length);
  for (const s of poolList) {
    w.putStr(s);
  }

  w.putU32(entries.length);
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const idxs = strIndices[i];
    if (!e || !idxs) continue;
    const n = e.node;
    w.putU32(n.id);
    w.putI32(e.parentIdx);
    w.putU8(nodeTypeToU8(n.type));

    let stateBits = 0;
    stateBits = packOptBoolBits(stateBits, 0, n.focused);
    stateBits = packOptBoolBits(stateBits, 2, n.interactable);
    stateBits = packOptBoolBits(stateBits, 4, n.disabled);
    stateBits = packOptBoolBits(stateBits, 6, n.hovered);
    stateBits = packOptBoolBits(stateBits, 8, n.pressed);
    stateBits = packOptBoolBits(stateBits, 10, n.animating);
    if (n.velocity !== undefined) stateBits |= 1 << 12;
    if (n.motion !== undefined) stateBits |= 1 << 13;
    if (n.taint !== undefined) stateBits |= 1 << 14;
    w.putU16(stateBits);

    w.putI32(n.bounds[0]);
    w.putI32(n.bounds[1]);
    w.putI32(n.bounds[2]);
    w.putI32(n.bounds[3]);

    const vel = n.velocity ?? [0, 0];
    w.putI16(vel[0]);
    w.putI16(vel[1]);
    w.putU8(n.motion ?? 0);
    if (n.taint !== undefined) {
      w.putTaint(n.taint);
    }

    for (const strIdx of idxs) {
      w.putU32(strIdx);
    }
  }
}

function putPatch(w: WireWriter, p: NodePatch): void {
  const rawMask = p.dirty_mask ?? 0;
  if ((rawMask & ~VALID_DIRTY_MASK) !== 0) {
    throw new Ai2pcProtocolError('Unknown patch dirty_mask bits');
  }
  let mask = rawMask;
  if (p.bounds !== undefined) mask |= DIRTY_BOUNDS;
  if (p.type !== undefined) mask |= DIRTY_TYPE;
  if (p.label !== undefined) mask |= DIRTY_LABEL;
  if (p.value !== undefined) mask |= DIRTY_VALUE;
  if (p.focused !== undefined) mask |= DIRTY_FOCUSED;
  if (p.interactable !== undefined) mask |= DIRTY_INTERACTABLE;
  if (p.disabled !== undefined) mask |= DIRTY_DISABLED;
  if (p.source !== undefined) mask |= DIRTY_SOURCE;
  if (p.class_name !== undefined) mask |= DIRTY_CLASS_NAME;
  if (p.phash !== undefined) mask |= DIRTY_PHASH;
  if (p.color !== undefined) mask |= DIRTY_COLOR;
  if (p.color_hex !== undefined) mask |= DIRTY_COLOR_HEX;
  if (p.hovered !== undefined) mask |= DIRTY_HOVERED;
  if (p.pressed !== undefined) mask |= DIRTY_PRESSED;
  if (p.animating !== undefined) mask |= DIRTY_ANIMATING;
  if (p.velocity !== undefined) mask |= DIRTY_VELOCITY;
  if (p.motion !== undefined) mask |= DIRTY_MOTION;
  if (p.taint !== undefined) mask |= DIRTY_TAINT;

  w.putU32(mask);
  if (mask & DIRTY_BOUNDS) {
    const b = p.bounds ?? ([0, 0, 0, 0] as const);
    w.putI32(b[0]);
    w.putI32(b[1]);
    w.putI32(b[2]);
    w.putI32(b[3]);
  }
  if (mask & DIRTY_TYPE) w.putU8(nodeTypeToU8(p.type ?? 'CONTAINER'));
  if (mask & DIRTY_LABEL) w.putOptStr(p.label);
  if (mask & DIRTY_VALUE) w.putOptStr(p.value);
  if (mask & DIRTY_FOCUSED) w.putOptBool(p.focused);
  if (mask & DIRTY_INTERACTABLE) w.putOptBool(p.interactable);
  if (mask & DIRTY_DISABLED) w.putOptBool(p.disabled);
  if (mask & DIRTY_SOURCE) w.putOptStr(p.source);
  if (mask & DIRTY_CLASS_NAME) w.putOptStr(p.class_name);
  if (mask & DIRTY_PHASH) w.putOptStr(p.phash);
  if (mask & DIRTY_COLOR) w.putOptStr(p.color);
  if (mask & DIRTY_COLOR_HEX) w.putOptStr(p.color_hex);
  if (mask & DIRTY_HOVERED) w.putOptBool(p.hovered);
  if (mask & DIRTY_PRESSED) w.putOptBool(p.pressed);
  if (mask & DIRTY_ANIMATING) w.putOptBool(p.animating);
  if (mask & DIRTY_VELOCITY) {
    if (p.velocity !== undefined) {
      w.putU8(1);
      w.putI16(p.velocity[0]);
      w.putI16(p.velocity[1]);
    } else {
      w.putU8(0);
    }
  }
  if (mask & DIRTY_MOTION) {
    if (p.motion !== undefined) {
      w.putU8(1);
      w.putU8(p.motion);
    } else {
      w.putU8(0);
    }
  }
  if (mask & DIRTY_TAINT) {
    if (p.taint !== undefined) {
      w.putU8(1);
      w.putTaint(p.taint);
    } else {
      w.putU8(0);
    }
  }
}

export function encodeIpcBinary(msg: IpcMessage): Buffer {
  const w = new WireWriter();
  w.putBytes(WIRE_MAGIC);
  w.putU8(WIRE_VERSION);

  switch (msg.type) {
    case 'HANDSHAKE': {
      w.putU8(KIND_HANDSHAKE);
      w.putU16(0);
      if (msg.capabilities.length > MAX_CAPABILITIES) {
        throw new Ai2pcProtocolError('Capabilities exceed MAX_CAPABILITIES');
      }
      w.putStr(msg.protocol);
      w.putU8(modeToU8(msg.mode ?? 'OBSERVE'));
      let flags = 0;
      if (msg.token !== undefined) flags |= 1 << 0;
      if (msg.codec !== undefined) flags |= 1 << 1;
      w.putU8(flags);
      if (msg.token !== undefined) w.putStr(msg.token);
      if (msg.codec !== undefined) w.putStr(msg.codec);
      w.putU32(msg.capabilities.length);
      for (const cap of msg.capabilities) {
        w.putStr(cap);
      }
      break;
    }
    case 'HANDSHAKE_ACK': {
      w.putU8(KIND_HANDSHAKE_ACK);
      w.putU16(0);
      w.putViewport(msg.viewport);
      w.putU8(modeToU8(msg.mode ?? 'OBSERVE'));
      w.putStr(msg.codec ?? 'binary');
      w.putU8(msg.ok === false ? 0 : 1);
      w.putOptStr(msg.error);
      break;
    }
    case 'SNAPSHOT': {
      w.putU8(KIND_SNAPSHOT);
      w.putU16(0);
      const sg: SceneGraph = 'graph' in msg ? msg.graph : msg;
      w.putStr(sg.protocol);
      w.putU64(sg.seq);
      w.putU64(sg.timestamp_us);
      w.putViewport(sg.viewport);
      w.putOptStr(sg.active_window);
      putFlatSubtree(w, sg.root);
      break;
    }
    case 'DIFF': {
      w.putU8(KIND_DIFF);
      w.putU16(0);
      const diff: DiffFrame = 'diff' in msg ? msg.diff : msg;
      if (diff.mutations.length > MAX_MUTATIONS) {
        throw new Ai2pcProtocolError('Mutations exceed MAX_MUTATIONS');
      }
      w.putU64(diff.seq);
      w.putU64(diff.ack_seq);
      let metaFlags = 0;
      if (diff.viewport !== undefined) metaFlags |= 1 << 0;
      if (diff.active_window !== undefined) metaFlags |= 1 << 1;
      w.putU8(metaFlags);
      if (diff.viewport !== undefined) w.putViewport(diff.viewport);
      if (diff.active_window !== undefined) w.putStr(diff.active_window);
      w.putU32(diff.mutations.length);
      for (const m of diff.mutations) {
        switch (m.op) {
          case 'INSERT':
            w.putU8(MUT_INSERT);
            w.putU32(m.parent_id);
            putFlatSubtree(w, m.node);
            break;
          case 'REMOVE':
            w.putU8(MUT_REMOVE);
            w.putU32(m.id);
            break;
          case 'UPDATE':
            w.putU8(MUT_UPDATE);
            w.putU32(m.id);
            putPatch(w, m.patch);
            break;
          case 'REPARENT':
            w.putU8(MUT_REPARENT);
            w.putU32(m.id);
            w.putU32(m.new_parent_id);
            w.putU16(m.index);
            break;
          case 'MOVE_BATCH':
            if (m.ids.length > MAX_NODES) {
              throw new Ai2pcProtocolError('MoveBatch ids exceed MAX_NODES');
            }
            w.putU8(MUT_MOVE_BATCH);
            w.putI32(m.dx);
            w.putI32(m.dy);
            w.putU32(m.ids.length);
            for (const id of m.ids) {
              w.putU32(id);
            }
            break;
        }
      }
      break;
    }
    case 'HEARTBEAT': {
      w.putU8(KIND_HEARTBEAT);
      w.putU16(0);
      w.putU64(msg.seq);
      w.putU64(msg.timestamp_us);
      break;
    }
    case 'ACTION': {
      if (msg.modifiers !== undefined && (msg.modifiers & ~VALID_MODIFIERS) !== 0) {
        throw new Ai2pcProtocolError('Unknown modifier flag bits');
      }
      w.putU8(KIND_ACTION);
      w.putU16(0);
      w.putU64(msg.req_id ?? 0);
      w.putStr(msg.action);
      w.putU32(msg.target_id);
      let flags = 0;
      if (msg.text !== undefined) flags |= 1 << 0;
      if (msg.delta_y !== undefined) flags |= 1 << 1;
      if (msg.vk !== undefined) flags |= 1 << 2;
      if (msg.label !== undefined) flags |= 1 << 3;
      if (msg.action_result !== undefined) flags |= 1 << 4;
      if (msg.expected_seq !== undefined) flags |= 1 << 5;
      if (msg.expected_dhash !== undefined) flags |= 1 << 6;
      if (msg.humanize !== undefined) flags |= 1 << 7;
      if (msg.verify_ms !== undefined) flags |= 1 << 8;
      if (msg.key_code !== undefined) flags |= 1 << 9;
      if (msg.hid_usage !== undefined) flags |= 1 << 10;
      if (msg.modifiers !== undefined) flags |= 1 << 11;
      if (msg.to_target_id !== undefined) flags |= 1 << 12;
      w.putU16(flags);
      if (msg.text !== undefined) w.putStr(msg.text);
      if (msg.delta_y !== undefined) w.putI32(msg.delta_y);
      if (msg.vk !== undefined) w.putU16(msg.vk);
      if (msg.label !== undefined) w.putStr(msg.label);
      if (msg.action_result !== undefined) w.putStr(msg.action_result);
      if (msg.expected_seq !== undefined) w.putU64(msg.expected_seq);
      if (msg.expected_dhash !== undefined) w.putU64(msg.expected_dhash);
      if (msg.humanize !== undefined) w.putU8(msg.humanize ? 1 : 0);
      if (msg.verify_ms !== undefined) w.putU16(msg.verify_ms);
      if (msg.key_code !== undefined) w.putStr(msg.key_code);
      if (msg.hid_usage !== undefined) w.putU16(msg.hid_usage);
      if (msg.modifiers !== undefined) w.putU8(msg.modifiers);
      if (msg.to_target_id !== undefined) w.putU32(msg.to_target_id);
      break;
    }
    case 'ACTION_BATCH': {
      if (msg.steps.length === 0 || msg.steps.length > MAX_BATCH_STEPS) {
        throw new Ai2pcProtocolError('Batch steps must be in 1..=MAX_BATCH_STEPS');
      }
      w.putU8(KIND_ACTION_BATCH);
      w.putU16(0);
      w.putU64(msg.req_id ?? 0);
      let flags = 0;
      if (msg.stop_on_error !== false) flags |= 1 << 0;
      if (msg.stop_on_dhash_drift !== false) flags |= 1 << 1;
      if (msg.expected_seq !== undefined) flags |= 1 << 2;
      w.putU8(flags);
      if (msg.expected_seq !== undefined) w.putU64(msg.expected_seq);
      w.putU8(msg.steps.length);
      for (const s of msg.steps) putActionStep(w, s);
      break;
    }
    case 'ACTION_BATCH_RESULT': {
      if (msg.results.length > MAX_BATCH_STEPS) {
        throw new Ai2pcProtocolError('Batch results exceed MAX_BATCH_STEPS');
      }
      w.putU8(KIND_ACTION_BATCH_RESULT);
      w.putU16(0);
      w.putU64(msg.req_id);
      w.putU8(msg.ok ? 1 : 0);
      w.putU16(msg.completed);
      w.putU8(msg.simulated ? 1 : 0);
      w.putU8(msg.results.length);
      for (const r of msg.results) {
        w.putU16(r.index);
        w.putStr(r.action);
        w.putU32(r.target_id);
        w.putStr(r.route);
        w.putU8(r.ok ? 1 : 0);
        w.putU8(r.simulated ? 1 : 0);
        w.putOptStr(r.error);
      }
      w.putOptStr(msg.error);
      break;
    }
    case 'CROP_QUERY': {
      if (
        msg.target_dpi !== undefined &&
        (!Number.isFinite(msg.target_dpi) || msg.target_dpi <= 0 || msg.target_dpi > 4)
      ) {
        throw new Ai2pcProtocolError('Invalid crop target_dpi');
      }
      w.putU8(KIND_CROP_QUERY);
      w.putU16(0);
      w.putU64(msg.req_id ?? 0);
      let flags = 0;
      if (msg.target_id !== undefined) flags |= 1 << 0;
      if (msg.rect !== undefined) flags |= 1 << 1;
      if (msg.target_dpi !== undefined) flags |= 1 << 2;
      if (msg.expected_seq !== undefined) flags |= 1 << 3;
      w.putU8(flags);
      if (msg.target_id !== undefined) w.putU32(msg.target_id);
      if (msg.rect !== undefined) {
        w.putI32(msg.rect[0]);
        w.putI32(msg.rect[1]);
        w.putI32(msg.rect[2]);
        w.putI32(msg.rect[3]);
      }
      if (msg.target_dpi !== undefined) w.putF32(msg.target_dpi);
      if (msg.expected_seq !== undefined) w.putU64(msg.expected_seq);
      w.putU8(cropFormatToU8(msg.format ?? 'BGRA8'));
      break;
    }
    case 'CROP_RESULT': {
      if (msg.pixels.length > MAX_CROP_BYTES) {
        throw new Ai2pcProtocolError('Crop pixels exceed MAX_CROP_BYTES');
      }
      if (msg.ok) {
        if (msg.pixels.length !== msg.width * msg.height * 4) {
          throw new Ai2pcProtocolError('Crop pixels length does not match width*height*4');
        }
      } else if (msg.pixels.length !== 0) {
        throw new Ai2pcProtocolError('Failed crop must have empty pixels');
      }
      w.putU8(KIND_CROP_RESULT);
      w.putU16(0);
      w.putU64(msg.req_id);
      w.putU8(msg.ok ? 1 : 0);
      w.putU64(msg.seq);
      w.putI32(msg.rect[0]);
      w.putI32(msg.rect[1]);
      w.putI32(msg.rect[2]);
      w.putI32(msg.rect[3]);
      w.putU32(msg.width);
      w.putU32(msg.height);
      w.putU8(cropFormatToU8(msg.format));
      w.putU8(msg.zero_copy ? 1 : 0);
      w.putU32(msg.pixels.length);
      w.putBytes(Uint8Array.from(msg.pixels));
      w.putOptStr(msg.error);
      break;
    }
    case 'CHANNEL_CMD': {
      if (msg.args.length > MAX_CHANNEL_ARGS) {
        throw new Ai2pcProtocolError('Channel args exceed MAX_CHANNEL_ARGS');
      }
      w.putU8(KIND_CHANNEL_CMD);
      w.putU16(0);
      w.putU64(msg.req_id ?? 0);
      w.putU8(channelKindToU8(msg.kind));
      let flags = 0;
      if (msg.program !== undefined) flags |= 1 << 0;
      if (msg.path !== undefined) flags |= 1 << 1;
      if (msg.max_bytes !== undefined) flags |= 1 << 2;
      if (msg.timeout_ms !== undefined) flags |= 1 << 3;
      if (msg.source_node_id !== undefined) flags |= 1 << 4;
      if (msg.taint !== undefined) flags |= 1 << 5;
      w.putU8(flags);
      if (msg.program !== undefined) w.putStr(msg.program);
      w.putU32(msg.args.length);
      for (const a of msg.args) w.putStr(a);
      if (msg.path !== undefined) w.putStr(msg.path);
      if (msg.max_bytes !== undefined) w.putU32(msg.max_bytes);
      if (msg.timeout_ms !== undefined) w.putU16(msg.timeout_ms);
      if (msg.source_node_id !== undefined) w.putU32(msg.source_node_id);
      if (msg.taint !== undefined) w.putTaint(msg.taint);
      break;
    }
    case 'CHANNEL_RESULT': {
      if (
        msg.stdout.length > MAX_CHANNEL_OUTPUT_BYTES ||
        msg.stderr.length > MAX_CHANNEL_OUTPUT_BYTES
      ) {
        throw new Ai2pcProtocolError('Channel output exceeds MAX_CHANNEL_OUTPUT_BYTES');
      }
      w.putU8(KIND_CHANNEL_RESULT);
      w.putU16(0);
      w.putU64(msg.req_id);
      w.putU8(channelKindToU8(msg.kind));
      w.putU8(msg.ok ? 1 : 0);
      w.putU8(msg.simulated ? 1 : 0);
      if (msg.exit_code !== undefined) {
        w.putU8(1);
        w.putI32(msg.exit_code);
      } else {
        w.putU8(0);
      }
      w.putU32(msg.stdout.length);
      w.putBytes(Uint8Array.from(msg.stdout));
      w.putU32(msg.stderr.length);
      w.putBytes(Uint8Array.from(msg.stderr));
      w.putU8(msg.truncated ? 1 : 0);
      w.putOptStr(msg.error);
      break;
    }
    case 'ACTION_RESULT': {
      w.putU8(KIND_ACTION_RESULT);
      w.putU16(0);
      w.putU64(msg.req_id ?? 0);
      w.putStr(msg.action);
      w.putU32(msg.target_id);
      w.putStr(msg.route);
      w.putU8(msg.ok ? 1 : 0);
      w.putU8(msg.simulated ? 1 : 0);
      w.putOptStr(msg.error);
      break;
    }
    case 'ACTION_VERIFIED': {
      w.putU8(KIND_ACTION_VERIFIED);
      w.putU16(0);
      w.putU64(msg.req_id);
      w.putStr(msg.action);
      w.putU32(msg.target_id);
      w.putU8(msg.ok ? 1 : 0);
      w.putU32(msg.caused_deltas);
      w.putU8(msg.target_changed ? 1 : 0);
      w.putU64(msg.seq);
      w.putOptStr(msg.error);
      break;
    }
  }

  return w.finish();
}

// ─────────────────────────────────────────────────────────────────────────────
// Reader
// ─────────────────────────────────────────────────────────────────────────────

class WireReader {
  private readonly _buf: Buffer;
  public pos = 8;
  private _decodedBytes = 0;

  public constructor(buf: Buffer) {
    this._buf = buf;
  }

  public accountBytes(n: number): void {
    this._decodedBytes += n;
    if (this._decodedBytes > MAX_DECODED_BYTES) {
      throw new Ai2pcProtocolError('Decoded bytes exceed MAX_DECODED_BYTES');
    }
  }

  private _take(n: number): Buffer {
    if (this.pos + n > this._buf.byteLength) {
      throw new Ai2pcProtocolError('Frame too short');
    }
    const slice = this._buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return slice;
  }

  public getU8(): number {
    return this._take(1).readUInt8(0);
  }

  public getBool(): boolean {
    const v = this.getU8();
    if (v === 0) return false;
    if (v === 1) return true;
    throw new Ai2pcProtocolError(`Non-canonical bool byte: ${String(v)}`);
  }

  public getU16(): number {
    return this._take(2).readUInt16LE(0);
  }

  public getI16(): number {
    return this._take(2).readInt16LE(0);
  }

  public getU32(): number {
    return this._take(4).readUInt32LE(0);
  }

  public getI32(): number {
    return this._take(4).readInt32LE(0);
  }

  public getU64Number(): number {
    const v = this._take(8).readBigUInt64LE(0);
    return Number(v);
  }

  public getU64Lossless(): number | bigint {
    const v = this._take(8).readBigUInt64LE(0);
    return v <= MAX_SAFE_BIGINT ? Number(v) : v;
  }

  public getF32(): number {
    return this._take(4).readFloatLE(0);
  }

  public getStr(): string {
    const len = this.getU32();
    this.accountBytes(len);
    const bytes = this._take(len);
    try {
      return utf8Fatal.decode(bytes);
    } catch {
      throw new Ai2pcProtocolError('Invalid UTF-8 in binary frame');
    }
  }

  public getOptStr(): string | undefined {
    const tag = this.getU8();
    if (tag === 0) return undefined;
    if (tag === 1) return this.getStr();
    throw new Ai2pcProtocolError(`Invalid opt_str tag: ${String(tag)}`);
  }

  public getOptBool(): boolean | undefined {
    const tag = this.getU8();
    if (tag === 0) return undefined;
    if (tag === 1) return false;
    if (tag === 2) return true;
    throw new Ai2pcProtocolError(`Invalid opt_bool tag: ${String(tag)}`);
  }

  public getTaint(): Taint {
    const iTag = this.getU8();
    let integrity: IntegrityLevel;
    if (iTag === 0) integrity = 'TRUSTED';
    else if (iTag === 1) integrity = 'UNTRUSTED';
    else throw new Ai2pcProtocolError(`Invalid integrity tag: ${String(iTag)}`);

    const cTag = this.getU8();
    let confidentiality: ConfidentialityLevel;
    if (cTag === 0) confidentiality = 'PUBLIC';
    else if (cTag === 1) confidentiality = 'INTERNAL';
    else if (cTag === 2) confidentiality = 'SECRET';
    else throw new Ai2pcProtocolError(`Invalid confidentiality tag: ${String(cTag)}`);

    return { integrity, confidentiality };
  }

  public getViewport(): Viewport {
    const origin_x = this.getI32();
    const origin_y = this.getI32();
    const width = this.getU32();
    const height = this.getU32();
    const scale_factor = this.getF32();
    if (!Number.isFinite(scale_factor) || scale_factor <= 0) {
      throw new Ai2pcProtocolError(`Invalid viewport scale_factor: ${String(scale_factor)}`);
    }
    return { origin_x, origin_y, width, height, scale_factor };
  }

  public getFlatSubtree(): SceneNode {
    const strCount = this.getU32();
    if (strCount > MAX_STRING_POOL) {
      throw new Ai2pcProtocolError('String pool exceeds MAX_STRING_POOL');
    }
    const strings: string[] = [];
    const strByteLens: number[] = [];
    for (let i = 0; i < strCount; i++) {
      const s = this.getStr();
      strings.push(s);
      strByteLens.push(Buffer.byteLength(s, 'utf8'));
    }

    const nodeCount = this.getU32();
    if (nodeCount === 0) {
      throw new Ai2pcProtocolError('Empty flat node table');
    }
    if (nodeCount > MAX_NODES) {
      throw new Ai2pcProtocolError('Node count exceeds MAX_NODES');
    }
    this.accountBytes(nodeCount * 256);

    const resolveStr = (idx: number): string | undefined => {
      if (idx === NONE_STR_IDX) return undefined;
      const str = strings[idx];
      const byteLen = strByteLens[idx];
      if (str === undefined || byteLen === undefined) {
        throw new Ai2pcProtocolError('String pool index out of bounds');
      }
      this.accountBytes(byteLen);
      return str;
    };

    interface MutableNode {
      id: number;
      type: NodeType;
      bounds: Bounds;
      label?: string;
      value?: string;
      focused?: boolean;
      interactable?: boolean;
      disabled?: boolean;
      hovered?: boolean;
      pressed?: boolean;
      animating?: boolean;
      velocity?: readonly [number, number];
      motion?: number;
      taint?: Taint;
      source?: string;
      class_name?: string;
      phash?: string;
      color?: string;
      color_hex?: string;
      children?: MutableNode[];
    }

    const parentIndices: number[] = [];
    const nodes: MutableNode[] = [];
    const depths: number[] = [];

    for (let i = 0; i < nodeCount; i++) {
      const id = this.getU32();
      const parentIdx = this.getI32();
      if (i === 0) {
        if (parentIdx !== -1) {
          throw new Ai2pcProtocolError('Root node parent_idx must be -1');
        }
        depths.push(0);
      } else {
        if (parentIdx < 0 || parentIdx >= i) {
          throw new Ai2pcProtocolError('Invalid parent index');
        }
        const parentDepth = depths[parentIdx];
        if (parentDepth === undefined) {
          throw new Ai2pcProtocolError('Invalid parent index');
        }
        const d = parentDepth + 1;
        if (d > MAX_TREE_DEPTH) {
          throw new Ai2pcProtocolError('Tree depth exceeds MAX_TREE_DEPTH');
        }
        depths.push(d);
      }

      const nodeType = u8ToNodeType(this.getU8());
      const stateBits = this.getU16();
      if ((stateBits & ~VALID_STATE_BITS) !== 0) {
        throw new Ai2pcProtocolError('Unknown state_bits flag');
      }
      const focused = unpackOptBoolBits(stateBits, 0);
      const interactable = unpackOptBoolBits(stateBits, 2);
      const disabled = unpackOptBoolBits(stateBits, 4);
      const hovered = unpackOptBoolBits(stateBits, 6);
      const pressed = unpackOptBoolBits(stateBits, 8);
      const animating = unpackOptBoolBits(stateBits, 10);

      const bounds: Bounds = [
        this.getI32(),
        this.getI32(),
        this.getI32(),
        this.getI32(),
      ];
      const vx = this.getI16();
      const vy = this.getI16();
      const motionVal = this.getU8();

      let velocity: readonly [number, number] | undefined;
      if (stateBits & (1 << 12)) {
        velocity = [vx, vy];
      } else if (vx !== 0 || vy !== 0) {
        throw new Ai2pcProtocolError('Non-zero velocity without flag');
      }

      let motion: number | undefined;
      if (stateBits & (1 << 13)) {
        motion = motionVal;
      } else if (motionVal !== 0) {
        throw new Ai2pcProtocolError('Non-zero motion without flag');
      }

      const taint = stateBits & (1 << 14) ? this.getTaint() : undefined;

      const label = resolveStr(this.getU32());
      const value = resolveStr(this.getU32());
      const source = resolveStr(this.getU32());
      const class_name = resolveStr(this.getU32());
      const phash = resolveStr(this.getU32());
      const color = resolveStr(this.getU32());
      const color_hex = resolveStr(this.getU32());

      const node: MutableNode = {
        id,
        type: nodeType,
        bounds,
        ...(label !== undefined ? { label } : {}),
        ...(value !== undefined ? { value } : {}),
        ...(focused !== undefined ? { focused } : {}),
        ...(interactable !== undefined ? { interactable } : {}),
        ...(disabled !== undefined ? { disabled } : {}),
        ...(hovered !== undefined ? { hovered } : {}),
        ...(pressed !== undefined ? { pressed } : {}),
        ...(animating !== undefined ? { animating } : {}),
        ...(velocity !== undefined ? { velocity } : {}),
        ...(motion !== undefined ? { motion } : {}),
        ...(taint !== undefined ? { taint } : {}),
        ...(source !== undefined ? { source } : {}),
        ...(class_name !== undefined ? { class_name } : {}),
        ...(phash !== undefined ? { phash } : {}),
        ...(color !== undefined ? { color } : {}),
        ...(color_hex !== undefined ? { color_hex } : {}),
      };

      parentIndices.push(parentIdx);
      nodes.push(node);
    }

    // Forward attachment preserves pre-order child ordering with zero recursion.
    for (let i = 1; i < nodes.length; i++) {
      const pIdx = parentIndices[i];
      const childNode = nodes[i];
      const parent = pIdx !== undefined ? nodes[pIdx] : undefined;
      if (!parent || !childNode) {
        throw new Ai2pcProtocolError('Corrupt flat node table');
      }
      if (!parent.children) parent.children = [];
      parent.children.push(childNode);
    }

    const rootNode = nodes[0];
    if (!rootNode) {
      throw new Ai2pcProtocolError('Empty flat node table');
    }
    return rootNode as SceneNode;
  }

  public getBytes(n: number): Buffer {
    return this._take(n);
  }

  public getWaitPredicate(): WaitPredicate {
    const tag = this.getU8();
    switch (tag) {
      case WAIT_NONE:
        return { kind: 'NONE' };
      case WAIT_NODE_EXISTS:
        return { kind: 'NODE_EXISTS', target_id: this.getU32() };
      case WAIT_NODE_GONE:
        return { kind: 'NODE_GONE', target_id: this.getU32() };
      case WAIT_LABEL_CONTAINS:
        return { kind: 'LABEL_CONTAINS', target_id: this.getU32(), text: this.getStr() };
      case WAIT_VALUE_EQUALS:
        return { kind: 'VALUE_EQUALS', target_id: this.getU32(), text: this.getStr() };
      case WAIT_SEQ_CHANGED:
        return { kind: 'SEQ_CHANGED', min_seq: this.getU64Number() };
      case WAIT_DHASH_CHANGED:
        return { kind: 'DHASH_CHANGED', target_id: this.getU32(), prev_dhash: this.getU64Lossless() };
      default:
        throw new Ai2pcProtocolError(`Invalid wait predicate tag: ${String(tag)}`);
    }
  }

  public getActionStep(): ActionStep {
    const action = this.getStr() as ActionKind;
    const target_id = this.getU32();
    const flags = this.getU16();
    if ((flags & ~VALID_STEP_FLAGS) !== 0) {
      throw new Ai2pcProtocolError('Unknown action step flag bits');
    }
    const text = flags & (1 << 0) ? this.getStr() : undefined;
    const delta_y = flags & (1 << 1) ? this.getI32() : undefined;
    const vk = flags & (1 << 2) ? this.getU16() : undefined;
    const label = flags & (1 << 3) ? this.getStr() : undefined;
    const action_result = flags & (1 << 4) ? this.getStr() : undefined;
    const expected_seq = flags & (1 << 5) ? this.getU64Number() : undefined;
    const expected_dhash = flags & (1 << 6) ? this.getU64Lossless() : undefined;
    const humanize = flags & (1 << 7) ? this.getBool() : undefined;
    const verify_ms = flags & (1 << 8) ? this.getU16() : undefined;
    const key_code = flags & (1 << 9) ? this.getStr() : undefined;
    const hid_usage = flags & (1 << 10) ? this.getU16() : undefined;
    let modifiers: number | undefined;
    if (flags & (1 << 11)) {
      modifiers = this.getU8();
      if ((modifiers & ~VALID_MODIFIERS) !== 0) {
        throw new Ai2pcProtocolError('Unknown modifier flag bits');
      }
    }
    const to_target_id = flags & (1 << 12) ? this.getU32() : undefined;
    const wait_until = flags & (1 << 13) ? this.getWaitPredicate() : undefined;
    const wait_timeout_ms = flags & (1 << 14) ? this.getU16() : undefined;
    return {
      action,
      target_id,
      ...(text !== undefined ? { text } : {}),
      ...(delta_y !== undefined ? { delta_y } : {}),
      ...(vk !== undefined ? { vk } : {}),
      ...(label !== undefined ? { label } : {}),
      ...(action_result !== undefined ? { action_result } : {}),
      ...(expected_seq !== undefined ? { expected_seq } : {}),
      ...(expected_dhash !== undefined ? { expected_dhash } : {}),
      ...(humanize !== undefined ? { humanize } : {}),
      ...(verify_ms !== undefined ? { verify_ms } : {}),
      ...(key_code !== undefined ? { key_code } : {}),
      ...(hid_usage !== undefined ? { hid_usage } : {}),
      ...(modifiers !== undefined ? { modifiers } : {}),
      ...(to_target_id !== undefined ? { to_target_id } : {}),
      ...(wait_until !== undefined ? { wait_until } : {}),
      ...(wait_timeout_ms !== undefined ? { wait_timeout_ms } : {}),
    };
  }

  public getPatch(): NodePatch {
    const mask = this.getU32();
    if ((mask & ~VALID_DIRTY_MASK) !== 0) {
      throw new Ai2pcProtocolError('Unknown patch dirty_mask bits');
    }
    const patch: Record<string, unknown> = { dirty_mask: mask };

    if (mask & DIRTY_BOUNDS) {
      patch['bounds'] = [this.getI32(), this.getI32(), this.getI32(), this.getI32()];
    }
    if (mask & DIRTY_TYPE) patch['type'] = u8ToNodeType(this.getU8());
    if (mask & DIRTY_LABEL) {
      const v = this.getOptStr();
      if (v !== undefined) patch['label'] = v;
    }
    if (mask & DIRTY_VALUE) {
      const v = this.getOptStr();
      if (v !== undefined) patch['value'] = v;
    }
    if (mask & DIRTY_FOCUSED) {
      const v = this.getOptBool();
      if (v !== undefined) patch['focused'] = v;
    }
    if (mask & DIRTY_INTERACTABLE) {
      const v = this.getOptBool();
      if (v !== undefined) patch['interactable'] = v;
    }
    if (mask & DIRTY_DISABLED) {
      const v = this.getOptBool();
      if (v !== undefined) patch['disabled'] = v;
    }
    if (mask & DIRTY_SOURCE) {
      const v = this.getOptStr();
      if (v !== undefined) patch['source'] = v;
    }
    if (mask & DIRTY_CLASS_NAME) {
      const v = this.getOptStr();
      if (v !== undefined) patch['class_name'] = v;
    }
    if (mask & DIRTY_PHASH) {
      const v = this.getOptStr();
      if (v !== undefined) patch['phash'] = v;
    }
    if (mask & DIRTY_COLOR) {
      const v = this.getOptStr();
      if (v !== undefined) patch['color'] = v;
    }
    if (mask & DIRTY_COLOR_HEX) {
      const v = this.getOptStr();
      if (v !== undefined) patch['color_hex'] = v;
    }
    if (mask & DIRTY_HOVERED) {
      const v = this.getOptBool();
      if (v !== undefined) patch['hovered'] = v;
    }
    if (mask & DIRTY_PRESSED) {
      const v = this.getOptBool();
      if (v !== undefined) patch['pressed'] = v;
    }
    if (mask & DIRTY_ANIMATING) {
      const v = this.getOptBool();
      if (v !== undefined) patch['animating'] = v;
    }
    if (mask & DIRTY_VELOCITY) {
      const tag = this.getU8();
      if (tag === 1) patch['velocity'] = [this.getI16(), this.getI16()];
      else if (tag !== 0) throw new Ai2pcProtocolError(`Invalid velocity tag: ${String(tag)}`);
    }
    if (mask & DIRTY_MOTION) {
      const tag = this.getU8();
      if (tag === 1) patch['motion'] = this.getU8();
      else if (tag !== 0) throw new Ai2pcProtocolError(`Invalid motion tag: ${String(tag)}`);
    }
    if (mask & DIRTY_TAINT) {
      const tag = this.getU8();
      if (tag === 1) patch['taint'] = this.getTaint();
      else if (tag !== 0) throw new Ai2pcProtocolError(`Invalid taint tag: ${String(tag)}`);
    }

    return patch as unknown as NodePatch;
  }
}

export function decodeIpcBinary(raw: Buffer | Uint8Array): IpcMessage {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.byteLength > MAX_FRAME_BYTES) {
    throw new Ai2pcProtocolError('Frame exceeds MAX_FRAME_BYTES');
  }
  if (buf.byteLength < 8) {
    throw new Ai2pcProtocolError('Frame too short');
  }
  if (buf[0] !== 0x41 || buf[1] !== 0x32 || buf[2] !== 0x50 || buf[3] !== 0x43) {
    throw new Ai2pcProtocolError('Bad wire magic');
  }
  if (buf[4] !== WIRE_VERSION) {
    throw new Ai2pcProtocolError(`Unsupported wire version: ${String(buf[4])}`);
  }
  const kind = buf[5] ?? 0;
  if (buf[6] !== 0 || buf[7] !== 0) {
    throw new Ai2pcProtocolError('Non-zero reserved header bytes');
  }

  const r = new WireReader(buf);
  let msg: IpcMessage;

  switch (kind) {
    case KIND_HANDSHAKE: {
      const protocol = r.getStr();
      const mode = u8ToMode(r.getU8());
      const flags = r.getU8();
      if ((flags & ~VALID_HANDSHAKE_FLAGS) !== 0) {
        throw new Ai2pcProtocolError('Unknown handshake flag bits');
      }
      const token = flags & (1 << 0) ? r.getStr() : undefined;
      const codec = flags & (1 << 1) ? (r.getStr() as CodecKind) : undefined;
      const count = r.getU32();
      if (count > MAX_CAPABILITIES) {
        throw new Ai2pcProtocolError('Capabilities exceed MAX_CAPABILITIES');
      }
      const capabilities: string[] = [];
      for (let i = 0; i < count; i++) capabilities.push(r.getStr());
      const out: HandshakeMessage = {
        type: 'HANDSHAKE',
        protocol,
        capabilities,
        mode,
        ...(token !== undefined ? { token } : {}),
        ...(codec !== undefined ? { codec } : {}),
      };
      msg = out;
      break;
    }
    case KIND_HANDSHAKE_ACK: {
      const viewport = r.getViewport();
      const mode = u8ToMode(r.getU8());
      const codec = r.getStr() as CodecKind;
      const ok = r.getBool();
      const error = r.getOptStr();
      const out: HandshakeAckMessage = {
        type: 'HANDSHAKE_ACK',
        viewport,
        mode,
        codec,
        ok,
        ...(error !== undefined ? { error } : {}),
      };
      msg = out;
      break;
    }
    case KIND_SNAPSHOT: {
      const protocol = r.getStr();
      const seq = r.getU64Number();
      const timestamp_us = r.getU64Number();
      const viewport = r.getViewport();
      const active_window = r.getOptStr();
      const root = r.getFlatSubtree();
      const out: SnapshotMessage = {
        type: 'SNAPSHOT',
        protocol,
        seq,
        timestamp_us,
        viewport,
        ...(active_window !== undefined ? { active_window } : {}),
        root,
      };
      msg = out;
      break;
    }
    case KIND_DIFF: {
      const seq = r.getU64Number();
      const ack_seq = r.getU64Number();
      const metaFlags = r.getU8();
      if ((metaFlags & ~VALID_DIFF_META_FLAGS) !== 0) {
        throw new Ai2pcProtocolError('Unknown diff meta flag bits');
      }
      const viewport = metaFlags & (1 << 0) ? r.getViewport() : undefined;
      const active_window = metaFlags & (1 << 1) ? r.getStr() : undefined;
      const count = r.getU32();
      if (count > MAX_MUTATIONS) {
        throw new Ai2pcProtocolError('Mutations exceed MAX_MUTATIONS');
      }
      r.accountBytes(count * 64);
      const mutations: Mutation[] = [];
      for (let i = 0; i < count; i++) {
        const tag = r.getU8();
        switch (tag) {
          case MUT_INSERT: {
            const parent_id = r.getU32();
            const node = r.getFlatSubtree();
            mutations.push({ op: 'INSERT', parent_id, node });
            break;
          }
          case MUT_REMOVE:
            mutations.push({ op: 'REMOVE', id: r.getU32() });
            break;
          case MUT_UPDATE: {
            const id = r.getU32();
            const patch = r.getPatch();
            mutations.push({ op: 'UPDATE', id, patch });
            break;
          }
          case MUT_REPARENT: {
            const id = r.getU32();
            const new_parent_id = r.getU32();
            const index = r.getU16();
            mutations.push({ op: 'REPARENT', id, new_parent_id, index });
            break;
          }
          case MUT_MOVE_BATCH: {
            const dx = r.getI32();
            const dy = r.getI32();
            const n = r.getU32();
            if (n > MAX_NODES) {
              throw new Ai2pcProtocolError('MoveBatch exceeds MAX_NODES');
            }
            r.accountBytes(n * 4);
            const ids: number[] = [];
            for (let j = 0; j < n; j++) ids.push(r.getU32());
            mutations.push({ op: 'MOVE_BATCH', dx, dy, ids });
            break;
          }
          default:
            throw new Ai2pcProtocolError(`Invalid mutation tag: ${String(tag)}`);
        }
      }
      const out: DiffMessage = {
        type: 'DIFF',
        seq,
        ack_seq,
        ...(viewport !== undefined ? { viewport } : {}),
        ...(active_window !== undefined ? { active_window } : {}),
        mutations,
      };
      msg = out;
      break;
    }
    case KIND_HEARTBEAT: {
      const seq = r.getU64Number();
      const timestamp_us = r.getU64Number();
      const out: HeartbeatMessage = { type: 'HEARTBEAT', seq, timestamp_us };
      msg = out;
      break;
    }
    case KIND_ACTION: {
      const req_id = r.getU64Number();
      const action = r.getStr() as ActionKind;
      const target_id = r.getU32();
      const flags = r.getU16();
      if ((flags & ~VALID_ACTION_FLAGS) !== 0) {
        throw new Ai2pcProtocolError('Unknown action flag bits');
      }
      const text = flags & (1 << 0) ? r.getStr() : undefined;
      const delta_y = flags & (1 << 1) ? r.getI32() : undefined;
      const vk = flags & (1 << 2) ? r.getU16() : undefined;
      const label = flags & (1 << 3) ? r.getStr() : undefined;
      const action_result = flags & (1 << 4) ? r.getStr() : undefined;
      const expected_seq = flags & (1 << 5) ? r.getU64Number() : undefined;
      const expected_dhash = flags & (1 << 6) ? r.getU64Lossless() : undefined;
      const humanize = flags & (1 << 7) ? r.getBool() : undefined;
      const verify_ms = flags & (1 << 8) ? r.getU16() : undefined;
      const key_code = flags & (1 << 9) ? r.getStr() : undefined;
      const hid_usage = flags & (1 << 10) ? r.getU16() : undefined;
      let modifiers: number | undefined;
      if (flags & (1 << 11)) {
        modifiers = r.getU8();
        if ((modifiers & ~VALID_MODIFIERS) !== 0) {
          throw new Ai2pcProtocolError('Unknown modifier flag bits');
        }
      }
      const to_target_id = flags & (1 << 12) ? r.getU32() : undefined;
      const out: ActionMessage = {
        type: 'ACTION',
        req_id,
        action,
        target_id,
        ...(text !== undefined ? { text } : {}),
        ...(delta_y !== undefined ? { delta_y } : {}),
        ...(vk !== undefined ? { vk } : {}),
        ...(label !== undefined ? { label } : {}),
        ...(action_result !== undefined ? { action_result } : {}),
        ...(expected_seq !== undefined ? { expected_seq } : {}),
        ...(expected_dhash !== undefined ? { expected_dhash } : {}),
        ...(humanize !== undefined ? { humanize } : {}),
        ...(verify_ms !== undefined ? { verify_ms } : {}),
        ...(key_code !== undefined ? { key_code } : {}),
        ...(hid_usage !== undefined ? { hid_usage } : {}),
        ...(modifiers !== undefined ? { modifiers } : {}),
        ...(to_target_id !== undefined ? { to_target_id } : {}),
      };
      msg = out;
      break;
    }
    case KIND_ACTION_BATCH: {
      const req_id = r.getU64Number();
      const flags = r.getU8();
      if ((flags & ~VALID_BATCH_FLAGS) !== 0) {
        throw new Ai2pcProtocolError('Unknown batch flag bits');
      }
      const stop_on_error = (flags & (1 << 0)) !== 0;
      const stop_on_dhash_drift = (flags & (1 << 1)) !== 0;
      const expected_seq = flags & (1 << 2) ? r.getU64Number() : undefined;
      const count = r.getU8();
      if (count === 0 || count > MAX_BATCH_STEPS) {
        throw new Ai2pcProtocolError('Batch steps must be in 1..=MAX_BATCH_STEPS');
      }
      const steps: ActionStep[] = [];
      for (let i = 0; i < count; i++) steps.push(r.getActionStep());
      msg = {
        type: 'ACTION_BATCH',
        req_id,
        stop_on_error,
        stop_on_dhash_drift,
        ...(expected_seq !== undefined ? { expected_seq } : {}),
        steps,
      };
      break;
    }
    case KIND_ACTION_BATCH_RESULT: {
      const req_id = r.getU64Number();
      const ok = r.getBool();
      const completed = r.getU16();
      const simulated = r.getBool();
      const count = r.getU8();
      if (count > MAX_BATCH_STEPS) {
        throw new Ai2pcProtocolError('Batch results exceed MAX_BATCH_STEPS');
      }
      const results: BatchStepResult[] = [];
      for (let i = 0; i < count; i++) {
        const index = r.getU16();
        const action = r.getStr() as ActionKind;
        const target_id = r.getU32();
        const route = r.getStr();
        const stepOk = r.getBool();
        const stepSim = r.getBool();
        const stepErr = r.getOptStr();
        results.push({
          index,
          action,
          target_id,
          route,
          ok: stepOk,
          simulated: stepSim,
          ...(stepErr !== undefined ? { error: stepErr } : {}),
        });
      }
      const error = r.getOptStr();
      const out: ActionBatchResultMessage = {
        type: 'ACTION_BATCH_RESULT',
        req_id,
        ok,
        completed,
        simulated,
        results,
        ...(error !== undefined ? { error } : {}),
      };
      msg = out;
      break;
    }
    case KIND_CROP_QUERY: {
      const req_id = r.getU64Number();
      const flags = r.getU8();
      if ((flags & ~VALID_CROP_QUERY_FLAGS) !== 0) {
        throw new Ai2pcProtocolError('Unknown crop query flag bits');
      }
      const target_id = flags & (1 << 0) ? r.getU32() : undefined;
      const rect: Bounds | undefined =
        flags & (1 << 1) ? [r.getI32(), r.getI32(), r.getI32(), r.getI32()] : undefined;
      let target_dpi: number | undefined;
      if (flags & (1 << 2)) {
        target_dpi = r.getF32();
        if (!Number.isFinite(target_dpi) || target_dpi <= 0 || target_dpi > 4) {
          throw new Ai2pcProtocolError('Invalid crop target_dpi');
        }
      }
      const expected_seq = flags & (1 << 3) ? r.getU64Number() : undefined;
      const format = u8ToCropFormat(r.getU8());
      msg = {
        type: 'CROP_QUERY',
        req_id,
        ...(target_id !== undefined ? { target_id } : {}),
        ...(rect !== undefined ? { rect } : {}),
        ...(target_dpi !== undefined ? { target_dpi } : {}),
        ...(expected_seq !== undefined ? { expected_seq } : {}),
        format,
      };
      break;
    }
    case KIND_CROP_RESULT: {
      const req_id = r.getU64Number();
      const ok = r.getBool();
      const seq = r.getU64Number();
      const rect: Bounds = [r.getI32(), r.getI32(), r.getI32(), r.getI32()];
      const width = r.getU32();
      const height = r.getU32();
      const format = u8ToCropFormat(r.getU8());
      const zero_copy = r.getBool();
      const pxLen = r.getU32();
      if (pxLen > MAX_CROP_BYTES) {
        throw new Ai2pcProtocolError('Crop pixels exceed MAX_CROP_BYTES');
      }
      if (ok) {
        if (pxLen !== width * height * 4) {
          throw new Ai2pcProtocolError('Crop pixels length does not match width*height*4');
        }
      } else if (pxLen !== 0) {
        throw new Ai2pcProtocolError('Failed crop must have empty pixels');
      }
      r.accountBytes(pxLen);
      const pixels = Array.from(r.getBytes(pxLen));
      const error = r.getOptStr();
      const out: CropResultMessage = {
        type: 'CROP_RESULT',
        req_id,
        ok,
        seq,
        rect,
        width,
        height,
        format,
        zero_copy,
        pixels,
        ...(error !== undefined ? { error } : {}),
      };
      msg = out;
      break;
    }
    case KIND_CHANNEL_CMD: {
      const req_id = r.getU64Number();
      const kind = u8ToChannelKind(r.getU8());
      const flags = r.getU8();
      if ((flags & ~VALID_CHANNEL_CMD_FLAGS) !== 0) {
        throw new Ai2pcProtocolError('Unknown channel cmd flag bits');
      }
      const program = flags & (1 << 0) ? r.getStr() : undefined;
      const argCount = r.getU32();
      if (argCount > MAX_CHANNEL_ARGS) {
        throw new Ai2pcProtocolError('Channel args exceed MAX_CHANNEL_ARGS');
      }
      const args: string[] = [];
      for (let i = 0; i < argCount; i++) args.push(r.getStr());
      const path = flags & (1 << 1) ? r.getStr() : undefined;
      const max_bytes = flags & (1 << 2) ? r.getU32() : undefined;
      const timeout_ms = flags & (1 << 3) ? r.getU16() : undefined;
      const source_node_id = flags & (1 << 4) ? r.getU32() : undefined;
      const taint = flags & (1 << 5) ? r.getTaint() : undefined;
      msg = {
        type: 'CHANNEL_CMD',
        req_id,
        kind,
        ...(program !== undefined ? { program } : {}),
        args,
        ...(path !== undefined ? { path } : {}),
        ...(max_bytes !== undefined ? { max_bytes } : {}),
        ...(timeout_ms !== undefined ? { timeout_ms } : {}),
        ...(source_node_id !== undefined ? { source_node_id } : {}),
        ...(taint !== undefined ? { taint } : {}),
      };
      break;
    }
    case KIND_CHANNEL_RESULT: {
      const req_id = r.getU64Number();
      const kind = u8ToChannelKind(r.getU8());
      const ok = r.getBool();
      const simulated = r.getBool();
      const ecTag = r.getU8();
      let exit_code: number | undefined;
      if (ecTag === 1) exit_code = r.getI32();
      else if (ecTag !== 0) throw new Ai2pcProtocolError(`Invalid exit_code tag: ${String(ecTag)}`);
      const outLen = r.getU32();
      if (outLen > MAX_CHANNEL_OUTPUT_BYTES) {
        throw new Ai2pcProtocolError('Channel stdout exceeds MAX_CHANNEL_OUTPUT_BYTES');
      }
      r.accountBytes(outLen);
      const stdout = Array.from(r.getBytes(outLen));
      const errLen = r.getU32();
      if (errLen > MAX_CHANNEL_OUTPUT_BYTES) {
        throw new Ai2pcProtocolError('Channel stderr exceeds MAX_CHANNEL_OUTPUT_BYTES');
      }
      r.accountBytes(errLen);
      const stderr = Array.from(r.getBytes(errLen));
      const truncated = r.getBool();
      const error = r.getOptStr();
      const out: ChannelResultMessage = {
        type: 'CHANNEL_RESULT',
        req_id,
        kind,
        ok,
        simulated,
        ...(exit_code !== undefined ? { exit_code } : {}),
        stdout,
        stderr,
        truncated,
        ...(error !== undefined ? { error } : {}),
      };
      msg = out;
      break;
    }
    case KIND_ACTION_RESULT: {
      const req_id = r.getU64Number();
      const action = r.getStr() as ActionKind;
      const target_id = r.getU32();
      const route = r.getStr();
      const ok = r.getBool();
      const simulated = r.getBool();
      const error = r.getOptStr();
      const out: ActionResultMessage = {
        type: 'ACTION_RESULT',
        req_id,
        action,
        target_id,
        route,
        ok,
        simulated,
        ...(error !== undefined ? { error } : {}),
      };
      msg = out;
      break;
    }
    case KIND_ACTION_VERIFIED: {
      const req_id = r.getU64Number();
      const action = r.getStr() as ActionKind;
      const target_id = r.getU32();
      const ok = r.getBool();
      const caused_deltas = r.getU32();
      const target_changed = r.getBool();
      const seq = r.getU64Number();
      const error = r.getOptStr();
      const out: ActionVerifiedMessage = {
        type: 'ACTION_VERIFIED',
        req_id,
        action,
        target_id,
        ok,
        caused_deltas,
        target_changed,
        seq,
        ...(error !== undefined ? { error } : {}),
      };
      msg = out;
      break;
    }
    default:
      throw new Ai2pcProtocolError(`Unknown message kind: ${String(kind)}`);
  }

  if (r.pos !== buf.byteLength) {
    throw new Ai2pcProtocolError('Trailing bytes after message body');
  }

  return msg;
}
