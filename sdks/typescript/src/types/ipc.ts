/**
 * AI2PC/3.0 IPC Message Types
 *
 * Complete discriminated union of messages exchanged between `ai2pcd` and SDK clients.
 */

import type { SceneGraph, Viewport } from './scene.js';
import type { DiffFrame } from './diff.js';

export type CapabilityMode = 'OBSERVE' | 'PLAN' | 'ASSIST' | 'ACT';
export type CodecKind = 'binary' | 'json';

export interface HandshakeMessage {
  readonly type: 'HANDSHAKE';
  readonly protocol: string;
  readonly capabilities: readonly string[];
  readonly mode?: CapabilityMode;
  readonly token?: string;
  readonly codec?: CodecKind;
}

export interface HandshakeAckMessage {
  readonly type: 'HANDSHAKE_ACK';
  readonly viewport: Viewport;
  readonly mode?: CapabilityMode;
  readonly codec?: CodecKind;
  readonly ok?: boolean;
  readonly error?: string;
}

export type SnapshotMessage =
  | (SceneGraph & { readonly type: 'SNAPSHOT' })
  | {
      readonly type: 'SNAPSHOT';
      readonly graph: SceneGraph;
    };

export type DiffMessage =
  | (DiffFrame & { readonly type: 'DIFF' })
  | {
      readonly type: 'DIFF';
      readonly diff: DiffFrame;
    };

export interface HeartbeatMessage {
  readonly type: 'HEARTBEAT';
  readonly seq: number;
  readonly timestamp_us: number;
}

export type ActionKind = 'CLICK' | 'TYPE' | 'SCROLL' | 'KEY' | 'FOCUS' | 'LEARN';

export interface ActionMessage {
  readonly type: 'ACTION';
  readonly req_id?: number;
  readonly action: ActionKind;
  readonly target_id: number;
  readonly text?: string;
  readonly delta_y?: number;
  readonly vk?: number;
  readonly label?: string;
  readonly action_result?: string;
  readonly expected_seq?: number;
  readonly expected_dhash?: number | bigint;
  readonly humanize?: boolean;
  readonly verify_ms?: number;
}

export interface ActionResultMessage {
  readonly type: 'ACTION_RESULT';
  readonly req_id?: number;
  readonly action: ActionKind;
  readonly target_id: number;
  readonly route: string;
  readonly ok: boolean;
  readonly simulated?: boolean;
  readonly error?: string;
}

export interface ActionVerifiedMessage {
  readonly type: 'ACTION_VERIFIED';
  readonly req_id: number;
  readonly action: ActionKind;
  readonly target_id: number;
  readonly ok: boolean;
  readonly caused_deltas: number;
  readonly target_changed: boolean;
  readonly seq: number;
  readonly error?: string;
}

export type ClientMessage = HandshakeMessage | ActionMessage;

export type ServerMessage =
  | HandshakeAckMessage
  | SnapshotMessage
  | DiffMessage
  | HeartbeatMessage
  | ActionResultMessage
  | ActionVerifiedMessage;

export type IpcMessage = ClientMessage | ServerMessage;

export function isHandshakeAck(m: ServerMessage): m is HandshakeAckMessage {
  return m.type === 'HANDSHAKE_ACK';
}

export function isSnapshot(m: ServerMessage): m is SnapshotMessage {
  return m.type === 'SNAPSHOT';
}

export function isDiff(m: ServerMessage): m is DiffMessage {
  return m.type === 'DIFF';
}

export function isHeartbeat(m: ServerMessage): m is HeartbeatMessage {
  return m.type === 'HEARTBEAT';
}

export function isActionResult(m: ServerMessage): m is ActionResultMessage {
  return m.type === 'ACTION_RESULT';
}

export function isActionVerified(m: ServerMessage): m is ActionVerifiedMessage {
  return m.type === 'ACTION_VERIFIED';
}

export const PROTOCOL_VERSION = 'AI2PC/3.0';

export const DEFAULT_CAPABILITIES: readonly string[] = [
  'DIFF',
  'SNAPSHOT',
  'ACTION',
  'ACTION_RESULT',
  'ACTION_VERIFIED',
  'HEARTBEAT',
] as const;
