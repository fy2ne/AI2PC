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

export type ActionKind =
  | 'CLICK'
  | 'DOUBLE_CLICK'
  | 'RIGHT_CLICK'
  | 'DRAG'
  | 'TYPE'
  | 'SCROLL'
  | 'KEY'
  | 'HOTKEY'
  | 'FOCUS'
  | 'LEARN';

export const MOD_SHIFT = 1 << 0;
export const MOD_CTRL = 1 << 1;
export const MOD_ALT = 1 << 2;
export const MOD_META = 1 << 3;
export const VALID_MODIFIERS = MOD_SHIFT | MOD_CTRL | MOD_ALT | MOD_META;

export type CropFormat = 'BGRA8' | 'RGBA8';
export type ChannelKind = 'EXEC_READ' | 'EXEC_WRITE' | 'FS_READ';

export type WaitPredicate =
  | { readonly kind: 'NONE' }
  | { readonly kind: 'NODE_EXISTS'; readonly target_id: number }
  | { readonly kind: 'NODE_GONE'; readonly target_id: number }
  | { readonly kind: 'LABEL_CONTAINS'; readonly target_id: number; readonly text: string }
  | { readonly kind: 'VALUE_EQUALS'; readonly target_id: number; readonly text: string }
  | { readonly kind: 'SEQ_CHANGED'; readonly min_seq: number }
  | { readonly kind: 'DHASH_CHANGED'; readonly target_id: number; readonly prev_dhash: number | bigint };

export interface ActionStep {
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
  readonly key_code?: string;
  readonly hid_usage?: number;
  readonly modifiers?: number;
  readonly to_target_id?: number;
  readonly wait_until?: WaitPredicate;
  readonly wait_timeout_ms?: number;
}

export interface BatchStepResult {
  readonly index: number;
  readonly action: ActionKind;
  readonly target_id: number;
  readonly route: string;
  readonly ok: boolean;
  readonly simulated?: boolean;
  readonly error?: string;
}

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
  readonly key_code?: string;
  readonly hid_usage?: number;
  readonly modifiers?: number;
  readonly to_target_id?: number;
}

export interface ActionBatchMessage {
  readonly type: 'ACTION_BATCH';
  readonly req_id?: number;
  readonly stop_on_error?: boolean;
  readonly stop_on_dhash_drift?: boolean;
  readonly expected_seq?: number;
  readonly steps: readonly ActionStep[];
}

export interface ActionBatchResultMessage {
  readonly type: 'ACTION_BATCH_RESULT';
  readonly req_id: number;
  readonly ok: boolean;
  readonly completed: number;
  readonly simulated?: boolean;
  readonly results: readonly BatchStepResult[];
  readonly error?: string;
}

export interface CropQueryMessage {
  readonly type: 'CROP_QUERY';
  readonly req_id?: number;
  readonly target_id?: number;
  readonly rect?: readonly [number, number, number, number];
  readonly target_dpi?: number;
  readonly expected_seq?: number;
  readonly format?: CropFormat;
}

export interface CropResultMessage {
  readonly type: 'CROP_RESULT';
  readonly req_id: number;
  readonly ok: boolean;
  readonly seq: number;
  readonly rect: readonly [number, number, number, number];
  readonly width: number;
  readonly height: number;
  readonly format: CropFormat;
  readonly zero_copy: boolean;
  readonly pixels: readonly number[];
  readonly error?: string;
}

export interface ChannelCmdMessage {
  readonly type: 'CHANNEL_CMD';
  readonly req_id?: number;
  readonly kind: ChannelKind;
  readonly program?: string;
  readonly args: readonly string[];
  readonly path?: string;
  readonly max_bytes?: number;
  readonly timeout_ms?: number;
  readonly source_node_id?: number;
  readonly taint?: import('./scene.js').Taint;
}

export interface ChannelResultMessage {
  readonly type: 'CHANNEL_RESULT';
  readonly req_id: number;
  readonly kind: ChannelKind;
  readonly ok: boolean;
  readonly simulated?: boolean;
  readonly exit_code?: number;
  readonly stdout: readonly number[];
  readonly stderr: readonly number[];
  readonly truncated: boolean;
  readonly error?: string;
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

export type ClientMessage =
  | HandshakeMessage
  | ActionMessage
  | ActionBatchMessage
  | CropQueryMessage
  | ChannelCmdMessage;

export type ServerMessage =
  | HandshakeAckMessage
  | SnapshotMessage
  | DiffMessage
  | HeartbeatMessage
  | ActionResultMessage
  | ActionVerifiedMessage
  | ActionBatchResultMessage
  | CropResultMessage
  | ChannelResultMessage;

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

export function isActionBatchResult(m: ServerMessage): m is ActionBatchResultMessage {
  return m.type === 'ACTION_BATCH_RESULT';
}

export function isCropResult(m: ServerMessage): m is CropResultMessage {
  return m.type === 'CROP_RESULT';
}

export function isChannelResult(m: ServerMessage): m is ChannelResultMessage {
  return m.type === 'CHANNEL_RESULT';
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
