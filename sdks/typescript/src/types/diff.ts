/**
 * AI2PC/3.0 Temporal Delta Diff Types
 *
 * Mirrors the Rust `ai2pc-protocol::diff` module.
 */

import type { NodeType, SceneNode, Bounds, Taint, Viewport } from './scene.js';

export const DIRTY_BOUNDS = 1 << 0;
export const DIRTY_TYPE = 1 << 1;
export const DIRTY_LABEL = 1 << 2;
export const DIRTY_VALUE = 1 << 3;
export const DIRTY_FOCUSED = 1 << 4;
export const DIRTY_INTERACTABLE = 1 << 5;
export const DIRTY_DISABLED = 1 << 6;
export const DIRTY_SOURCE = 1 << 7;
export const DIRTY_CLASS_NAME = 1 << 8;
export const DIRTY_PHASH = 1 << 9;
export const DIRTY_COLOR = 1 << 10;
export const DIRTY_COLOR_HEX = 1 << 11;
export const DIRTY_HOVERED = 1 << 12;
export const DIRTY_PRESSED = 1 << 13;
export const DIRTY_ANIMATING = 1 << 14;
export const DIRTY_VELOCITY = 1 << 15;
export const DIRTY_MOTION = 1 << 16;
export const DIRTY_TAINT = 1 << 17;
export const VALID_DIRTY_MASK = (1 << 18) - 1;

export interface NodePatch {
  readonly dirty_mask?: number;
  readonly bounds?: Bounds;
  readonly type?: NodeType;
  readonly label?: string;
  readonly value?: string;
  readonly focused?: boolean;
  readonly interactable?: boolean;
  readonly disabled?: boolean;
  readonly hovered?: boolean;
  readonly pressed?: boolean;
  readonly animating?: boolean;
  readonly velocity?: readonly [number, number];
  readonly motion?: number;
  readonly source?: string;
  readonly class_name?: string;
  readonly phash?: string;
  readonly color?: string;
  readonly color_hex?: string;
  readonly taint?: Taint;
}

export interface InsertMutation {
  readonly op: 'INSERT';
  readonly parent_id: number;
  readonly node: SceneNode;
}

export interface RemoveMutation {
  readonly op: 'REMOVE';
  readonly id: number;
}

export interface UpdateMutation {
  readonly op: 'UPDATE';
  readonly id: number;
  readonly patch: NodePatch;
}

export interface ReparentMutation {
  readonly op: 'REPARENT';
  readonly id: number;
  readonly new_parent_id: number;
  readonly index: number;
}

export interface MoveBatchMutation {
  readonly op: 'MOVE_BATCH';
  readonly dx: number;
  readonly dy: number;
  readonly ids: readonly number[];
}

export type Mutation =
  | InsertMutation
  | RemoveMutation
  | UpdateMutation
  | ReparentMutation
  | MoveBatchMutation;

export interface DiffFrame {
  readonly type?: 'DIFF';
  readonly seq: number;
  readonly ack_seq: number;
  readonly viewport?: Viewport;
  readonly active_window?: string;
  readonly mutations: readonly Mutation[];
}

export function isInsert(m: Mutation): m is InsertMutation {
  return m.op === 'INSERT';
}

export function isRemove(m: Mutation): m is RemoveMutation {
  return m.op === 'REMOVE';
}

export function isUpdate(m: Mutation): m is UpdateMutation {
  return m.op === 'UPDATE';
}

export function isReparent(m: Mutation): m is ReparentMutation {
  return m.op === 'REPARENT';
}

export function isMoveBatch(m: Mutation): m is MoveBatchMutation {
  return m.op === 'MOVE_BATCH';
}
