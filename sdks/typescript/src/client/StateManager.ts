/**
 * StateManager — in-memory scene graph hydration engine.
 *
 * Maintains the authoritative scene graph by loading snapshots and applying
 * temporal diffs (`INSERT`, `REMOVE`, `UPDATE`, `REPARENT`, `MOVE_BATCH`).
 */

import type { SceneGraph, SceneNode } from '../types/scene.js';
import type {
  DiffFrame,
  Mutation,
  NodePatch,
  InsertMutation,
  UpdateMutation,
  ReparentMutation,
} from '../types/diff.js';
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
} from '../types/diff.js';
import { Ai2pcStateError } from '../errors/Ai2pcError.js';

export class StateManager {
  private _current: SceneGraph | null = null;

  public get isHydrated(): boolean {
    return this._current !== null;
  }

  public getState(): SceneGraph {
    if (!this._current) {
      throw new Ai2pcStateError(
        'Scene graph is not yet hydrated. Wait for the "snapshot" event before querying state.',
      );
    }
    return this._current;
  }

  public loadSnapshot(graph: SceneGraph): void {
    this._current = graph;
  }

  public applyDiff(diff: DiffFrame): void {
    if (!this._current) {
      throw new Ai2pcStateError(
        'Cannot apply diff: no snapshot loaded. The connection may have missed the initial snapshot.',
      );
    }

    if (diff.ack_seq !== this._current.seq) {
      throw new Ai2pcStateError(
        `Diff sequence mismatch: expected ack_seq=${String(this._current.seq)}, ` +
          `got ack_seq=${String(diff.ack_seq)}. A frame was dropped; re-sync on the next snapshot.`,
      );
    }

    const nextViewport = diff.viewport ?? this._current.viewport;
    const nextActiveWindow = diff.active_window ?? this._current.active_window;

    if (diff.mutations.length === 0) {
      this._current = {
        ...this._current,
        seq: diff.seq,
        viewport: nextViewport,
        ...(nextActiveWindow !== undefined ? { active_window: nextActiveWindow } : {}),
      };
      return;
    }

    const newRoot = applyMutationsToNode(this._current.root, diff.mutations);
    this._current = {
      ...this._current,
      seq: diff.seq,
      viewport: nextViewport,
      ...(nextActiveWindow !== undefined ? { active_window: nextActiveWindow } : {}),
      root: newRoot,
    };
  }

  public reset(): void {
    this._current = null;
  }
}

function applyMutationsToNode(
  root: SceneNode,
  mutations: readonly Mutation[],
): SceneNode {
  let current = root;
  for (const mutation of mutations) {
    current = applyOneMutation(current, mutation);
  }
  return current;
}

function applyOneMutation(root: SceneNode, mutation: Mutation): SceneNode {
  switch (mutation.op) {
    case 'INSERT':
      return applyInsert(root, mutation);
    case 'REMOVE':
      return applyRemove(root, mutation.id);
    case 'UPDATE':
      return applyUpdate(root, mutation);
    case 'REPARENT':
      return applyReparent(root, mutation);
    case 'MOVE_BATCH':
      return applyMoveBatch(root, new Set(mutation.ids), mutation.dx, mutation.dy);
  }
}

function applyInsert(node: SceneNode, mutation: InsertMutation): SceneNode {
  const inserted = insertUnderParent(node, mutation.parent_id, mutation.node);
  if (inserted.found) {
    return inserted.node;
  }
  // Fallback: attach under root if parent_id wasn't found (matches Rust apply_diff)
  const existingChildren = node.children ?? [];
  return { ...node, children: [...existingChildren, mutation.node] };
}

function insertUnderParent(
  node: SceneNode,
  parentId: number,
  childNode: SceneNode,
  index?: number,
): { node: SceneNode; found: boolean } {
  if (node.id === parentId) {
    const existing = node.children ?? [];
    const next = [...existing];
    if (index === undefined) {
      next.push(childNode);
    } else {
      const pos = Math.max(0, Math.min(index, next.length));
      next.splice(pos, 0, childNode);
    }
    return { node: { ...node, children: next }, found: true };
  }
  const children = node.children;
  if (!children || children.length === 0) {
    return { node, found: false };
  }
  for (let i = 0; i < children.length; i++) {
    const child = children[i];
    if (!child) continue;
    const res = insertUnderParent(child, parentId, childNode, index);
    if (res.found) {
      const next = [...children];
      next[i] = res.node;
      return { node: { ...node, children: next }, found: true };
    }
  }
  return { node, found: false };
}

function applyRemove(node: SceneNode, targetId: number): SceneNode {
  return takeNode(node, targetId).root;
}

function takeNode(
  node: SceneNode,
  targetId: number,
): { root: SceneNode; taken: SceneNode | undefined } {
  const children = node.children;
  if (!children || children.length === 0) {
    return { root: node, taken: undefined };
  }
  const directIdx = children.findIndex((c) => c.id === targetId);
  if (directIdx !== -1) {
    const taken = children[directIdx];
    const next = [...children.slice(0, directIdx), ...children.slice(directIdx + 1)];
    return { root: { ...node, children: next }, taken };
  }
  for (let i = 0; i < children.length; i++) {
    const child = children[i];
    if (!child) continue;
    const res = takeNode(child, targetId);
    if (res.taken !== undefined) {
      const next = [...children];
      next[i] = res.root;
      return { root: { ...node, children: next }, taken: res.taken };
    }
  }
  return { root: node, taken: undefined };
}

function containsNode(node: SceneNode, targetId: number): boolean {
  if (node.id === targetId) return true;
  for (const child of node.children ?? []) {
    if (containsNode(child, targetId)) return true;
  }
  return false;
}

function applyReparent(root: SceneNode, mutation: ReparentMutation): SceneNode {
  // Never drop the node if the destination parent doesn't exist or would form a cycle.
  if (mutation.id === mutation.new_parent_id) return root;
  if (!containsNode(root, mutation.new_parent_id)) return root;

  const { root: withoutNode, taken } = takeNode(root, mutation.id);
  if (!taken) return root;

  // Reject reparenting into own descendant (cycle guard).
  if (containsNode(taken, mutation.new_parent_id)) return root;

  const inserted = insertUnderParent(withoutNode, mutation.new_parent_id, taken, mutation.index);
  return inserted.found ? inserted.node : root;
}

function applyMoveBatch(
  node: SceneNode,
  ids: ReadonlySet<number>,
  dx: number,
  dy: number,
): SceneNode {
  const hit = ids.has(node.id);
  const children = node.children;
  const newChildren =
    children && children.length > 0
      ? children.map((c) => applyMoveBatch(c, ids, dx, dy))
      : children;
  const childChanged =
    children !== undefined &&
    (newChildren?.some((c, i) => c !== children[i]) ?? false);
  if (!hit && !childChanged) return node;
  return {
    ...node,
    ...(hit
      ? {
          bounds: [
            node.bounds[0] + dx,
            node.bounds[1] + dy,
            node.bounds[2] + dx,
            node.bounds[3] + dy,
          ] as const,
        }
      : {}),
    ...(childChanged ? { children: newChildren } : {}),
  };
}

function applyUpdate(node: SceneNode, mutation: UpdateMutation): SceneNode {
  if (node.id === mutation.id) {
    return mergeNodePatch(node, mutation.patch);
  }
  const children = node.children;
  if (!children || children.length === 0) return node;

  const newChildren = children.map((c) => applyUpdate(c, mutation));
  if (newChildren.every((c, i) => c === children[i])) return node;
  return { ...node, children: newChildren };
}

function mergeNodePatch(node: SceneNode, patch: NodePatch): SceneNode {
  const m = patch.dirty_mask ?? 0;
  const pick = <T>(
    bit: number,
    patchVal: T | undefined,
    currVal: T | undefined,
  ): T | undefined => {
    if ((m & bit) !== 0 || patchVal !== undefined) return patchVal;
    return currVal;
  };

  const bounds = (m & DIRTY_BOUNDS) !== 0 && patch.bounds !== undefined ? patch.bounds : (patch.bounds ?? node.bounds);
  const type = (m & DIRTY_TYPE) !== 0 && patch.type !== undefined ? patch.type : (patch.type ?? node.type);
  const label = pick(DIRTY_LABEL, patch.label, node.label);
  const value = pick(DIRTY_VALUE, patch.value, node.value);
  const focused = pick(DIRTY_FOCUSED, patch.focused, node.focused);
  const interactable = pick(DIRTY_INTERACTABLE, patch.interactable, node.interactable);
  const disabled = pick(DIRTY_DISABLED, patch.disabled, node.disabled);
  const hovered = pick(DIRTY_HOVERED, patch.hovered, node.hovered);
  const pressed = pick(DIRTY_PRESSED, patch.pressed, node.pressed);
  const animating = pick(DIRTY_ANIMATING, patch.animating, node.animating);
  const velocity = pick(DIRTY_VELOCITY, patch.velocity, node.velocity);
  const motion = pick(DIRTY_MOTION, patch.motion, node.motion);
  const source = pick(DIRTY_SOURCE, patch.source, node.source);
  const class_name = pick(DIRTY_CLASS_NAME, patch.class_name, node.class_name);
  const phash = pick(DIRTY_PHASH, patch.phash, node.phash);
  const color = pick(DIRTY_COLOR, patch.color, node.color);
  const color_hex = pick(DIRTY_COLOR_HEX, patch.color_hex, node.color_hex);
  const taint = pick(DIRTY_TAINT, patch.taint, node.taint);

  return {
    id: node.id,
    type,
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
    ...(node.children !== undefined ? { children: node.children } : {}),
  };
}
