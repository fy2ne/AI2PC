/**
 * Tests for StateManager — scene graph hydration and AI2PC/3.0 diff application.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { StateManager } from '../client/StateManager.js';
import { Ai2pcStateError } from '../errors/Ai2pcError.js';
import type { SceneGraph, SceneNode } from '../types/scene.js';
import { DIRTY_LABEL, type DiffFrame } from '../types/diff.js';

function makeGraph(seq: number, root: SceneNode): SceneGraph {
  return {
    protocol: 'AI2PC/3.0',
    seq,
    timestamp_us: seq * 16_000,
    viewport: { origin_x: 0, origin_y: 0, width: 1920, height: 1080, scale_factor: 1.0 },
    active_window: 'TestApp',
    root,
  };
}

function makeNode(id: number, type: SceneNode['type'] = 'CONTAINER', children?: SceneNode[]): SceneNode {
  return {
    id,
    type,
    bounds: [0, 0, 100, 50],
    ...(children !== undefined ? { children } : {}),
  };
}

function makeDiff(seq: number, ack_seq: number, mutations: DiffFrame['mutations'] = []): DiffFrame {
  return { type: 'DIFF', seq, ack_seq, mutations };
}

describe('StateManager — lifecycle', () => {
  let sm: StateManager;
  beforeEach(() => {
    sm = new StateManager();
  });

  it('starts not hydrated and throws Ai2pcStateError before snapshot', () => {
    expect(sm.isHydrated).toBe(false);
    expect(() => sm.getState()).toThrow(Ai2pcStateError);
  });

  it('hydrates on loadSnapshot and clears on reset()', () => {
    const graph = makeGraph(1, makeNode(1));
    sm.loadSnapshot(graph);
    expect(sm.isHydrated).toBe(true);
    expect(sm.getState()).toBe(graph);

    sm.reset();
    expect(sm.isHydrated).toBe(false);
    expect(() => sm.getState()).toThrow(Ai2pcStateError);
  });
});

describe('StateManager — applyDiff mutations', () => {
  it('advances seq on stable diff without mutating tree', () => {
    const sm = new StateManager();
    const root = makeNode(1, 'CONTAINER', [makeNode(2, 'BUTTON')]);
    sm.loadSnapshot(makeGraph(10, root));

    sm.applyDiff(makeDiff(11, 10));
    expect(sm.getState().seq).toBe(11);
    expect(sm.getState().root).toEqual(root);
  });

  it('applies UPDATE immutably and supports dirty_mask field clearing', () => {
    const sm = new StateManager();
    const btn: SceneNode = { id: 2, type: 'BUTTON', bounds: [0, 0, 100, 50], label: 'Old' };
    sm.loadSnapshot(makeGraph(1, makeNode(1, 'CONTAINER', [btn])));
    const before = sm.getState().root;

    sm.applyDiff(makeDiff(2, 1, [{ op: 'UPDATE', id: 2, patch: { label: 'New', hovered: true } }]));
    expect(before.children?.[0]?.label).toBe('Old');
    expect(sm.getState().root.children?.[0]?.label).toBe('New');
    expect(sm.getState().root.children?.[0]?.hovered).toBe(true);

    // Clearing label via dirty_mask with label omitted
    sm.applyDiff(makeDiff(3, 2, [{ op: 'UPDATE', id: 2, patch: { dirty_mask: DIRTY_LABEL } }]));
    expect(sm.getState().root.children?.[0]?.label).toBeUndefined();
  });

  it('applies INSERT and REMOVE', () => {
    const sm = new StateManager();
    sm.loadSnapshot(makeGraph(1, makeNode(1, 'CONTAINER')));

    sm.applyDiff(makeDiff(2, 1, [{ op: 'INSERT', parent_id: 1, node: makeNode(99, 'BUTTON') }]));
    expect(sm.getState().root.children?.map((c) => c.id)).toEqual([99]);

    sm.applyDiff(makeDiff(3, 2, [{ op: 'REMOVE', id: 99 }]));
    expect(sm.getState().root.children).toEqual([]);
  });

  it('applies REPARENT before REMOVE without losing surviving child', () => {
    const sm = new StateManager();
    const child = makeNode(3, 'BUTTON');
    const oldParent = makeNode(2, 'CONTAINER', [child]);
    const newParent = makeNode(4, 'CONTAINER');
    sm.loadSnapshot(makeGraph(1, makeNode(1, 'CONTAINER', [oldParent, newParent])));

    sm.applyDiff(
      makeDiff(2, 1, [
        { op: 'REPARENT', id: 3, new_parent_id: 4, index: 0 },
        { op: 'REMOVE', id: 2 },
      ]),
    );

    const rootChildren = sm.getState().root.children ?? [];
    expect(rootChildren.map((c) => c.id)).toEqual([4]);
    expect(rootChildren[0]?.children?.map((c) => c.id)).toEqual([3]);
  });

  it('does not drop a node when REPARENT targets a missing parent', () => {
    const sm = new StateManager();
    sm.loadSnapshot(makeGraph(1, makeNode(1, 'CONTAINER', [makeNode(2, 'BUTTON')])));

    sm.applyDiff(makeDiff(2, 1, [{ op: 'REPARENT', id: 2, new_parent_id: 999, index: 0 }]));
    expect(sm.getState().root.children?.map((c) => c.id)).toEqual([2]);
  });

  it('applies MOVE_BATCH to shift target node bounds', () => {
    const sm = new StateManager();
    sm.loadSnapshot(
      makeGraph(1, makeNode(1, 'CONTAINER', [makeNode(2, 'BUTTON'), makeNode(3, 'TEXT')])),
    );

    sm.applyDiff(makeDiff(2, 1, [{ op: 'MOVE_BATCH', dx: 15, dy: -10, ids: [2] }]));
    expect(sm.getState().root.children?.[0]?.bounds).toEqual([15, -10, 115, 40]);
    expect(sm.getState().root.children?.[1]?.bounds).toEqual([0, 0, 100, 50]);
  });

  it('throws Ai2pcStateError on mismatched ack_seq or missing snapshot', () => {
    const sm = new StateManager();
    expect(() => {
      sm.applyDiff(makeDiff(2, 1));
    }).toThrow(Ai2pcStateError);

    sm.loadSnapshot(makeGraph(10, makeNode(1)));
    expect(() => {
      sm.applyDiff(makeDiff(11, 9));
    }).toThrow(Ai2pcStateError);
  });
});
