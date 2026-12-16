/**
 * SceneQuery — fluent query DSL for the AI2PC scene graph.
 */

import type { SceneNode, NodeType } from '../types/scene.js';

type NodePredicate = (node: SceneNode) => boolean;

export class SceneQuery {
  private readonly _root: SceneNode;
  private readonly _predicates: readonly NodePredicate[];

  /** @internal */
  public constructor(root: SceneNode, predicates: readonly NodePredicate[] = []) {
    this._root = root;
    this._predicates = predicates;
  }

  public ofType(type: NodeType): SceneQuery {
    return this._add((n) => n.type === type);
  }

  public withLabel(pattern: string | RegExp): SceneQuery {
    return this._add((n) => {
      if (n.label === undefined) return false;
      if (typeof pattern === 'string') return n.label === pattern;
      return pattern.test(n.label);
    });
  }

  public withValue(pattern: string | RegExp): SceneQuery {
    return this._add((n) => {
      if (n.value === undefined) return false;
      if (typeof pattern === 'string') return n.value === pattern;
      return pattern.test(n.value);
    });
  }

  public byId(id: number): SceneQuery {
    return this._add((n) => n.id === id);
  }

  public interactable(): SceneQuery {
    return this._add((n) => n.interactable === true);
  }

  public focused(): SceneQuery {
    return this._add((n) => n.focused === true);
  }

  public notDisabled(): SceneQuery {
    return this._add((n) => n.disabled !== true);
  }

  public disabled(): SceneQuery {
    return this._add((n) => n.disabled === true);
  }

  public containingPoint(x: number, y: number): SceneQuery {
    return this._add(
      (n) =>
        n.bounds[0] <= x &&
        x <= n.bounds[2] &&
        n.bounds[1] <= y &&
        y <= n.bounds[3],
    );
  }

  public where(predicate: (node: SceneNode) => boolean): SceneQuery {
    return this._add(predicate);
  }

  public first(): SceneNode | undefined {
    return this._collect(true)[0];
  }

  public all(): SceneNode[] {
    return this._collect(false);
  }

  public count(): number {
    return this._collect(false).length;
  }

  public exists(): boolean {
    return this._collect(true).length > 0;
  }

  private _add(pred: NodePredicate): SceneQuery {
    return new SceneQuery(this._root, [...this._predicates, pred]);
  }

  private _collect(stopAtFirst: boolean): SceneNode[] {
    const results: SceneNode[] = [];
    this._walk(this._root, results, stopAtFirst);
    return results;
  }

  private _walk(
    node: SceneNode,
    results: SceneNode[],
    stopAtFirst: boolean,
  ): boolean {
    if (this._matches(node)) {
      results.push(node);
      if (stopAtFirst) return true;
    }
    for (const child of node.children ?? []) {
      if (this._walk(child, results, stopAtFirst) && stopAtFirst) return true;
    }
    return false;
  }

  private _matches(node: SceneNode): boolean {
    return this._predicates.every((pred) => pred(node));
  }
}
