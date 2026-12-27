/**
 * AgentContext — high-level action dispatch API for AI2PC/3.0.
 */

import type { ITransport } from '../transport/ITransport.js';
import type { ActionKind, ActionMessage, ActionResultMessage } from '../types/ipc.js';
import { Ai2pcTimeoutError, Ai2pcActionError } from '../errors/Ai2pcError.js';

export interface ActionOptions {
  /** Expected scene sequence number for atomic pre-commit verification. */
  readonly expected_seq?: number;
  /** Expected perceptual hash (u64) of the target node for stale-click prevention. */
  readonly expected_dhash?: number | bigint;
  /** Enable humanized smooth cursor glide / typing cadence. */
  readonly humanize?: boolean;
  /** Post-action verification window in milliseconds (triggers `ACTION_VERIFIED`). */
  readonly verify_ms?: number;
}

export interface PendingAction {
  resolve: (result: ActionResultMessage) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

export class AgentContext {
  private readonly _transport: ITransport;
  private readonly _pending: Map<string, PendingAction>;
  private readonly _timeoutMs: number;
  private readonly _nextReqId: () => number;
  private _queue: Promise<unknown> = Promise.resolve();

  /** @internal — instantiate via `client.agent()` */
  public constructor(
    transport: ITransport,
    pending: Map<string, PendingAction>,
    timeoutMs: number,
    nextReqId: () => number,
  ) {
    this._transport = transport;
    this._pending = pending;
    this._timeoutMs = timeoutMs;
    this._nextReqId = nextReqId;
  }

  public async click(targetId: number, options?: ActionOptions): Promise<ActionResultMessage> {
    return this._dispatch('CLICK', targetId, {}, options);
  }

  public async type(
    targetId: number,
    text: string,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('TYPE', targetId, { text }, options);
  }

  public async scroll(
    targetId: number,
    deltaY: number,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('SCROLL', targetId, { delta_y: deltaY }, options);
  }

  public async key(
    targetId: number,
    vk: number,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('KEY', targetId, { vk }, options);
  }

  public async keyCode(
    targetId: number,
    keyCode: string,
    modifiers = 0,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('KEY', targetId, { key_code: keyCode, modifiers }, options);
  }

  public async hotkey(
    targetId: number,
    keyCode: string,
    modifiers: number,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('HOTKEY', targetId, { key_code: keyCode, modifiers }, options);
  }

  public async doubleClick(
    targetId: number,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('DOUBLE_CLICK', targetId, {}, options);
  }

  public async rightClick(
    targetId: number,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('RIGHT_CLICK', targetId, {}, options);
  }

  public async drag(
    targetId: number,
    toTargetId: number,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    return this._dispatch('DRAG', targetId, { to_target_id: toTargetId }, options);
  }

  public async focus(targetId: number, options?: ActionOptions): Promise<ActionResultMessage> {
    return this._dispatch('FOCUS', targetId, {}, options);
  }

  public async learn(
    targetId: number,
    label: string,
    actionResult?: string,
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    const extra: { label: string; action_result?: string } = { label };
    if (actionResult !== undefined) {
      extra.action_result = actionResult;
    }
    return this._dispatch('LEARN', targetId, extra, options);
  }

  private _dispatch(
    action: ActionKind,
    targetId: number,
    extra: {
      text?: string;
      delta_y?: number;
      vk?: number;
      key_code?: string;
      hid_usage?: number;
      modifiers?: number;
      to_target_id?: number;
      label?: string;
      action_result?: string;
    } = {},
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    const run = (): Promise<ActionResultMessage> =>
      this._sendAndWait(action, targetId, extra, options);
    const result = this._queue.then(run, run);
    this._queue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  private async _sendAndWait(
    action: ActionKind,
    targetId: number,
    extra: {
      text?: string;
      delta_y?: number;
      vk?: number;
      key_code?: string;
      hid_usage?: number;
      modifiers?: number;
      to_target_id?: number;
      label?: string;
      action_result?: string;
    } = {},
    options?: ActionOptions,
  ): Promise<ActionResultMessage> {
    const reqId = this._nextReqId();
    const key = `req:${String(reqId)}`;
    const fallbackKey = `${action}:${String(targetId)}`;

    const msg: ActionMessage = {
      type: 'ACTION',
      req_id: reqId,
      action,
      target_id: targetId,
      ...extra,
      ...(options?.expected_seq !== undefined ? { expected_seq: options.expected_seq } : {}),
      ...(options?.expected_dhash !== undefined ? { expected_dhash: options.expected_dhash } : {}),
      ...(options?.humanize !== undefined ? { humanize: options.humanize } : {}),
      ...(options?.verify_ms !== undefined ? { verify_ms: options.verify_ms } : {}),
    };

    const waiterPromise = new Promise<ActionResultMessage>((resolve, reject) => {
      const cleanup = (): void => {
        clearTimeout(timer);
        this._pending.delete(key);
        this._pending.delete(fallbackKey);
      };

      const timer = setTimeout(() => {
        cleanup();
        reject(new Ai2pcTimeoutError(`action:${action}`, this._timeoutMs));
      }, this._timeoutMs);

      const entry: PendingAction = {
        resolve: (result) => {
          cleanup();
          if (result.ok) {
            resolve(result);
          } else {
            reject(
              new Ai2pcActionError(
                action,
                targetId,
                result.error ?? 'Unknown daemon error',
              ),
            );
          }
        },
        reject: (err) => {
          cleanup();
          reject(err);
        },
        timer,
      };

      this._pending.set(key, entry);
      this._pending.set(fallbackKey, entry);
    });

    try {
      await this._transport.send(msg);
    } catch (err) {
      const entry = this._pending.get(key);
      if (entry) {
        clearTimeout(entry.timer);
        this._pending.delete(key);
        this._pending.delete(fallbackKey);
      }
      throw err;
    }

    return waiterPromise;
  }
}
