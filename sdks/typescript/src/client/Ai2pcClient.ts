/**
 * Ai2pcClient — primary client for the AI2PC/3.0 TypeScript SDK.
 */

import EventEmitter from 'eventemitter3';

import type { SceneGraph, Taint, Viewport } from '../types/scene.js';
import type { DiffFrame } from '../types/diff.js';
import type {
  ServerMessage,
  ClientMessage,
  SnapshotMessage,
  DiffMessage,
  HeartbeatMessage,
  ActionResultMessage,
  ActionVerifiedMessage,
  ActionBatchMessage,
  ActionBatchResultMessage,
  ActionStep,
  CropQueryMessage,
  CropResultMessage,
  CropFormat,
  ChannelCmdMessage,
  ChannelResultMessage,
  ChannelKind,
  HandshakeMessage,
  CapabilityMode,
  CodecKind,
} from '../types/ipc.js';
import {
  PROTOCOL_VERSION,
  DEFAULT_CAPABILITIES,
  isHandshakeAck,
  isSnapshot,
  isDiff,
  isHeartbeat,
  isActionResult,
  isActionVerified,
  isActionBatchResult,
  isCropResult,
  isChannelResult,
} from '../types/ipc.js';
import type { ITransport } from '../transport/ITransport.js';
import { StateManager } from './StateManager.js';
import { resolveOptions } from './Ai2pcClientOptions.js';
import type { Ai2pcClientOptions } from './Ai2pcClientOptions.js';
import { AgentContext } from '../agent/AgentContext.js';
import type { PendingAction } from '../agent/AgentContext.js';
import { SceneQuery } from '../query/SceneQuery.js';
import {
  Ai2pcConnectionError,
  Ai2pcTimeoutError,
} from '../errors/Ai2pcError.js';

export type ClientState =
  | 'idle'
  | 'connecting'
  | 'handshaking'
  | 'connected'
  | 'disconnected'
  | 'closed';

export type Ai2pcFrame =
  | { type: 'SNAPSHOT'; graph: SceneGraph }
  | { type: 'DIFF'; diff: DiffFrame };

export interface Ai2pcClientEvents {
  snapshot: (graph: SceneGraph) => void;
  diff: (diff: DiffFrame) => void;
  heartbeat: (heartbeat: HeartbeatMessage) => void;
  actionVerified: (verified: ActionVerifiedMessage) => void;
  close: (reason: string) => void;
  error: (err: Error) => void;
  connected: () => void;
  disconnected: (reason: string) => void;
  state: (graph: SceneGraph) => void;
}

export class Ai2pcClient extends EventEmitter<Ai2pcClientEvents> {
  private readonly _transport: ITransport;
  private readonly _options: ReturnType<typeof resolveOptions>;
  private readonly _state: StateManager = new StateManager();

  private _clientState: ClientState = 'idle';
  private _reqCounter = 0;
  private _negotiatedMode: CapabilityMode;
  private _negotiatedCodec: CodecKind;
  private _viewport: Viewport | null = null;
  private _listenersBound = false;

  private readonly _pendingActions = new Map<string, PendingAction>();
  private readonly _pendingRequests = new Map<
    string,
    {
      resolve: (msg: ServerMessage) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  private readonly _onMessageBound: (msg: ServerMessage) => void;
  private readonly _onCloseBound: (reason: string) => void;
  private readonly _onTransportErrorBound: (err: Error) => void;

  private _frameQueue: {
    resolve: (value: IteratorResult<Ai2pcFrame>) => void;
  }[] = [];
  private _frameBuffer: Ai2pcFrame[] = [];
  private _framingDone = false;

  public constructor(options: Ai2pcClientOptions = {}) {
    super();
    this._options = resolveOptions(options);
    this._transport = this._options.transport;
    this._negotiatedMode = this._options.mode;
    this._negotiatedCodec = this._options.codec;
    this._onMessageBound = this._onMessage.bind(this);
    this._onCloseBound = this._onClose.bind(this);
    this._onTransportErrorBound = this._onTransportError.bind(this);
  }

  public async connect(): Promise<void> {
    if (this._clientState !== 'idle' && this._clientState !== 'disconnected') {
      throw new Ai2pcConnectionError(
        '',
        `Cannot connect: client is in state "${this._clientState}"`,
      );
    }

    this._clientState = 'connecting';
    this._framingDone = false;

    if (!this._listenersBound) {
      this._transport.on('message', this._onMessageBound);
      this._transport.on('close', this._onCloseBound);
      this._transport.on('error', this._onTransportErrorBound);
      this._listenersBound = true;
    }

    await this._transport.connect();

    this._clientState = 'handshaking';
    await this._doHandshake();

    this._clientState = 'connected';
    this.emit('connected');
  }

  public close(): void {
    if (this._clientState === 'closed') return;
    this._clientState = 'closed';

    const seen = new Set<PendingAction>();
    for (const waiter of this._pendingActions.values()) {
      if (seen.has(waiter)) continue;
      seen.add(waiter);
      clearTimeout(waiter.timer);
      waiter.reject(new Ai2pcConnectionError('', 'Client closed'));
    }
    this._pendingActions.clear();

    for (const waiter of this._pendingRequests.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Ai2pcConnectionError('', 'Client closed'));
    }
    this._pendingRequests.clear();

    this._transport.close();
    this._state.reset();

    this._framingDone = true;
    for (const waiter of this._frameQueue) {
      waiter.resolve({ value: undefined as unknown as Ai2pcFrame, done: true });
    }
    this._frameQueue = [];

    this.emit('close', 'Client closed by application');
    this.emit('disconnected', 'Client closed by application');
  }

  public async waitForHydration(timeoutMs = 5000): Promise<SceneGraph> {
    if (this._state.isHydrated) {
      return this._state.getState();
    }
    return new Promise<SceneGraph>((resolve, reject) => {
      const onSnap = (graph: SceneGraph): void => {
        clearTimeout(timer);
        resolve(graph);
      };

      const timer = setTimeout(() => {
        this.off('snapshot', onSnap);
        reject(new Ai2pcTimeoutError('initial_snapshot_hydration', timeoutMs));
      }, timeoutMs);

      this.once('snapshot', onSnap);
    });
  }

  public async waitForStateChange(options?: {
    minSeq?: number;
    timeoutMs?: number;
    predicate?: (graph: SceneGraph) => boolean;
  }): Promise<SceneGraph> {
    const timeoutMs = options?.timeoutMs ?? 3000;
    const minSeq =
      options?.minSeq ?? (this._state.isHydrated ? this._state.getState().seq + 1 : 1);
    const predicate = options?.predicate;

    if (this._state.isHydrated) {
      const current = this._state.getState();
      if (current.seq >= minSeq && (!predicate || predicate(current))) {
        return current;
      }
    }

    return new Promise<SceneGraph>((resolve, reject) => {
      const onState = (graph: SceneGraph): void => {
        if (graph.seq >= minSeq && (!predicate || predicate(graph))) {
          clearTimeout(timer);
          this.off('state', onState);
          resolve(graph);
        }
      };

      const timer = setTimeout(() => {
        this.off('state', onState);
        if (this._state.isHydrated) {
          resolve(this._state.getState());
        } else {
          reject(new Ai2pcTimeoutError('waitForStateChange', timeoutMs));
        }
      }, timeoutMs);

      this.on('state', onState);
    });
  }

  public getState(): SceneGraph {
    return this._state.getState();
  }

  public get isHydrated(): boolean {
    return this._state.isHydrated;
  }

  public get clientState(): ClientState {
    return this._clientState;
  }

  public get mode(): CapabilityMode {
    return this._negotiatedMode;
  }

  public get codec(): CodecKind {
    return this._negotiatedCodec;
  }

  public get viewport(): Viewport | null {
    return this._viewport;
  }

  public query(): SceneQuery {
    const graph = this._state.getState();
    return new SceneQuery(graph.root);
  }

  public agent(): AgentContext {
    return new AgentContext(
      this._transport,
      this._pendingActions,
      this._options.actionTimeoutMs,
      () => ++this._reqCounter,
    );
  }

  public async actionBatch(
    steps: readonly ActionStep[],
    options?: {
      stop_on_error?: boolean;
      stop_on_dhash_drift?: boolean;
      expected_seq?: number;
      timeoutMs?: number;
    },
  ): Promise<ActionBatchResultMessage> {
    const reqId = ++this._reqCounter;
    const msg: ActionBatchMessage = {
      type: 'ACTION_BATCH',
      req_id: reqId,
      stop_on_error: options?.stop_on_error ?? true,
      stop_on_dhash_drift: options?.stop_on_dhash_drift ?? true,
      ...(options?.expected_seq !== undefined ? { expected_seq: options.expected_seq } : {}),
      steps,
    };
    return this._request<ActionBatchResultMessage>(
      `ACTION_BATCH_RESULT:${String(reqId)}`,
      msg,
      options?.timeoutMs,
      'actionBatch',
    );
  }

  public async crop(options?: {
    target_id?: number;
    rect?: readonly [number, number, number, number];
    target_dpi?: number;
    expected_seq?: number;
    format?: CropFormat;
    timeoutMs?: number;
  }): Promise<CropResultMessage> {
    const reqId = ++this._reqCounter;
    const msg: CropQueryMessage = {
      type: 'CROP_QUERY',
      req_id: reqId,
      ...(options?.target_id !== undefined ? { target_id: options.target_id } : {}),
      ...(options?.rect !== undefined ? { rect: options.rect } : {}),
      ...(options?.target_dpi !== undefined ? { target_dpi: options.target_dpi } : {}),
      ...(options?.expected_seq !== undefined ? { expected_seq: options.expected_seq } : {}),
      format: options?.format ?? 'BGRA8',
    };
    return this._request<CropResultMessage>(
      `CROP_RESULT:${String(reqId)}`,
      msg,
      options?.timeoutMs,
      'crop',
    );
  }

  public async channel(
    kind: ChannelKind,
    options?: {
      program?: string;
      args?: readonly string[];
      path?: string;
      max_bytes?: number;
      timeout_ms?: number;
      source_node_id?: number;
      taint?: Taint;
      timeoutMs?: number;
    },
  ): Promise<ChannelResultMessage> {
    const reqId = ++this._reqCounter;
    const msg: ChannelCmdMessage = {
      type: 'CHANNEL_CMD',
      req_id: reqId,
      kind,
      ...(options?.program !== undefined ? { program: options.program } : {}),
      args: options?.args ?? [],
      ...(options?.path !== undefined ? { path: options.path } : {}),
      ...(options?.max_bytes !== undefined ? { max_bytes: options.max_bytes } : {}),
      ...(options?.timeout_ms !== undefined ? { timeout_ms: options.timeout_ms } : {}),
      ...(options?.source_node_id !== undefined
        ? { source_node_id: options.source_node_id }
        : {}),
      ...(options?.taint !== undefined ? { taint: options.taint } : {}),
    };
    return this._request<ChannelResultMessage>(
      `CHANNEL_RESULT:${String(reqId)}`,
      msg,
      options?.timeoutMs,
      'channel',
    );
  }

  private async _request<T extends ServerMessage>(
    key: string,
    msg: ClientMessage,
    timeoutMs?: number,
    label = 'request',
  ): Promise<T> {
    const waitMs = timeoutMs ?? this._options.actionTimeoutMs;
    const promise = new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingRequests.delete(key);
        reject(new Ai2pcTimeoutError(label, waitMs));
      }, waitMs);
      this._pendingRequests.set(key, {
        resolve: (resp) => {
          clearTimeout(timer);
          this._pendingRequests.delete(key);
          resolve(resp as T);
        },
        reject: (err) => {
          clearTimeout(timer);
          this._pendingRequests.delete(key);
          reject(err);
        },
        timer,
      });
    });
    await this._transport.send(msg);
    return promise;
  }

  public frames(): AsyncIterable<Ai2pcFrame> & AsyncIterator<Ai2pcFrame> {
    // eslint-disable-next-line @typescript-eslint/no-this-alias
    const self = this;
    return {
      [Symbol.asyncIterator](): AsyncIterator<Ai2pcFrame> {
        return this;
      },
      next(): Promise<IteratorResult<Ai2pcFrame>> {
        const buffered = self._frameBuffer.shift();
        if (buffered !== undefined) {
          return Promise.resolve({ value: buffered, done: false });
        }
        if (self._framingDone) {
          return Promise.resolve({ value: undefined as unknown as Ai2pcFrame, done: true });
        }
        return new Promise<IteratorResult<Ai2pcFrame>>((resolve) => {
          self._frameQueue.push({ resolve });
        });
      },
    };
  }

  private async _doHandshake(): Promise<void> {
    const capabilities = [
      ...DEFAULT_CAPABILITIES,
      ...this._options.extraCapabilities,
    ];

    const ackPromise = new Promise<void>((resolve, reject) => {
      const onMsg = (msg: ServerMessage): void => {
        if (isHandshakeAck(msg)) {
          clearTimeout(timer);
          this._transport.off('message', onMsg);
          if (msg.ok === false) {
            reject(
              new Ai2pcConnectionError(
                '',
                `Handshake rejected by ai2pcd: ${msg.error ?? 'unknown reason'}`,
              ),
            );
            return;
          }
          this._viewport = msg.viewport;
          if (msg.mode !== undefined) {
            this._negotiatedMode = msg.mode;
          }
          if (msg.codec !== undefined) {
            this._negotiatedCodec = msg.codec;
            this._transport.setCodec?.(msg.codec);
          }
          resolve();
        }
      };

      const timer = setTimeout(() => {
        this._transport.off('message', onMsg);
        reject(new Ai2pcTimeoutError('handshake', this._options.handshakeTimeoutMs));
      }, this._options.handshakeTimeoutMs);

      this._transport.on('message', onMsg);
    });

    const handshake: HandshakeMessage = {
      type: 'HANDSHAKE',
      protocol: PROTOCOL_VERSION,
      capabilities,
      mode: this._options.mode,
      ...(this._options.token !== undefined ? { token: this._options.token } : {}),
      codec: this._options.codec,
    };

    await this._transport.send(handshake);
    await ackPromise;
  }

  private _onMessage(msg: ServerMessage): void {
    if (isSnapshot(msg)) {
      this._handleSnapshot(msg);
    } else if (isDiff(msg)) {
      this._handleDiff(msg);
    } else if (isHeartbeat(msg)) {
      this.emit('heartbeat', msg);
    } else if (isActionResult(msg)) {
      this._handleActionResult(msg);
    } else if (isActionVerified(msg)) {
      this.emit('actionVerified', msg);
    } else if (isActionBatchResult(msg)) {
      this._pendingRequests.get(`ACTION_BATCH_RESULT:${String(msg.req_id)}`)?.resolve(msg);
    } else if (isCropResult(msg)) {
      this._pendingRequests.get(`CROP_RESULT:${String(msg.req_id)}`)?.resolve(msg);
    } else if (isChannelResult(msg)) {
      this._pendingRequests.get(`CHANNEL_RESULT:${String(msg.req_id)}`)?.resolve(msg);
    }
  }

  private _handleSnapshot(msg: SnapshotMessage): void {
    const graph: SceneGraph =
      'graph' in msg ? msg.graph : (msg as unknown as SceneGraph);
    this._state.loadSnapshot(graph);
    this.emit('snapshot', graph);
    this.emit('state', graph);
    this._pushFrame({ type: 'SNAPSHOT', graph });
  }

  private _handleDiff(msg: DiffMessage): void {
    if (!this._state.isHydrated) {
      return;
    }
    const diff: DiffFrame =
      'diff' in msg ? msg.diff : (msg as unknown as DiffFrame);
    try {
      this._state.applyDiff(diff);
    } catch (err) {
      this._state.reset();
      this.emit('error', err instanceof Error ? err : new Error(String(err)));
      return;
    }
    this.emit('diff', diff);
    this.emit('state', this._state.getState());
    this._pushFrame({ type: 'DIFF', diff });
  }

  private _handleActionResult(msg: ActionResultMessage): void {
    const reqKey = msg.req_id ? `req:${String(msg.req_id)}` : '';
    const fallbackKey = `${msg.action}:${String(msg.target_id)}`;
    const waiter =
      (reqKey ? this._pendingActions.get(reqKey) : undefined) ??
      this._pendingActions.get(fallbackKey);
    if (waiter) {
      waiter.resolve(msg);
    }
  }

  private _onClose(reason: string): void {
    this._clientState = 'disconnected';
    this._state.reset();
    this._framingDone = true;
    for (const waiter of this._frameQueue) {
      waiter.resolve({ value: undefined as unknown as Ai2pcFrame, done: true });
    }
    this._frameQueue = [];
    this.emit('close', reason);
    this.emit('disconnected', reason);
  }

  private _onTransportError(err: Error): void {
    this.emit('error', err);
  }

  private _pushFrame(frame: Ai2pcFrame): void {
    const waiter = this._frameQueue.shift();
    if (waiter) {
      waiter.resolve({ value: frame, done: false });
    } else {
      this._frameBuffer.push(frame);
    }
  }
}
