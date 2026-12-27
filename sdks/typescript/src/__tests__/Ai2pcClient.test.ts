/**
 * Tests for Ai2pcClient — AI2PC/3.0 lifecycle, capability handshake, and event routing.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import EventEmitter from 'eventemitter3';

import { Ai2pcClient } from '../client/Ai2pcClient.js';
import type { ITransport, TransportEvents, TransportState } from '../transport/ITransport.js';
import type { ServerMessage, ClientMessage, CodecKind } from '../types/ipc.js';
import { PROTOCOL_VERSION } from '../types/ipc.js';
import type { SceneGraph, SceneNode } from '../types/scene.js';
import {
  Ai2pcTimeoutError,
  Ai2pcStateError,
  Ai2pcConnectionError,
} from '../errors/Ai2pcError.js';

class MockTransport extends EventEmitter<TransportEvents> implements ITransport {
  public state: TransportState = 'disconnected';
  public sent: ClientMessage[] = [];
  public negotiatedCodec: CodecKind = 'binary';

  private _connectResolve?: () => void;

  public connect(): Promise<void> {
    this.state = 'connecting';
    return new Promise((resolve) => {
      this._connectResolve = resolve;
    });
  }

  public send(msg: ClientMessage): Promise<void> {
    this.sent.push(msg);
    return Promise.resolve();
  }

  public close(): void {
    this.state = 'closed';
  }

  public setCodec(codec: CodecKind): void {
    this.negotiatedCodec = codec;
  }

  public acceptConnection(): void {
    this.state = 'connected';
    this._connectResolve?.();
  }

  public receive(msg: ServerMessage): void {
    this.emit('message', msg);
  }

  public drop(reason = 'test close'): void {
    this.state = 'disconnected';
    this.emit('close', reason);
  }
}

function makeNode(id: number, type: SceneNode['type'] = 'CONTAINER'): SceneNode {
  return { id, type, bounds: [0, 0, 1920, 1080] };
}

function makeGraph(seq: number): SceneGraph {
  return {
    protocol: PROTOCOL_VERSION,
    seq,
    timestamp_us: seq * 16000,
    viewport: { origin_x: 0, origin_y: 0, width: 1920, height: 1080, scale_factor: 1.0 },
    root: makeNode(1),
  };
}

async function connectClient(
  transport: MockTransport,
  opts: { mode?: 'OBSERVE' | 'PLAN' | 'ASSIST' | 'ACT'; token?: string; codec?: CodecKind } = {},
): Promise<Ai2pcClient> {
  const client = new Ai2pcClient({
    transport,
    handshakeTimeoutMs: 100,
    ...opts,
  });
  const connectPromise = client.connect();
  transport.acceptConnection();
  await new Promise((r) => setTimeout(r, 0));
  transport.receive({
    type: 'HANDSHAKE_ACK',
    viewport: { origin_x: 0, origin_y: 0, width: 1920, height: 1080, scale_factor: 1.0 },
    mode: opts.mode ?? 'OBSERVE',
    codec: opts.codec ?? 'binary',
    ok: true,
  });
  await connectPromise;
  return client;
}

describe('Ai2pcClient — connect & capability handshake', () => {
  it('sends AI2PC/3.0 HANDSHAKE defaulting to OBSERVE and binary codec', async () => {
    const transport = new MockTransport();
    const client = await connectClient(transport);
    const hs = transport.sent.find((m) => m.type === 'HANDSHAKE');
    expect(hs).toBeDefined();
    if (hs?.type === 'HANDSHAKE') {
      expect(hs.protocol).toBe('AI2PC/3.0');
      expect(hs.mode).toBe('OBSERVE');
      expect(hs.codec).toBe('binary');
    }
    expect(client.mode).toBe('OBSERVE');
    client.close();
  });

  it('forwards token and mode on ACT handshake', async () => {
    const transport = new MockTransport();
    const client = await connectClient(transport, {
      mode: 'ACT',
      token: 'test-token-1234',
      codec: 'json',
    });
    const hs = transport.sent[0];
    expect(hs?.type).toBe('HANDSHAKE');
    if (hs?.type === 'HANDSHAKE') {
      expect(hs.mode).toBe('ACT');
      expect(hs.token).toBe('test-token-1234');
      expect(hs.codec).toBe('json');
    }
    expect(transport.negotiatedCodec).toBe('json');
    client.close();
  });

  it('rejects connect when HANDSHAKE_ACK has ok=false', async () => {
    const transport = new MockTransport();
    const client = new Ai2pcClient({ transport, mode: 'ACT', handshakeTimeoutMs: 100 });
    const p = client.connect();
    transport.acceptConnection();
    await new Promise((r) => setTimeout(r, 0));
    transport.receive({
      type: 'HANDSHAKE_ACK',
      viewport: { width: 0, height: 0, scale_factor: 1.0 },
      mode: 'OBSERVE',
      codec: 'binary',
      ok: false,
      error: 'ERR_AUTH_REQUIRED',
    });
    await expect(p).rejects.toThrow(Ai2pcConnectionError);
  });

  it('throws Ai2pcTimeoutError if HANDSHAKE_ACK times out', async () => {
    const transport = new MockTransport();
    const client = new Ai2pcClient({ transport, handshakeTimeoutMs: 50 });
    const connectPromise = client.connect();
    transport.acceptConnection();
    await expect(connectPromise).rejects.toThrow(Ai2pcTimeoutError);
  });
});

describe('Ai2pcClient — snapshots, diffs, heartbeat, actions', () => {
  let transport: MockTransport;
  let client: Ai2pcClient;

  beforeEach(async () => {
    transport = new MockTransport();
    client = await connectClient(transport, { mode: 'PLAN' });
  });

  it('hydrates state on snapshot and throws Ai2pcStateError beforehand', () => {
    expect(() => client.getState()).toThrow(Ai2pcStateError);
    const spy = vi.fn();
    client.on('snapshot', spy);

    const graph = makeGraph(1);
    transport.receive({ type: 'SNAPSHOT', graph });
    expect(spy).toHaveBeenCalledWith(graph);
    expect(client.isHydrated).toBe(true);
    client.close();
  });

  it('applies diff and resets state on sequence mismatch', () => {
    transport.receive({ type: 'SNAPSHOT', graph: makeGraph(1) });
    transport.receive({ type: 'DIFF', diff: { seq: 2, ack_seq: 1, mutations: [] } });
    expect(client.getState().seq).toBe(2);

    const errSpy = vi.fn();
    client.on('error', errSpy);
    transport.receive({ type: 'DIFF', diff: { seq: 9, ack_seq: 5, mutations: [] } });
    expect(errSpy).toHaveBeenCalledOnce();
    expect(client.isHydrated).toBe(false);
    client.close();
  });

  it('emits heartbeat and actionVerified events and passes action options', async () => {
    const hbSpy = vi.fn();
    const verifiedSpy = vi.fn();
    client.on('heartbeat', hbSpy);
    client.on('actionVerified', verifiedSpy);

    transport.receive({ type: 'HEARTBEAT', seq: 7, timestamp_us: 123456 });
    expect(hbSpy).toHaveBeenCalledWith({ type: 'HEARTBEAT', seq: 7, timestamp_us: 123456 });

    const actionPromise = client.agent().click(42, {
      expected_seq: 7,
      expected_dhash: 99,
      humanize: true,
      verify_ms: 120,
    });
    await new Promise((r) => setTimeout(r, 0));

    const sentAction = transport.sent[transport.sent.length - 1];
    expect(sentAction?.type).toBe('ACTION');
    const reqId = sentAction?.type === 'ACTION' ? sentAction.req_id ?? 0 : 0;
    expect(reqId).toBeGreaterThan(0);

    transport.receive({
      type: 'ACTION_RESULT',
      req_id: reqId,
      action: 'CLICK',
      target_id: 42,
      route: 'PLAN',
      ok: true,
      simulated: true,
    });

    const result = await actionPromise;
    expect(result.simulated).toBe(true);

    transport.receive({
      type: 'ACTION_VERIFIED',
      req_id: reqId,
      action: 'CLICK',
      target_id: 42,
      ok: true,
      caused_deltas: 2,
      target_changed: true,
      seq: 8,
    });
    expect(verifiedSpy).toHaveBeenCalledOnce();
    client.close();
  });

  it('handles close and query() integration', () => {
    const btnNode: SceneNode = {
      id: 2,
      type: 'BUTTON',
      bounds: [0, 0, 80, 30],
      label: 'Submit',
      interactable: true,
    };
    const graph: SceneGraph = {
      protocol: PROTOCOL_VERSION,
      seq: 1,
      timestamp_us: 1000,
      viewport: { origin_x: 0, origin_y: 0, width: 1920, height: 1080, scale_factor: 1.0 },
      root: { id: 1, type: 'CONTAINER', bounds: [0, 0, 1920, 1080], children: [btnNode] },
    };
    transport.receive({ type: 'SNAPSHOT', graph });
    expect(client.query().ofType('BUTTON').withLabel('Submit').first()?.id).toBe(2);

    const closeSpy = vi.fn();
    client.on('close', closeSpy);
    transport.drop('ai2pcd shutdown');
    expect(closeSpy).toHaveBeenCalledWith('ai2pcd shutdown');
    expect(client.isHydrated).toBe(false);
  });

  it('sends actionBatch(), crop(), and channel() and resolves matching responses', async () => {
    const transport = new MockTransport();
    const client = await connectClient(transport, { mode: 'ACT', token: 'tok' });

    const batchPromise = client.actionBatch([
      { action: 'CLICK', target_id: 2 },
      { action: 'KEY', target_id: 0, key_code: 'Enter' },
    ]);
    await new Promise((r) => setTimeout(r, 0));
    const batchReq = transport.sent[1];
    expect(batchReq?.type).toBe('ACTION_BATCH');
    if (batchReq?.type === 'ACTION_BATCH') {
      expect(batchReq.steps).toHaveLength(2);
      transport.receive({
        type: 'ACTION_BATCH_RESULT',
        req_id: batchReq.req_id ?? 0,
        ok: true,
        completed: 2,
        results: [],
      });
    }
    const batchRes = await batchPromise;
    expect(batchRes.ok).toBe(true);
    expect(batchRes.completed).toBe(2);

    const cropPromise = client.crop({ rect: [10, 20, 110, 70], format: 'RGBA8' });
    await new Promise((r) => setTimeout(r, 0));
    const cropReq = transport.sent[2];
    expect(cropReq?.type).toBe('CROP_QUERY');
    if (cropReq?.type === 'CROP_QUERY') {
      transport.receive({
        type: 'CROP_RESULT',
        req_id: cropReq.req_id ?? 0,
        ok: true,
        seq: 5,
        rect: [10, 20, 110, 70],
        width: 100,
        height: 50,
        format: 'RGBA8',
        zero_copy: true,
        pixels: [1, 2, 3, 255],
      });
    }
    const cropRes = await cropPromise;
    expect(cropRes.ok).toBe(true);
    expect(cropRes.zero_copy).toBe(true);
    expect(cropRes.format).toBe('RGBA8');

    const chPromise = client.channel('EXEC_READ', { program: 'whoami', args: [] });
    await new Promise((r) => setTimeout(r, 0));
    const chReq = transport.sent[3];
    expect(chReq?.type).toBe('CHANNEL_CMD');
    if (chReq?.type === 'CHANNEL_CMD') {
      transport.receive({
        type: 'CHANNEL_RESULT',
        req_id: chReq.req_id ?? 0,
        kind: 'EXEC_READ',
        ok: true,
        exit_code: 0,
        stdout: [111, 107],
        stderr: [],
        truncated: false,
      });
    }
    const chRes = await chPromise;
    expect(chRes.ok).toBe(true);
    expect(chRes.exit_code).toBe(0);

    client.close();
  });
});
