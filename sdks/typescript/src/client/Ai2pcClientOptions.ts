/**
 * Ai2pcClientOptions — Configuration for the AI2PC/3.0 TypeScript client.
 */

import type { ITransport } from '../transport/ITransport.js';
import { NamedPipeTransport, DEFAULT_PIPE_PATH } from '../transport/NamedPipeTransport.js';
import type { CapabilityMode, CodecKind } from '../types/ipc.js';

export interface Ai2pcClientOptions {
  /** Named pipe (Windows) or Unix domain socket path. Default: `\\.\pipe\AI2PC`. */
  pipePath?: string;

  /** Optional TCP host override (default: `127.0.0.1`). */
  host?: string;

  /** Optional TCP port override (default: `4242`). */
  port?: number;

  /** Custom transport implementation (overrides pipePath/host/port). */
  transport?: ITransport;

  /** Handshake timeout in milliseconds (default: `5000`). */
  handshakeTimeoutMs?: number;

  /** Action dispatch timeout in milliseconds (default: `3000`). */
  actionTimeoutMs?: number;

  /** Additional protocol capabilities to advertise in the handshake. */
  extraCapabilities?: readonly string[];

  /**
   * Requested capability mode (`OBSERVE` default — read-only perception).
   * `ASSIST` and `ACT` require a valid `token`.
   */
  mode?: CapabilityMode;

  /** Bearer token for `ASSIST` or `ACT` capability modes. */
  token?: string;

  /** Preferred wire codec (`'binary'` default, `'json'` opt-in). */
  codec?: CodecKind;
}

export interface ResolvedAi2pcClientOptions {
  transport: ITransport;
  handshakeTimeoutMs: number;
  actionTimeoutMs: number;
  extraCapabilities: readonly string[];
  mode: CapabilityMode;
  token?: string;
  codec: CodecKind;
}

export function resolveOptions(opts: Ai2pcClientOptions = {}): ResolvedAi2pcClientOptions {
  const codec: CodecKind = opts.codec ?? 'binary';
  const transport =
    opts.transport ??
    new NamedPipeTransport({
      pipePath: opts.pipePath ?? DEFAULT_PIPE_PATH,
      ...(opts.host !== undefined ? { host: opts.host } : {}),
      ...(opts.port !== undefined ? { port: opts.port } : {}),
      codec,
    });

  return {
    transport,
    handshakeTimeoutMs: opts.handshakeTimeoutMs ?? 5_000,
    actionTimeoutMs: opts.actionTimeoutMs ?? 3_000,
    extraCapabilities: opts.extraCapabilities ?? [],
    mode: opts.mode ?? 'OBSERVE',
    ...(opts.token !== undefined ? { token: opts.token } : {}),
    codec,
  };
}
