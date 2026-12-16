/**
 * ITransport — abstract transport interface for the AI2PC/3.0 IPC layer.
 */

import type EventEmitter from 'eventemitter3';
import type { ServerMessage, ClientMessage, CodecKind } from '../types/index.js';

export type TransportState = 'disconnected' | 'connecting' | 'connected' | 'closed';

export interface TransportEvents {
  message: (msg: ServerMessage) => void;
  close: (reason: string) => void;
  error: (err: Error) => void;
}

export interface ITransport extends EventEmitter<TransportEvents> {
  readonly state: TransportState;
  connect(): Promise<void>;
  send(msg: ClientMessage): Promise<void>;
  close(): void;
  setCodec?(codec: CodecKind): void;
}
