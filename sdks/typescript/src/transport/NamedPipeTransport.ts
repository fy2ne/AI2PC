/**
 * NamedPipeTransport — cross-platform IPC transport for AI2PC/3.0.
 *
 * Connects to `ai2pcd` over TCP loopback (`127.0.0.1:4242`) with fallback to
 * Windows Named Pipe (`\\.\pipe\AI2PC`) or Unix Domain Socket.
 * Supports both canonical `b"A2PC"` v3 binary framing and UTF-8 JSON framing.
 */

import * as net from 'net';
import EventEmitter from 'eventemitter3';

import type { ITransport, TransportEvents, TransportState } from './ITransport.js';
import type { ServerMessage, ClientMessage, CodecKind } from '../types/index.js';
import { Ai2pcConnectionError, Ai2pcProtocolError } from '../errors/Ai2pcError.js';
import { RawFrameDecoder, encodeFrame, encodeRawFrame } from './framing.js';
import { isAi2pcBinary, encodeIpcBinary, decodeIpcBinary } from './wire.js';

export interface NamedPipeTransportOptions {
  /** Named pipe (Windows) or Unix socket path. Default: `\\.\pipe\AI2PC`. */
  pipePath?: string;
  /** TCP loopback host. Default: `127.0.0.1`. */
  host?: string;
  /** TCP loopback port. Default: `4242`. */
  port?: number;
  /** Connection timeout in milliseconds. Default: `5000`. */
  connectTimeoutMs?: number;
  /** Outbound wire codec (`'binary'` default, `'json'` opt-in). */
  codec?: CodecKind;
}

export const DEFAULT_PIPE_PATH = '\\\\.\\pipe\\AI2PC';
export const DEFAULT_TCP_HOST = '127.0.0.1';
export const DEFAULT_TCP_PORT = 4242;

export class NamedPipeTransport
  extends EventEmitter<TransportEvents>
  implements ITransport
{
  private readonly _pipePath: string;
  private readonly _host: string;
  private readonly _port: number;
  private readonly _connectTimeoutMs: number;
  private _codec: CodecKind;

  private _socket: net.Socket | null = null;
  private _decoder: RawFrameDecoder | null = null;
  private _state: TransportState = 'disconnected';

  public constructor(options: NamedPipeTransportOptions = {}) {
    super();
    this._pipePath = options.pipePath ?? DEFAULT_PIPE_PATH;
    this._host = options.host ?? DEFAULT_TCP_HOST;
    this._port = options.port ?? DEFAULT_TCP_PORT;
    this._connectTimeoutMs = options.connectTimeoutMs ?? 5_000;
    this._codec = options.codec ?? 'binary';
  }

  public get state(): TransportState {
    return this._state;
  }

  public setCodec(codec: CodecKind): void {
    this._codec = codec;
  }

  public connect(): Promise<void> {
    if (this._state === 'connected') {
      return Promise.resolve();
    }
    if (this._state === 'connecting') {
      return Promise.reject(
        new Ai2pcConnectionError(this._pipePath, 'Connection already in progress'),
      );
    }

    this._state = 'connecting';

    return new Promise<void>((resolve, reject) => {
      let isResolved = false;
      let tcpAttempt: net.Socket | null = net.createConnection({
        port: this._port,
        host: this._host,
      });

      const timeout = setTimeout(() => {
        if (!isResolved) {
          isResolved = true;
          this._state = 'disconnected';
          tcpAttempt?.destroy();
          reject(
            new Ai2pcConnectionError(
              this._pipePath,
              `Connection to ai2pcd timed out after ${String(this._connectTimeoutMs)}ms. ` +
                'Is ai2pcd running? Run "ai2pcd start" and try again.',
            ),
          );
        }
      }, this._connectTimeoutMs);

      const onConnect = (sock: net.Socket): void => {
        if (isResolved) return;
        isResolved = true;
        clearTimeout(timeout);
        this._socket = sock;
        this._state = 'connected';
        this._attachSocketListeners(sock);
        resolve();
      };

      tcpAttempt.once('connect', () => {
        if (tcpAttempt) onConnect(tcpAttempt);
      });

      tcpAttempt.once('error', () => {
        tcpAttempt?.destroy();
        tcpAttempt = null;
        if (isResolved) return;

        const pipeSock = net.createConnection({ path: this._pipePath });
        pipeSock.once('connect', () => {
          onConnect(pipeSock);
        });
        pipeSock.once('error', (err) => {
          if (isResolved) return;
          isResolved = true;
          clearTimeout(timeout);
          this._state = 'disconnected';
          reject(
            new Ai2pcConnectionError(
              this._pipePath,
              `Failed to connect to ai2pcd at "${this._pipePath}": ${(err as NodeJS.ErrnoException).message}. ` +
                'Ensure ai2pcd is running and the endpoint is reachable.',
              err,
            ),
          );
        });
      });
    });
  }

  public send(msg: ClientMessage): Promise<void> {
    if (this._state !== 'connected' || !this._socket) {
      return Promise.reject(
        new Ai2pcConnectionError(
          this._pipePath,
          `Cannot send message in state "${this._state}": transport is not connected.`,
        ),
      );
    }

    const frame =
      this._codec === 'binary'
        ? encodeRawFrame(encodeIpcBinary(msg))
        : encodeFrame(msg);
    const socket = this._socket;

    return new Promise<void>((resolve, reject) => {
      socket.write(frame, (err) => {
        if (err) {
          reject(
            new Ai2pcConnectionError(
              this._pipePath,
              `Write to transport failed: ${err.message}`,
              err,
            ),
          );
        } else {
          resolve();
        }
      });
    });
  }

  public close(): void {
    if (this._state === 'closed') return;
    this._state = 'closed';
    if (this._socket) {
      this._socket.destroy();
      this._socket = null;
    }
    this._decoder?.reset();
    this._decoder = null;
  }

  private _attachSocketListeners(socket: net.Socket): void {
    this._decoder = new RawFrameDecoder((payload) => {
      this._onRawFrame(payload);
    });

    const decoder = this._decoder;

    socket.on('data', (chunk: Buffer) => {
      try {
        decoder.push(chunk);
      } catch (err) {
        if (err instanceof Ai2pcProtocolError) {
          this.emit('error', err);
        } else {
          this.emit('error', new Ai2pcProtocolError('Unexpected framing error', undefined, err));
        }
      }
    });

    socket.once('close', () => {
      if (this._state !== 'closed') {
        this._state = 'disconnected';
        this._socket = null;
        this.emit('close', 'Transport closed by remote (ai2pcd shutdown or crash)');
      }
    });

    socket.on('error', (err) => {
      if (this._state !== 'closed') {
        this.emit(
          'error',
          new Ai2pcConnectionError(
            this._pipePath,
            `Transport error: ${err.message}`,
            err,
          ),
        );
      }
    });
  }

  private _onRawFrame(payload: Buffer): void {
    if (isAi2pcBinary(payload)) {
      try {
        const msg = decodeIpcBinary(payload);
        this.emit('message', msg as ServerMessage);
      } catch (err) {
        this.emit(
          'error',
          err instanceof Ai2pcProtocolError
            ? err
            : new Ai2pcProtocolError('Failed to decode binary frame from ai2pcd', undefined, err),
        );
      }
      return;
    }

    const jsonStr = payload.toString('utf8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonStr) as unknown;
    } catch (err) {
      this.emit(
        'error',
        new Ai2pcProtocolError(
          'Failed to parse JSON frame from ai2pcd',
          jsonStr.slice(0, 256),
          err,
        ),
      );
      return;
    }

    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      !('type' in parsed) ||
      typeof (parsed as Record<string, unknown>)['type'] !== 'string'
    ) {
      this.emit(
        'error',
        new Ai2pcProtocolError(
          'Received IPC frame with missing or non-string "type" field',
          jsonStr.slice(0, 256),
        ),
      );
      return;
    }

    this.emit('message', parsed as ServerMessage);
  }
}
