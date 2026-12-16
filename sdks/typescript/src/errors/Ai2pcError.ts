/**
 * Typed error hierarchy for the AI2PC SDK.
 */

export class Ai2pcError extends Error {
  public readonly code: string;
  public readonly cause?: unknown;

  public constructor(code: string, message: string, cause?: unknown) {
    super(message);
    this.name = 'Ai2pcError';
    this.code = code;
    if (cause !== undefined) {
      this.cause = cause;
    }
    if (typeof Error.captureStackTrace === 'function') {
      Error.captureStackTrace(this, new.target);
    }
  }
}

export class Ai2pcConnectionError extends Ai2pcError {
  public readonly endpoint: string;

  public constructor(endpoint: string, message: string, cause?: unknown) {
    super('AI2PC_CONNECTION_ERROR', message, cause);
    this.name = 'Ai2pcConnectionError';
    this.endpoint = endpoint;
  }
}

export class Ai2pcProtocolError extends Ai2pcError {
  public readonly rawPayload?: string | undefined;

  public constructor(message: string, rawPayload?: string, cause?: unknown) {
    super('AI2PC_PROTOCOL_ERROR', message, cause);
    this.name = 'Ai2pcProtocolError';
    if (rawPayload !== undefined) {
      this.rawPayload = rawPayload;
    }
  }
}

export class Ai2pcTimeoutError extends Ai2pcError {
  public readonly operation: string;
  public readonly timeoutMs: number;

  public constructor(operation: string, timeoutMs: number) {
    super(
      'AI2PC_TIMEOUT_ERROR',
      `Operation "${operation}" timed out after ${String(timeoutMs)}ms`,
    );
    this.name = 'Ai2pcTimeoutError';
    this.operation = operation;
    this.timeoutMs = timeoutMs;
  }
}

export class Ai2pcActionError extends Ai2pcError {
  public readonly action: string;
  public readonly targetId: number;
  public readonly daemonError: string;

  public constructor(action: string, targetId: number, daemonError: string) {
    super(
      'AI2PC_ACTION_ERROR',
      `Action "${action}" on node ${String(targetId)} rejected by daemon: ${daemonError}`,
    );
    this.name = 'Ai2pcActionError';
    this.action = action;
    this.targetId = targetId;
    this.daemonError = daemonError;
  }
}

export class Ai2pcStateError extends Ai2pcError {
  public constructor(message: string) {
    super('AI2PC_STATE_ERROR', message);
    this.name = 'Ai2pcStateError';
  }
}
