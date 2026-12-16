/**
 * ai2pc — TypeScript/Node.js SDK for the AI2PC/3.0 Protocol (formerly VACT).
 *
 * @author fy2ne
 * @license Apache-2.0
 */

// Client
export { Ai2pcClient } from './client/Ai2pcClient.js';
export type { ClientState, Ai2pcClientEvents, Ai2pcFrame } from './client/Ai2pcClient.js';
export type { Ai2pcClientOptions } from './client/Ai2pcClientOptions.js';
export { StateManager } from './client/StateManager.js';

// Query
export { SceneQuery } from './query/SceneQuery.js';

// Agent
export { AgentContext } from './agent/AgentContext.js';
export type { ActionOptions } from './agent/AgentContext.js';

// Transport & Wire Codec
export {
  NamedPipeTransport,
  DEFAULT_PIPE_PATH,
  DEFAULT_TCP_HOST,
  DEFAULT_TCP_PORT,
} from './transport/NamedPipeTransport.js';
export type {
  ITransport,
  TransportEvents,
  TransportState,
} from './transport/ITransport.js';
export type { NamedPipeTransportOptions } from './transport/NamedPipeTransport.js';
export {
  MAX_FRAME_BYTES,
  HEADER_SIZE,
  FrameDecoder,
  RawFrameDecoder,
  encodeFrame,
  encodeRawFrame,
} from './transport/framing.js';
export {
  WIRE_MAGIC,
  WIRE_VERSION,
  MAX_NODES,
  MAX_TREE_DEPTH,
  MAX_STRING_POOL,
  MAX_DECODED_BYTES,
  MAX_MUTATIONS,
  MAX_CAPABILITIES,
  isAi2pcBinary,
  encodeIpcBinary,
  decodeIpcBinary,
} from './transport/wire.js';

// Types
export type {
  NodeType,
  Viewport,
  Bounds,
  IntegrityLevel,
  ConfidentialityLevel,
  Taint,
  SceneNode,
  SceneGraph,
} from './types/scene.js';
export { boundsToRect, boundsCenter } from './types/scene.js';

export type {
  NodePatch,
  InsertMutation,
  RemoveMutation,
  UpdateMutation,
  ReparentMutation,
  MoveBatchMutation,
  Mutation,
  DiffFrame,
} from './types/diff.js';
export {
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
  isInsert,
  isRemove,
  isUpdate,
  isReparent,
  isMoveBatch,
} from './types/diff.js';

export type {
  CapabilityMode,
  CodecKind,
  ActionKind,
  HandshakeMessage,
  HandshakeAckMessage,
  SnapshotMessage,
  DiffMessage,
  HeartbeatMessage,
  ActionMessage,
  ActionResultMessage,
  ActionVerifiedMessage,
  ClientMessage,
  ServerMessage,
  IpcMessage,
} from './types/ipc.js';
export {
  isHandshakeAck,
  isSnapshot,
  isDiff,
  isHeartbeat,
  isActionResult,
  isActionVerified,
  PROTOCOL_VERSION,
  DEFAULT_CAPABILITIES,
} from './types/ipc.js';

// Errors
export {
  Ai2pcError,
  Ai2pcConnectionError,
  Ai2pcProtocolError,
  Ai2pcTimeoutError,
  Ai2pcActionError,
  Ai2pcStateError,
} from './errors/Ai2pcError.js';
