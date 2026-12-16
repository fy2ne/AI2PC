/**
 * @module ai2pc/types
 * Public type exports for the AI2PC/3.0 wire protocol.
 */

export type {
  NodeType,
  Viewport,
  Bounds,
  IntegrityLevel,
  ConfidentialityLevel,
  Taint,
  SceneNode,
  SceneGraph,
} from './scene.js';
export { boundsToRect, boundsCenter } from './scene.js';

export type {
  NodePatch,
  InsertMutation,
  RemoveMutation,
  UpdateMutation,
  ReparentMutation,
  MoveBatchMutation,
  Mutation,
  DiffFrame,
} from './diff.js';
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
} from './diff.js';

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
} from './ipc.js';
export {
  isHandshakeAck,
  isSnapshot,
  isDiff,
  isHeartbeat,
  isActionResult,
  isActionVerified,
  PROTOCOL_VERSION,
  DEFAULT_CAPABILITIES,
} from './ipc.js';
