/**
 * @module ai2pc/transport
 * Public transport and wire codec exports.
 */

export type { ITransport, TransportEvents, TransportState } from './ITransport.js';
export {
  NamedPipeTransport,
  DEFAULT_PIPE_PATH,
  DEFAULT_TCP_HOST,
  DEFAULT_TCP_PORT,
} from './NamedPipeTransport.js';
export type { NamedPipeTransportOptions } from './NamedPipeTransport.js';
export {
  MAX_FRAME_BYTES,
  HEADER_SIZE,
  FrameDecoder,
  RawFrameDecoder,
  encodeFrame,
  encodeRawFrame,
} from './framing.js';
export {
  WIRE_MAGIC,
  WIRE_VERSION,
  MAX_NODES,
  MAX_TREE_DEPTH,
  MAX_STRING_POOL,
  MAX_DECODED_BYTES,
  MAX_MUTATIONS,
  MAX_CAPABILITIES,
  MAX_BATCH_STEPS,
  MAX_CROP_BYTES,
  MAX_CHANNEL_ARGS,
  MAX_CHANNEL_OUTPUT_BYTES,
  isAi2pcBinary,
  encodeIpcBinary,
  decodeIpcBinary,
} from './wire.js';
