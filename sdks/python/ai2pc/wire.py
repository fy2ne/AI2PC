"""Canonical AI2PC/3.0 binary (`b"A2PC"` v3) and JSON wire codecs.

Byte-exact mirror of `crates/ai2pc-protocol/src/wire.rs`.
"""

from __future__ import annotations

import json
import math
import struct
from typing import Dict, List, Optional, Tuple

from .types import (
    DIRTY_ANIMATING,
    DIRTY_BOUNDS,
    DIRTY_CLASS_NAME,
    DIRTY_COLOR,
    DIRTY_COLOR_HEX,
    DIRTY_DISABLED,
    DIRTY_FOCUSED,
    DIRTY_HOVERED,
    DIRTY_INTERACTABLE,
    DIRTY_LABEL,
    DIRTY_MOTION,
    DIRTY_PHASH,
    DIRTY_PRESSED,
    DIRTY_SOURCE,
    DIRTY_TAINT,
    DIRTY_TYPE,
    DIRTY_VALUE,
    DIRTY_VELOCITY,
    Action,
    ActionBatch,
    ActionBatchResult,
    ActionResult,
    ActionStep,
    ActionVerified,
    BatchStepResult,
    CapabilityMode,
    ChannelCmd,
    ChannelKind,
    ChannelResult,
    ConfidentialityLevel,
    CropFormat,
    CropQuery,
    CropResult,
    DiffFrame,
    Handshake,
    HandshakeAck,
    Heartbeat,
    InsertMutation,
    IntegrityLevel,
    IpcMessage,
    MoveBatchMutation,
    Mutation,
    NodePatch,
    NodeType,
    RemoveMutation,
    ReparentMutation,
    SceneGraph,
    SceneNode,
    Taint,
    UpdateMutation,
    VALID_MODIFIERS,
    Viewport,
    WaitPredicate,
    message_from_dict,
    message_to_dict,
)

MAGIC = b"A2PC"
WIRE_VERSION = 3

MAX_FRAME_BYTES = 10 * 1024 * 1024
MAX_NODES = 16_384
MAX_TREE_DEPTH = 128
MAX_STRING_POOL = 16_384
MAX_DECODED_BYTES = 32 * 1024 * 1024
MAX_MUTATIONS = 65_536
MAX_CAPABILITIES = 256
MAX_BATCH_STEPS = 64
MAX_CROP_BYTES = 4 * 1024 * 1024
MAX_CHANNEL_ARGS = 64
MAX_CHANNEL_OUTPUT_BYTES = 1 * 1024 * 1024

_KIND_HANDSHAKE = 1
_KIND_HANDSHAKE_ACK = 2
_KIND_SNAPSHOT = 3
_KIND_DIFF = 4
_KIND_ACTION = 5
_KIND_ACTION_RESULT = 6
_KIND_ACTION_VERIFIED = 7
_KIND_HEARTBEAT = 8
_KIND_ACTION_BATCH = 9
_KIND_ACTION_BATCH_RESULT = 10
_KIND_CROP_QUERY = 11
_KIND_CROP_RESULT = 12
_KIND_CHANNEL_CMD = 13
_KIND_CHANNEL_RESULT = 14

_MUT_INSERT = 1
_MUT_REMOVE = 2
_MUT_UPDATE = 3
_MUT_REPARENT = 4
_MUT_MOVE_BATCH = 5

_WAIT_NONE = 0
_WAIT_NODE_EXISTS = 1
_WAIT_NODE_GONE = 2
_WAIT_LABEL_CONTAINS = 3
_WAIT_VALUE_EQUALS = 4
_WAIT_SEQ_CHANGED = 5
_WAIT_DHASH_CHANGED = 6

_VALID_HANDSHAKE_FLAGS = 0b0000_0011
_VALID_DIFF_META_FLAGS = 0b0000_0011
_VALID_ACTION_FLAGS = (1 << 13) - 1
_VALID_STEP_FLAGS = (1 << 15) - 1
_VALID_BATCH_FLAGS = 0b0000_0111
_VALID_CROP_QUERY_FLAGS = 0b0000_1111
_VALID_CHANNEL_CMD_FLAGS = 0b0011_1111
_VALID_STATE_BITS = (1 << 15) - 1
_VALID_DIRTY_MASK = (1 << 18) - 1
_NONE_STR_IDX = 0xFFFF_FFFF

_CROP_FMT_TO_U8 = {CropFormat.BGRA8: 0, CropFormat.RGBA8: 1}
_U8_TO_CROP_FMT = {v: k for k, v in _CROP_FMT_TO_U8.items()}
_CHAN_KIND_TO_U8 = {
    ChannelKind.EXEC_READ: 0,
    ChannelKind.EXEC_WRITE: 1,
    ChannelKind.FS_READ: 2,
}
_U8_TO_CHAN_KIND = {v: k for k, v in _CHAN_KIND_TO_U8.items()}

_MODE_TO_U8 = {
    CapabilityMode.OBSERVE: 0,
    CapabilityMode.PLAN: 1,
    CapabilityMode.ASSIST: 2,
    CapabilityMode.ACT: 3,
}
_U8_TO_MODE = {v: k for k, v in _MODE_TO_U8.items()}

_NODE_TYPE_TO_U8 = {
    NodeType.CONTAINER: 0,
    NodeType.BUTTON: 1,
    NodeType.INPUT_FIELD: 2,
    NodeType.TEXT: 3,
    NodeType.IMAGE: 4,
    NodeType.LIST: 5,
    NodeType.ICON: 6,
}
_U8_TO_NODE_TYPE = {v: k for k, v in _NODE_TYPE_TO_U8.items()}

_INTEGRITY_TO_U8 = {IntegrityLevel.TRUSTED: 0, IntegrityLevel.UNTRUSTED: 1}
_U8_TO_INTEGRITY = {v: k for k, v in _INTEGRITY_TO_U8.items()}

_CONF_TO_U8 = {
    ConfidentialityLevel.PUBLIC: 0,
    ConfidentialityLevel.INTERNAL: 1,
    ConfidentialityLevel.SECRET: 2,
}
_U8_TO_CONF = {v: k for k, v in _CONF_TO_U8.items()}


class WireError(ValueError):
    """Raised when binary or JSON wire framing/decoding fails validation."""


def is_ai2pc_binary(buf: bytes | bytearray | memoryview) -> bool:
    return len(buf) >= 8 and bytes(buf[0:4]) == MAGIC and buf[4] == WIRE_VERSION


def _put_u32(out: bytearray, v: int) -> None:
    if v < 0 or v > 0xFFFF_FFFF:
        raise WireError(f"u32 overflow: {v}")
    out += struct.pack("<I", v)


def _put_str(out: bytearray, s: str) -> None:
    raw = s.encode("utf-8")
    _put_u32(out, len(raw))
    out += raw


def _put_opt_str(out: bytearray, s: Optional[str]) -> None:
    if s is not None:
        out.append(1)
        _put_str(out, s)
    else:
        out.append(0)


def _put_opt_bool(out: bytearray, v: Optional[bool]) -> None:
    if v is None:
        out.append(0)
    elif not v:
        out.append(1)
    else:
        out.append(2)


def _put_viewport(out: bytearray, vp: Viewport) -> None:
    if not math.isfinite(vp.scale_factor) or vp.scale_factor <= 0.0:
        raise WireError(f"invalid viewport scale_factor: {vp.scale_factor!r}")
    out += struct.pack("<iiIIf", vp.origin_x, vp.origin_y, vp.width, vp.height, vp.scale_factor)


def _put_taint(out: bytearray, t: Taint) -> None:
    out.append(_INTEGRITY_TO_U8[t.integrity])
    out.append(_CONF_TO_U8[t.confidentiality])


def _put_wait_predicate(out: bytearray, pred: WaitPredicate) -> None:
    k = pred.kind
    if k == "NONE":
        out.append(_WAIT_NONE)
    elif k == "NODE_EXISTS":
        out.append(_WAIT_NODE_EXISTS)
        _put_u32(out, int(pred.target_id or 0))
    elif k == "NODE_GONE":
        out.append(_WAIT_NODE_GONE)
        _put_u32(out, int(pred.target_id or 0))
    elif k == "LABEL_CONTAINS":
        out.append(_WAIT_LABEL_CONTAINS)
        _put_u32(out, int(pred.target_id or 0))
        _put_str(out, pred.text or "")
    elif k == "VALUE_EQUALS":
        out.append(_WAIT_VALUE_EQUALS)
        _put_u32(out, int(pred.target_id or 0))
        _put_str(out, pred.text or "")
    elif k == "SEQ_CHANGED":
        out.append(_WAIT_SEQ_CHANGED)
        out += struct.pack("<Q", int(pred.min_seq or 0))
    elif k == "DHASH_CHANGED":
        out.append(_WAIT_DHASH_CHANGED)
        _put_u32(out, int(pred.target_id or 0))
        out += struct.pack("<Q", int(pred.prev_dhash or 0))
    else:
        raise WireError(f"invalid wait predicate kind: {k!r}")


def _put_action_step(out: bytearray, s: ActionStep) -> None:
    if s.modifiers is not None and (s.modifiers & ~VALID_MODIFIERS) != 0:
        raise WireError("unknown modifier flag bits")
    _put_str(out, s.action)
    _put_u32(out, s.target_id)
    flags = 0
    if s.text is not None:
        flags |= 1 << 0
    if s.delta_y is not None:
        flags |= 1 << 1
    if s.vk is not None:
        flags |= 1 << 2
    if s.label is not None:
        flags |= 1 << 3
    if s.action_result is not None:
        flags |= 1 << 4
    if s.expected_seq is not None:
        flags |= 1 << 5
    if s.expected_dhash is not None:
        flags |= 1 << 6
    if s.humanize is not None:
        flags |= 1 << 7
    if s.verify_ms is not None:
        flags |= 1 << 8
    if s.key_code is not None:
        flags |= 1 << 9
    if s.hid_usage is not None:
        flags |= 1 << 10
    if s.modifiers is not None:
        flags |= 1 << 11
    if s.to_target_id is not None:
        flags |= 1 << 12
    if s.wait_until is not None:
        flags |= 1 << 13
    if s.wait_timeout_ms is not None:
        flags |= 1 << 14
    out += struct.pack("<H", flags)
    if s.text is not None:
        _put_str(out, s.text)
    if s.delta_y is not None:
        out += struct.pack("<i", s.delta_y)
    if s.vk is not None:
        out += struct.pack("<H", s.vk)
    if s.label is not None:
        _put_str(out, s.label)
    if s.action_result is not None:
        _put_str(out, s.action_result)
    if s.expected_seq is not None:
        out += struct.pack("<Q", s.expected_seq)
    if s.expected_dhash is not None:
        out += struct.pack("<Q", s.expected_dhash)
    if s.humanize is not None:
        out.append(1 if s.humanize else 0)
    if s.verify_ms is not None:
        out += struct.pack("<H", s.verify_ms)
    if s.key_code is not None:
        _put_str(out, s.key_code)
    if s.hid_usage is not None:
        out += struct.pack("<H", s.hid_usage)
    if s.modifiers is not None:
        out.append(s.modifiers)
    if s.to_target_id is not None:
        _put_u32(out, s.to_target_id)
    if s.wait_until is not None:
        _put_wait_predicate(out, s.wait_until)
    if s.wait_timeout_ms is not None:
        out += struct.pack("<H", s.wait_timeout_ms)


def _pack_opt_bool_bits(bits: int, shift: int, v: Optional[bool]) -> int:
    if v is None:
        return bits
    bits |= 1 << shift
    if v:
        bits |= 1 << (shift + 1)
    return bits


def _unpack_opt_bool_bits(bits: int, shift: int) -> Optional[bool]:
    present = (bits & (1 << shift)) != 0
    value = (bits & (1 << (shift + 1))) != 0
    if not present and value:
        raise WireError("non-canonical unset state bit value")
    return value if present else None


def _put_flat_subtree(out: bytearray, root: SceneNode) -> None:
    entries: List[Tuple[int, SceneNode]] = []
    stack: List[Tuple[SceneNode, int, int]] = [(root, -1, 0)]
    while stack:
        node, parent_idx, depth = stack.pop()
        if depth > MAX_TREE_DEPTH:
            raise WireError("tree depth exceeds MAX_TREE_DEPTH")
        if len(entries) >= MAX_NODES:
            raise WireError("node count exceeds MAX_NODES")
        my_idx = len(entries)
        entries.append((parent_idx, node))
        for child in reversed(node.children):
            stack.append((child, my_idx, depth + 1))

    pool_list: List[str] = []
    pool_map: Dict[str, int] = {}

    def intern(s: Optional[str]) -> int:
        if s is None:
            return _NONE_STR_IDX
        existing = pool_map.get(s)
        if existing is not None:
            return existing
        if len(pool_list) >= MAX_STRING_POOL:
            raise WireError("string pool exceeds MAX_STRING_POOL")
        idx = len(pool_list)
        pool_list.append(s)
        pool_map[s] = idx
        return idx

    str_indices: List[Tuple[int, ...]] = []
    for _p, n in entries:
        str_indices.append(
            (
                intern(n.label),
                intern(n.value),
                intern(n.source),
                intern(n.class_name),
                intern(n.phash),
                intern(n.color),
                intern(n.color_hex),
            )
        )

    _put_u32(out, len(pool_list))
    for s in pool_list:
        _put_str(out, s)

    _put_u32(out, len(entries))
    for i, (parent_idx, n) in enumerate(entries):
        state_bits = 0
        state_bits = _pack_opt_bool_bits(state_bits, 0, n.focused)
        state_bits = _pack_opt_bool_bits(state_bits, 2, n.interactable)
        state_bits = _pack_opt_bool_bits(state_bits, 4, n.disabled)
        state_bits = _pack_opt_bool_bits(state_bits, 6, n.hovered)
        state_bits = _pack_opt_bool_bits(state_bits, 8, n.pressed)
        state_bits = _pack_opt_bool_bits(state_bits, 10, n.animating)
        if n.velocity is not None:
            state_bits |= 1 << 12
        if n.motion is not None:
            state_bits |= 1 << 13
        if n.taint is not None:
            state_bits |= 1 << 14

        vx, vy = n.velocity if n.velocity is not None else (0, 0)
        out += struct.pack(
            "<IiBHiiiihhB",
            n.id,
            parent_idx,
            _NODE_TYPE_TO_U8[n.node_type],
            state_bits,
            n.bounds[0],
            n.bounds[1],
            n.bounds[2],
            n.bounds[3],
            vx,
            vy,
            n.motion if n.motion is not None else 0,
        )
        if n.taint is not None:
            _put_taint(out, n.taint)
        out += struct.pack("<7I", *str_indices[i])


def _put_patch(out: bytearray, p: NodePatch) -> None:
    if (p.dirty_mask & ~_VALID_DIRTY_MASK) != 0:
        raise WireError("unknown patch dirty_mask bits")
    mask = p.dirty_mask
    if p.bounds is not None:
        mask |= DIRTY_BOUNDS
    if p.node_type is not None:
        mask |= DIRTY_TYPE
    if p.label is not None:
        mask |= DIRTY_LABEL
    if p.value is not None:
        mask |= DIRTY_VALUE
    if p.focused is not None:
        mask |= DIRTY_FOCUSED
    if p.interactable is not None:
        mask |= DIRTY_INTERACTABLE
    if p.disabled is not None:
        mask |= DIRTY_DISABLED
    if p.source is not None:
        mask |= DIRTY_SOURCE
    if p.class_name is not None:
        mask |= DIRTY_CLASS_NAME
    if p.phash is not None:
        mask |= DIRTY_PHASH
    if p.color is not None:
        mask |= DIRTY_COLOR
    if p.color_hex is not None:
        mask |= DIRTY_COLOR_HEX
    if p.hovered is not None:
        mask |= DIRTY_HOVERED
    if p.pressed is not None:
        mask |= DIRTY_PRESSED
    if p.animating is not None:
        mask |= DIRTY_ANIMATING
    if p.velocity is not None:
        mask |= DIRTY_VELOCITY
    if p.motion is not None:
        mask |= DIRTY_MOTION
    if p.taint is not None:
        mask |= DIRTY_TAINT

    _put_u32(out, mask)
    if mask & DIRTY_BOUNDS:
        b = p.bounds if p.bounds is not None else [0, 0, 0, 0]
        out += struct.pack("<4i", b[0], b[1], b[2], b[3])
    if mask & DIRTY_TYPE:
        out.append(_NODE_TYPE_TO_U8[p.node_type or NodeType.CONTAINER])
    if mask & DIRTY_LABEL:
        _put_opt_str(out, p.label)
    if mask & DIRTY_VALUE:
        _put_opt_str(out, p.value)
    if mask & DIRTY_FOCUSED:
        _put_opt_bool(out, p.focused)
    if mask & DIRTY_INTERACTABLE:
        _put_opt_bool(out, p.interactable)
    if mask & DIRTY_DISABLED:
        _put_opt_bool(out, p.disabled)
    if mask & DIRTY_SOURCE:
        _put_opt_str(out, p.source)
    if mask & DIRTY_CLASS_NAME:
        _put_opt_str(out, p.class_name)
    if mask & DIRTY_PHASH:
        _put_opt_str(out, p.phash)
    if mask & DIRTY_COLOR:
        _put_opt_str(out, p.color)
    if mask & DIRTY_COLOR_HEX:
        _put_opt_str(out, p.color_hex)
    if mask & DIRTY_HOVERED:
        _put_opt_bool(out, p.hovered)
    if mask & DIRTY_PRESSED:
        _put_opt_bool(out, p.pressed)
    if mask & DIRTY_ANIMATING:
        _put_opt_bool(out, p.animating)
    if mask & DIRTY_VELOCITY:
        if p.velocity is not None:
            out += struct.pack("<Bhh", 1, p.velocity[0], p.velocity[1])
        else:
            out.append(0)
    if mask & DIRTY_MOTION:
        if p.motion is not None:
            out += struct.pack("<BB", 1, p.motion)
        else:
            out.append(0)
    if mask & DIRTY_TAINT:
        if p.taint is not None:
            out.append(1)
            _put_taint(out, p.taint)
        else:
            out.append(0)


def encode_ipc_binary(msg: IpcMessage) -> bytes:
    out = bytearray()
    out += MAGIC
    out.append(WIRE_VERSION)

    if isinstance(msg, Handshake):
        if len(msg.capabilities) > MAX_CAPABILITIES:
            raise WireError("capabilities exceed MAX_CAPABILITIES")
        out += struct.pack("<BH", _KIND_HANDSHAKE, 0)
        _put_str(out, msg.protocol)
        out.append(_MODE_TO_U8[msg.mode])
        flags = 0
        if msg.token is not None:
            flags |= 1 << 0
        if msg.codec is not None:
            flags |= 1 << 1
        out.append(flags)
        if msg.token is not None:
            _put_str(out, msg.token)
        if msg.codec is not None:
            _put_str(out, msg.codec)
        _put_u32(out, len(msg.capabilities))
        for cap in msg.capabilities:
            _put_str(out, cap)
    elif isinstance(msg, HandshakeAck):
        out += struct.pack("<BH", _KIND_HANDSHAKE_ACK, 0)
        _put_viewport(out, msg.viewport)
        out.append(_MODE_TO_U8[msg.mode])
        _put_str(out, msg.codec)
        out.append(1 if msg.ok else 0)
        _put_opt_str(out, msg.error)
    elif isinstance(msg, SceneGraph):
        out += struct.pack("<BH", _KIND_SNAPSHOT, 0)
        _put_str(out, msg.protocol)
        out += struct.pack("<QQ", msg.seq, msg.timestamp_us)
        _put_viewport(out, msg.viewport)
        _put_opt_str(out, msg.active_window)
        _put_flat_subtree(out, msg.root)
    elif isinstance(msg, DiffFrame):
        if len(msg.mutations) > MAX_MUTATIONS:
            raise WireError("mutations exceed MAX_MUTATIONS")
        out += struct.pack("<BH", _KIND_DIFF, 0)
        out += struct.pack("<QQ", msg.seq, msg.ack_seq)
        meta_flags = 0
        if msg.viewport is not None:
            meta_flags |= 1 << 0
        if msg.active_window is not None:
            meta_flags |= 1 << 1
        out.append(meta_flags)
        if msg.viewport is not None:
            _put_viewport(out, msg.viewport)
        if msg.active_window is not None:
            _put_str(out, msg.active_window)
        _put_u32(out, len(msg.mutations))
        for m in msg.mutations:
            if isinstance(m, InsertMutation):
                out.append(_MUT_INSERT)
                _put_u32(out, m.parent_id)
                _put_flat_subtree(out, m.node)
            elif isinstance(m, RemoveMutation):
                out += struct.pack("<BI", _MUT_REMOVE, m.id)
            elif isinstance(m, UpdateMutation):
                out += struct.pack("<BI", _MUT_UPDATE, m.id)
                _put_patch(out, m.patch)
            elif isinstance(m, ReparentMutation):
                out += struct.pack("<BIIH", _MUT_REPARENT, m.id, m.new_parent_id, m.index)
            elif isinstance(m, MoveBatchMutation):
                if len(m.ids) > MAX_NODES:
                    raise WireError("move batch exceeds MAX_NODES")
                out += struct.pack("<BiiI", _MUT_MOVE_BATCH, m.dx, m.dy, len(m.ids))
                for nid in m.ids:
                    _put_u32(out, nid)
            else:
                raise WireError(f"unsupported mutation: {m!r}")
    elif isinstance(msg, Heartbeat):
        out += struct.pack("<BHQQ", _KIND_HEARTBEAT, 0, msg.seq, msg.timestamp_us)
    elif isinstance(msg, Action):
        if msg.modifiers is not None and (msg.modifiers & ~VALID_MODIFIERS) != 0:
            raise WireError("unknown modifier flag bits")
        out += struct.pack("<BHQ", _KIND_ACTION, 0, msg.req_id)
        _put_str(out, msg.action)
        _put_u32(out, msg.target_id)
        flags = 0
        if msg.text is not None:
            flags |= 1 << 0
        if msg.delta_y is not None:
            flags |= 1 << 1
        if msg.vk is not None:
            flags |= 1 << 2
        if msg.label is not None:
            flags |= 1 << 3
        if msg.action_result is not None:
            flags |= 1 << 4
        if msg.expected_seq is not None:
            flags |= 1 << 5
        if msg.expected_dhash is not None:
            flags |= 1 << 6
        if msg.humanize is not None:
            flags |= 1 << 7
        if msg.verify_ms is not None:
            flags |= 1 << 8
        if msg.key_code is not None:
            flags |= 1 << 9
        if msg.hid_usage is not None:
            flags |= 1 << 10
        if msg.modifiers is not None:
            flags |= 1 << 11
        if msg.to_target_id is not None:
            flags |= 1 << 12
        out += struct.pack("<H", flags)
        if msg.text is not None:
            _put_str(out, msg.text)
        if msg.delta_y is not None:
            out += struct.pack("<i", msg.delta_y)
        if msg.vk is not None:
            out += struct.pack("<H", msg.vk)
        if msg.label is not None:
            _put_str(out, msg.label)
        if msg.action_result is not None:
            _put_str(out, msg.action_result)
        if msg.expected_seq is not None:
            out += struct.pack("<Q", msg.expected_seq)
        if msg.expected_dhash is not None:
            out += struct.pack("<Q", msg.expected_dhash)
        if msg.humanize is not None:
            out.append(1 if msg.humanize else 0)
        if msg.verify_ms is not None:
            out += struct.pack("<H", msg.verify_ms)
        if msg.key_code is not None:
            _put_str(out, msg.key_code)
        if msg.hid_usage is not None:
            out += struct.pack("<H", msg.hid_usage)
        if msg.modifiers is not None:
            out.append(msg.modifiers)
        if msg.to_target_id is not None:
            _put_u32(out, msg.to_target_id)
    elif isinstance(msg, ActionBatch):
        if len(msg.steps) == 0 or len(msg.steps) > MAX_BATCH_STEPS:
            raise WireError("batch steps must be in 1..=MAX_BATCH_STEPS")
        out += struct.pack("<BHQ", _KIND_ACTION_BATCH, 0, msg.req_id)
        flags = 0
        if msg.stop_on_error:
            flags |= 1 << 0
        if msg.stop_on_dhash_drift:
            flags |= 1 << 1
        if msg.expected_seq is not None:
            flags |= 1 << 2
        out.append(flags)
        if msg.expected_seq is not None:
            out += struct.pack("<Q", msg.expected_seq)
        out.append(len(msg.steps))
        for step in msg.steps:
            _put_action_step(out, step)
    elif isinstance(msg, ActionBatchResult):
        if len(msg.results) > MAX_BATCH_STEPS:
            raise WireError("batch results exceed MAX_BATCH_STEPS")
        out += struct.pack("<BHQBHBB", _KIND_ACTION_BATCH_RESULT, 0, msg.req_id, 1 if msg.ok else 0, msg.completed, 1 if msg.simulated else 0, len(msg.results))
        for r in msg.results:
            out += struct.pack("<H", r.index)
            _put_str(out, r.action)
            _put_u32(out, r.target_id)
            _put_str(out, r.route)
            out.append(1 if r.ok else 0)
            out.append(1 if r.simulated else 0)
            _put_opt_str(out, r.error)
        _put_opt_str(out, msg.error)
    elif isinstance(msg, CropQuery):
        if msg.target_dpi is not None and (not math.isfinite(msg.target_dpi) or msg.target_dpi <= 0.0 or msg.target_dpi > 4.0):
            raise WireError("invalid crop target_dpi")
        out += struct.pack("<BHQ", _KIND_CROP_QUERY, 0, msg.req_id)
        flags = 0
        if msg.target_id is not None:
            flags |= 1 << 0
        if msg.rect is not None:
            flags |= 1 << 1
        if msg.target_dpi is not None:
            flags |= 1 << 2
        if msg.expected_seq is not None:
            flags |= 1 << 3
        out.append(flags)
        if msg.target_id is not None:
            _put_u32(out, msg.target_id)
        if msg.rect is not None:
            out += struct.pack("<4i", msg.rect[0], msg.rect[1], msg.rect[2], msg.rect[3])
        if msg.target_dpi is not None:
            out += struct.pack("<f", msg.target_dpi)
        if msg.expected_seq is not None:
            out += struct.pack("<Q", msg.expected_seq)
        out.append(_CROP_FMT_TO_U8[msg.format])
    elif isinstance(msg, CropResult):
        if len(msg.pixels) > MAX_CROP_BYTES:
            raise WireError("crop pixels exceed MAX_CROP_BYTES")
        if msg.ok:
            if len(msg.pixels) != msg.width * msg.height * 4:
                raise WireError("crop pixels length does not match width*height*4")
        elif len(msg.pixels) != 0:
            raise WireError("failed crop must have empty pixels")
        out += struct.pack(
            "<BHQBQ4iIIBB",
            _KIND_CROP_RESULT,
            0,
            msg.req_id,
            1 if msg.ok else 0,
            msg.seq,
            msg.rect[0],
            msg.rect[1],
            msg.rect[2],
            msg.rect[3],
            msg.width,
            msg.height,
            _CROP_FMT_TO_U8[msg.format],
            1 if msg.zero_copy else 0,
        )
        _put_u32(out, len(msg.pixels))
        out += msg.pixels
        _put_opt_str(out, msg.error)
    elif isinstance(msg, ChannelCmd):
        if len(msg.args) > MAX_CHANNEL_ARGS:
            raise WireError("channel args exceed MAX_CHANNEL_ARGS")
        out += struct.pack("<BHQB", _KIND_CHANNEL_CMD, 0, msg.req_id, _CHAN_KIND_TO_U8[msg.kind])
        flags = 0
        if msg.program is not None:
            flags |= 1 << 0
        if msg.path is not None:
            flags |= 1 << 1
        if msg.max_bytes is not None:
            flags |= 1 << 2
        if msg.timeout_ms is not None:
            flags |= 1 << 3
        if msg.source_node_id is not None:
            flags |= 1 << 4
        if msg.taint is not None:
            flags |= 1 << 5
        out.append(flags)
        if msg.program is not None:
            _put_str(out, msg.program)
        _put_u32(out, len(msg.args))
        for a in msg.args:
            _put_str(out, a)
        if msg.path is not None:
            _put_str(out, msg.path)
        if msg.max_bytes is not None:
            _put_u32(out, msg.max_bytes)
        if msg.timeout_ms is not None:
            out += struct.pack("<H", msg.timeout_ms)
        if msg.source_node_id is not None:
            _put_u32(out, msg.source_node_id)
        if msg.taint is not None:
            _put_taint(out, msg.taint)
    elif isinstance(msg, ChannelResult):
        if len(msg.stdout) > MAX_CHANNEL_OUTPUT_BYTES or len(msg.stderr) > MAX_CHANNEL_OUTPUT_BYTES:
            raise WireError("channel output exceeds MAX_CHANNEL_OUTPUT_BYTES")
        out += struct.pack(
            "<BHQBBB",
            _KIND_CHANNEL_RESULT,
            0,
            msg.req_id,
            _CHAN_KIND_TO_U8[msg.kind],
            1 if msg.ok else 0,
            1 if msg.simulated else 0,
        )
        if msg.exit_code is not None:
            out += struct.pack("<Bi", 1, msg.exit_code)
        else:
            out.append(0)
        _put_u32(out, len(msg.stdout))
        out += msg.stdout
        _put_u32(out, len(msg.stderr))
        out += msg.stderr
        out.append(1 if msg.truncated else 0)
        _put_opt_str(out, msg.error)
    elif isinstance(msg, ActionResult):
        out += struct.pack("<BHQ", _KIND_ACTION_RESULT, 0, msg.req_id)
        _put_str(out, msg.action)
        _put_u32(out, msg.target_id)
        _put_str(out, msg.route)
        out.append(1 if msg.ok else 0)
        out.append(1 if msg.simulated else 0)
        _put_opt_str(out, msg.error)
    elif isinstance(msg, ActionVerified):
        out += struct.pack("<BHQ", _KIND_ACTION_VERIFIED, 0, msg.req_id)
        _put_str(out, msg.action)
        _put_u32(out, msg.target_id)
        out.append(1 if msg.ok else 0)
        _put_u32(out, msg.caused_deltas)
        out.append(1 if msg.target_changed else 0)
        out += struct.pack("<Q", msg.seq)
        _put_opt_str(out, msg.error)
    else:
        raise WireError(f"unsupported message: {msg!r}")

    if len(out) > MAX_FRAME_BYTES:
        raise WireError("encoded frame exceeds MAX_FRAME_BYTES")
    return bytes(out)


class _Reader:
    def __init__(self, buf: bytes) -> None:
        self._buf = buf
        self.pos = 8
        self._decoded_bytes = 0

    def account_bytes(self, n: int) -> None:
        self._decoded_bytes += n
        if self._decoded_bytes > MAX_DECODED_BYTES:
            raise WireError("decoded bytes exceed MAX_DECODED_BYTES")

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self._buf):
            raise WireError("frame too short")
        chunk = self._buf[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def get_u8(self) -> int:
        return self.take(1)[0]

    def get_bool(self) -> bool:
        v = self.get_u8()
        if v == 0:
            return False
        if v == 1:
            return True
        raise WireError(f"non-canonical bool: {v}")

    def get_u16(self) -> int:
        return int(struct.unpack("<H", self.take(2))[0])

    def get_i16(self) -> int:
        return int(struct.unpack("<h", self.take(2))[0])

    def get_u32(self) -> int:
        return int(struct.unpack("<I", self.take(4))[0])

    def get_i32(self) -> int:
        return int(struct.unpack("<i", self.take(4))[0])

    def get_u64(self) -> int:
        return int(struct.unpack("<Q", self.take(8))[0])

    def get_str(self) -> str:
        length = self.get_u32()
        self.account_bytes(length)
        raw = self.take(length)
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise WireError("invalid utf-8") from exc

    def get_opt_str(self) -> Optional[str]:
        tag = self.get_u8()
        if tag == 0:
            return None
        if tag == 1:
            return self.get_str()
        raise WireError(f"invalid opt_str tag: {tag}")

    def get_opt_bool(self) -> Optional[bool]:
        tag = self.get_u8()
        if tag == 0:
            return None
        if tag == 1:
            return False
        if tag == 2:
            return True
        raise WireError(f"invalid opt_bool tag: {tag}")

    def get_taint(self) -> Taint:
        i_tag = self.get_u8()
        c_tag = self.get_u8()
        integrity = _U8_TO_INTEGRITY.get(i_tag)
        confidentiality = _U8_TO_CONF.get(c_tag)
        if integrity is None or confidentiality is None:
            raise WireError(f"invalid taint tag ({i_tag}, {c_tag})")
        return Taint(integrity=integrity, confidentiality=confidentiality)

    def get_viewport(self) -> Viewport:
        ox, oy, w, h, scale = struct.unpack("<iiIIf", self.take(20))
        if not math.isfinite(scale) or scale <= 0.0:
            raise WireError("invalid viewport scale_factor")
        return Viewport(width=w, height=h, scale_factor=scale, origin_x=ox, origin_y=oy)

    def get_flat_subtree(self) -> SceneNode:
        str_count = self.get_u32()
        if str_count > MAX_STRING_POOL:
            raise WireError("string pool exceeds MAX_STRING_POOL")
        strings: List[str] = []
        str_lens: List[int] = []
        for _ in range(str_count):
            s = self.get_str()
            strings.append(s)
            str_lens.append(len(s.encode("utf-8")))

        node_count = self.get_u32()
        if node_count == 0:
            raise WireError("empty flat node table")
        if node_count > MAX_NODES:
            raise WireError("node count exceeds MAX_NODES")
        self.account_bytes(node_count * 256)

        def resolve(idx: int) -> Optional[str]:
            if idx == _NONE_STR_IDX:
                return None
            if idx >= len(strings):
                raise WireError("string index out of bounds")
            self.account_bytes(str_lens[idx])
            return strings[idx]

        parent_indices: List[int] = []
        nodes: List[SceneNode] = []
        depths: List[int] = []

        for i in range(node_count):
            (
                nid,
                parent_idx,
                nt_tag,
                state_bits,
                b0,
                b1,
                b2,
                b3,
                vx,
                vy,
                motion_val,
            ) = struct.unpack("<IiBHiiiihhB", self.take(32))

            if i == 0:
                if parent_idx != -1:
                    raise WireError("root node parent_idx must be -1")
                depths.append(0)
            else:
                if parent_idx < 0 or parent_idx >= i:
                    raise WireError("invalid parent index")
                d = depths[parent_idx] + 1
                if d > MAX_TREE_DEPTH:
                    raise WireError("tree depth exceeds MAX_TREE_DEPTH")
                depths.append(d)

            node_type = _U8_TO_NODE_TYPE.get(nt_tag)
            if node_type is None:
                raise WireError(f"invalid node type tag: {nt_tag}")
            if (state_bits & ~_VALID_STATE_BITS) != 0:
                raise WireError("unknown state_bits flag")

            focused = _unpack_opt_bool_bits(state_bits, 0)
            interactable = _unpack_opt_bool_bits(state_bits, 2)
            disabled = _unpack_opt_bool_bits(state_bits, 4)
            hovered = _unpack_opt_bool_bits(state_bits, 6)
            pressed = _unpack_opt_bool_bits(state_bits, 8)
            animating = _unpack_opt_bool_bits(state_bits, 10)

            if state_bits & (1 << 12):
                velocity: Optional[Tuple[int, int]] = (vx, vy)
            else:
                if vx != 0 or vy != 0:
                    raise WireError("non-zero velocity without flag")
                velocity = None

            if state_bits & (1 << 13):
                motion: Optional[int] = motion_val
            else:
                if motion_val != 0:
                    raise WireError("non-zero motion without flag")
                motion = None

            taint = self.get_taint() if (state_bits & (1 << 14)) else None
            idx_label, idx_value, idx_source, idx_cls, idx_phash, idx_col, idx_hex = struct.unpack(
                "<7I", self.take(28)
            )

            node = SceneNode(
                id=nid,
                node_type=node_type,
                bounds=[b0, b1, b2, b3],
                label=resolve(idx_label),
                value=resolve(idx_value),
                focused=focused,
                interactable=interactable,
                disabled=disabled,
                hovered=hovered,
                pressed=pressed,
                animating=animating,
                velocity=velocity,
                motion=motion,
                taint=taint,
                source=resolve(idx_source),
                class_name=resolve(idx_cls),
                phash=resolve(idx_phash),
                color=resolve(idx_col),
                color_hex=resolve(idx_hex),
            )
            parent_indices.append(parent_idx)
            nodes.append(node)

        for i in range(1, len(nodes)):
            nodes[parent_indices[i]].children.append(nodes[i])
        return nodes[0]

    def get_patch(self) -> NodePatch:
        mask = self.get_u32()
        if (mask & ~_VALID_DIRTY_MASK) != 0:
            raise WireError("unknown patch dirty_mask bits")
        patch = NodePatch(dirty_mask=mask)
        if mask & DIRTY_BOUNDS:
            patch.bounds = list(struct.unpack("<4i", self.take(16)))
        if mask & DIRTY_TYPE:
            nt = _U8_TO_NODE_TYPE.get(self.get_u8())
            if nt is None:
                raise WireError("invalid node type in patch")
            patch.node_type = nt
        if mask & DIRTY_LABEL:
            patch.label = self.get_opt_str()
        if mask & DIRTY_VALUE:
            patch.value = self.get_opt_str()
        if mask & DIRTY_FOCUSED:
            patch.focused = self.get_opt_bool()
        if mask & DIRTY_INTERACTABLE:
            patch.interactable = self.get_opt_bool()
        if mask & DIRTY_DISABLED:
            patch.disabled = self.get_opt_bool()
        if mask & DIRTY_SOURCE:
            patch.source = self.get_opt_str()
        if mask & DIRTY_CLASS_NAME:
            patch.class_name = self.get_opt_str()
        if mask & DIRTY_PHASH:
            patch.phash = self.get_opt_str()
        if mask & DIRTY_COLOR:
            patch.color = self.get_opt_str()
        if mask & DIRTY_COLOR_HEX:
            patch.color_hex = self.get_opt_str()
        if mask & DIRTY_HOVERED:
            patch.hovered = self.get_opt_bool()
        if mask & DIRTY_PRESSED:
            patch.pressed = self.get_opt_bool()
        if mask & DIRTY_ANIMATING:
            patch.animating = self.get_opt_bool()
        if mask & DIRTY_VELOCITY:
            tag = self.get_u8()
            if tag == 0:
                patch.velocity = None
            elif tag == 1:
                patch.velocity = (self.get_i16(), self.get_i16())
            else:
                raise WireError(f"invalid velocity tag: {tag}")
        if mask & DIRTY_MOTION:
            tag = self.get_u8()
            if tag == 0:
                patch.motion = None
            elif tag == 1:
                patch.motion = self.get_u8()
            else:
                raise WireError(f"invalid motion tag: {tag}")
        if mask & DIRTY_TAINT:
            tag = self.get_u8()
            if tag == 0:
                patch.taint = None
            elif tag == 1:
                patch.taint = self.get_taint()
            else:
                raise WireError(f"invalid taint tag: {tag}")
        return patch

    def get_wait_predicate(self) -> WaitPredicate:
        tag = self.get_u8()
        if tag == _WAIT_NONE:
            return WaitPredicate(kind="NONE")
        if tag == _WAIT_NODE_EXISTS:
            return WaitPredicate(kind="NODE_EXISTS", target_id=self.get_u32())
        if tag == _WAIT_NODE_GONE:
            return WaitPredicate(kind="NODE_GONE", target_id=self.get_u32())
        if tag == _WAIT_LABEL_CONTAINS:
            return WaitPredicate(kind="LABEL_CONTAINS", target_id=self.get_u32(), text=self.get_str())
        if tag == _WAIT_VALUE_EQUALS:
            return WaitPredicate(kind="VALUE_EQUALS", target_id=self.get_u32(), text=self.get_str())
        if tag == _WAIT_SEQ_CHANGED:
            return WaitPredicate(kind="SEQ_CHANGED", min_seq=self.get_u64())
        if tag == _WAIT_DHASH_CHANGED:
            return WaitPredicate(kind="DHASH_CHANGED", target_id=self.get_u32(), prev_dhash=self.get_u64())
        raise WireError(f"invalid wait predicate tag: {tag}")

    def get_action_step(self) -> ActionStep:
        action = self.get_str()
        target_id = self.get_u32()
        flags = self.get_u16()
        if (flags & ~_VALID_STEP_FLAGS) != 0:
            raise WireError("unknown action step flag bits")
        text = self.get_str() if (flags & (1 << 0)) else None
        delta_y = self.get_i32() if (flags & (1 << 1)) else None
        vk = self.get_u16() if (flags & (1 << 2)) else None
        label = self.get_str() if (flags & (1 << 3)) else None
        action_result = self.get_str() if (flags & (1 << 4)) else None
        expected_seq = self.get_u64() if (flags & (1 << 5)) else None
        expected_dhash = self.get_u64() if (flags & (1 << 6)) else None
        humanize = self.get_bool() if (flags & (1 << 7)) else None
        verify_ms = self.get_u16() if (flags & (1 << 8)) else None
        key_code = self.get_str() if (flags & (1 << 9)) else None
        hid_usage = self.get_u16() if (flags & (1 << 10)) else None
        modifiers: Optional[int] = None
        if flags & (1 << 11):
            modifiers = self.get_u8()
            if (modifiers & ~VALID_MODIFIERS) != 0:
                raise WireError("unknown modifier flag bits")
        to_target_id = self.get_u32() if (flags & (1 << 12)) else None
        wait_until = self.get_wait_predicate() if (flags & (1 << 13)) else None
        wait_timeout_ms = self.get_u16() if (flags & (1 << 14)) else None
        return ActionStep(
            action=action,
            target_id=target_id,
            text=text,
            delta_y=delta_y,
            vk=vk,
            label=label,
            action_result=action_result,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            key_code=key_code,
            hid_usage=hid_usage,
            modifiers=modifiers,
            to_target_id=to_target_id,
            wait_until=wait_until,
            wait_timeout_ms=wait_timeout_ms,
        )


def decode_ipc_binary(buf: bytes | bytearray | memoryview) -> IpcMessage:
    data = bytes(buf)
    if len(data) > MAX_FRAME_BYTES:
        raise WireError("frame exceeds MAX_FRAME_BYTES")
    if len(data) < 8:
        raise WireError("frame too short")
    if data[0:4] != MAGIC:
        raise WireError("bad magic")
    if data[4] != WIRE_VERSION:
        raise WireError(f"unsupported wire version {data[4]}")
    kind = data[5]
    if data[6] != 0 or data[7] != 0:
        raise WireError("non-zero reserved header bytes")

    r = _Reader(data)
    msg: IpcMessage

    if kind == _KIND_HANDSHAKE:
        protocol = r.get_str()
        mode = _U8_TO_MODE.get(r.get_u8())
        if mode is None:
            raise WireError("invalid capability mode")
        flags = r.get_u8()
        if (flags & ~_VALID_HANDSHAKE_FLAGS) != 0:
            raise WireError("unknown handshake flag bits")
        token = r.get_str() if (flags & (1 << 0)) else None
        codec = r.get_str() if (flags & (1 << 1)) else None
        count = r.get_u32()
        if count > MAX_CAPABILITIES:
            raise WireError("capabilities exceed MAX_CAPABILITIES")
        caps = [r.get_str() for _ in range(count)]
        msg = Handshake(protocol=protocol, capabilities=caps, mode=mode, token=token, codec=codec)
    elif kind == _KIND_HANDSHAKE_ACK:
        vp = r.get_viewport()
        mode = _U8_TO_MODE.get(r.get_u8())
        if mode is None:
            raise WireError("invalid capability mode")
        codec = r.get_str()
        ok = r.get_bool()
        error = r.get_opt_str()
        msg = HandshakeAck(viewport=vp, mode=mode, codec=codec, ok=ok, error=error)
    elif kind == _KIND_SNAPSHOT:
        protocol = r.get_str()
        seq = r.get_u64()
        ts = r.get_u64()
        vp = r.get_viewport()
        aw = r.get_opt_str()
        root = r.get_flat_subtree()
        msg = SceneGraph(protocol=protocol, seq=seq, timestamp_us=ts, viewport=vp, root=root, active_window=aw)
    elif kind == _KIND_DIFF:
        seq = r.get_u64()
        ack_seq = r.get_u64()
        meta_flags = r.get_u8()
        if (meta_flags & ~_VALID_DIFF_META_FLAGS) != 0:
            raise WireError("unknown diff meta flag bits")
        vp = r.get_viewport() if (meta_flags & (1 << 0)) else None
        aw = r.get_str() if (meta_flags & (1 << 1)) else None
        count = r.get_u32()
        if count > MAX_MUTATIONS:
            raise WireError("mutations exceed MAX_MUTATIONS")
        r.account_bytes(count * 64)
        mutations: List[Mutation] = []
        for _ in range(count):
            tag = r.get_u8()
            if tag == _MUT_INSERT:
                mutations.append(InsertMutation(parent_id=r.get_u32(), node=r.get_flat_subtree()))
            elif tag == _MUT_REMOVE:
                mutations.append(RemoveMutation(id=r.get_u32()))
            elif tag == _MUT_UPDATE:
                mutations.append(UpdateMutation(id=r.get_u32(), patch=r.get_patch()))
            elif tag == _MUT_REPARENT:
                mutations.append(
                    ReparentMutation(id=r.get_u32(), new_parent_id=r.get_u32(), index=r.get_u16())
                )
            elif tag == _MUT_MOVE_BATCH:
                dx = r.get_i32()
                dy = r.get_i32()
                n = r.get_u32()
                if n > MAX_NODES:
                    raise WireError("move batch exceeds MAX_NODES")
                r.account_bytes(n * 4)
                ids = [r.get_u32() for _ in range(n)]
                mutations.append(MoveBatchMutation(dx=dx, dy=dy, ids=ids))
            else:
                raise WireError(f"invalid mutation tag: {tag}")
        msg = DiffFrame(seq=seq, ack_seq=ack_seq, viewport=vp, active_window=aw, mutations=mutations)
    elif kind == _KIND_HEARTBEAT:
        msg = Heartbeat(seq=r.get_u64(), timestamp_us=r.get_u64())
    elif kind == _KIND_ACTION:
        req_id = r.get_u64()
        action = r.get_str()
        target_id = r.get_u32()
        flags = r.get_u16()
        if (flags & ~_VALID_ACTION_FLAGS) != 0:
            raise WireError("unknown action flag bits")
        text = r.get_str() if (flags & (1 << 0)) else None
        delta_y = r.get_i32() if (flags & (1 << 1)) else None
        vk = r.get_u16() if (flags & (1 << 2)) else None
        label = r.get_str() if (flags & (1 << 3)) else None
        action_result = r.get_str() if (flags & (1 << 4)) else None
        expected_seq = r.get_u64() if (flags & (1 << 5)) else None
        expected_dhash = r.get_u64() if (flags & (1 << 6)) else None
        humanize = r.get_bool() if (flags & (1 << 7)) else None
        verify_ms = r.get_u16() if (flags & (1 << 8)) else None
        key_code = r.get_str() if (flags & (1 << 9)) else None
        hid_usage = r.get_u16() if (flags & (1 << 10)) else None
        modifiers: Optional[int] = None
        if flags & (1 << 11):
            modifiers = r.get_u8()
            if (modifiers & ~VALID_MODIFIERS) != 0:
                raise WireError("unknown modifier flag bits")
        to_target_id = r.get_u32() if (flags & (1 << 12)) else None
        msg = Action(
            req_id=req_id,
            action=action,
            target_id=target_id,
            text=text,
            delta_y=delta_y,
            vk=vk,
            label=label,
            action_result=action_result,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            key_code=key_code,
            hid_usage=hid_usage,
            modifiers=modifiers,
            to_target_id=to_target_id,
        )
    elif kind == _KIND_ACTION_BATCH:
        req_id = r.get_u64()
        flags = r.get_u8()
        if (flags & ~_VALID_BATCH_FLAGS) != 0:
            raise WireError("unknown batch flag bits")
        stop_on_error = bool(flags & (1 << 0))
        stop_on_dhash_drift = bool(flags & (1 << 1))
        expected_seq = r.get_u64() if (flags & (1 << 2)) else None
        count = r.get_u8()
        if count == 0 or count > MAX_BATCH_STEPS:
            raise WireError("batch steps must be in 1..=MAX_BATCH_STEPS")
        steps = [r.get_action_step() for _ in range(count)]
        msg = ActionBatch(
            req_id=req_id,
            stop_on_error=stop_on_error,
            stop_on_dhash_drift=stop_on_dhash_drift,
            expected_seq=expected_seq,
            steps=steps,
        )
    elif kind == _KIND_ACTION_BATCH_RESULT:
        req_id = r.get_u64()
        ok = r.get_bool()
        completed = r.get_u16()
        simulated = r.get_bool()
        count = r.get_u8()
        if count > MAX_BATCH_STEPS:
            raise WireError("batch results exceed MAX_BATCH_STEPS")
        results: List[BatchStepResult] = []
        for _ in range(count):
            results.append(
                BatchStepResult(
                    index=r.get_u16(),
                    action=r.get_str(),
                    target_id=r.get_u32(),
                    route=r.get_str(),
                    ok=r.get_bool(),
                    simulated=r.get_bool(),
                    error=r.get_opt_str(),
                )
            )
        msg = ActionBatchResult(
            req_id=req_id,
            ok=ok,
            completed=completed,
            simulated=simulated,
            results=results,
            error=r.get_opt_str(),
        )
    elif kind == _KIND_CROP_QUERY:
        req_id = r.get_u64()
        flags = r.get_u8()
        if (flags & ~_VALID_CROP_QUERY_FLAGS) != 0:
            raise WireError("unknown crop query flag bits")
        target_id = r.get_u32() if (flags & (1 << 0)) else None
        rect = list(struct.unpack("<4i", r.take(16))) if (flags & (1 << 1)) else None
        target_dpi: Optional[float] = None
        if flags & (1 << 2):
            (target_dpi,) = struct.unpack("<f", r.take(4))
            if not math.isfinite(target_dpi) or target_dpi <= 0.0 or target_dpi > 4.0:
                raise WireError("invalid crop target_dpi")
        expected_seq = r.get_u64() if (flags & (1 << 3)) else None
        fmt = _U8_TO_CROP_FMT.get(r.get_u8())
        if fmt is None:
            raise WireError("invalid crop format")
        msg = CropQuery(
            req_id=req_id,
            target_id=target_id,
            rect=rect,
            target_dpi=target_dpi,
            expected_seq=expected_seq,
            format=fmt,
        )
    elif kind == _KIND_CROP_RESULT:
        req_id = r.get_u64()
        ok = r.get_bool()
        seq = r.get_u64()
        rect = list(struct.unpack("<4i", r.take(16)))
        width = r.get_u32()
        height = r.get_u32()
        fmt = _U8_TO_CROP_FMT.get(r.get_u8())
        if fmt is None:
            raise WireError("invalid crop format")
        zero_copy = r.get_bool()
        px_len = r.get_u32()
        if px_len > MAX_CROP_BYTES:
            raise WireError("crop pixels exceed MAX_CROP_BYTES")
        if ok:
            if px_len != width * height * 4:
                raise WireError("crop pixels length does not match width*height*4")
        elif px_len != 0:
            raise WireError("failed crop must have empty pixels")
        r.account_bytes(px_len)
        pixels = r.take(px_len)
        msg = CropResult(
            req_id=req_id,
            ok=ok,
            seq=seq,
            rect=rect,
            width=width,
            height=height,
            format=fmt,
            zero_copy=zero_copy,
            pixels=pixels,
            error=r.get_opt_str(),
        )
    elif kind == _KIND_CHANNEL_CMD:
        req_id = r.get_u64()
        ck = _U8_TO_CHAN_KIND.get(r.get_u8())
        if ck is None:
            raise WireError("invalid channel kind")
        flags = r.get_u8()
        if (flags & ~_VALID_CHANNEL_CMD_FLAGS) != 0:
            raise WireError("unknown channel cmd flag bits")
        program = r.get_str() if (flags & (1 << 0)) else None
        arg_count = r.get_u32()
        if arg_count > MAX_CHANNEL_ARGS:
            raise WireError("channel args exceed MAX_CHANNEL_ARGS")
        args = [r.get_str() for _ in range(arg_count)]
        path = r.get_str() if (flags & (1 << 1)) else None
        max_bytes = r.get_u32() if (flags & (1 << 2)) else None
        timeout_ms = r.get_u16() if (flags & (1 << 3)) else None
        source_node_id = r.get_u32() if (flags & (1 << 4)) else None
        taint = r.get_taint() if (flags & (1 << 5)) else None
        msg = ChannelCmd(
            req_id=req_id,
            kind=ck,
            program=program,
            args=args,
            path=path,
            max_bytes=max_bytes,
            timeout_ms=timeout_ms,
            source_node_id=source_node_id,
            taint=taint,
        )
    elif kind == _KIND_CHANNEL_RESULT:
        req_id = r.get_u64()
        ck = _U8_TO_CHAN_KIND.get(r.get_u8())
        if ck is None:
            raise WireError("invalid channel kind")
        ok = r.get_bool()
        simulated = r.get_bool()
        ec_tag = r.get_u8()
        if ec_tag == 0:
            exit_code = None
        elif ec_tag == 1:
            exit_code = r.get_i32()
        else:
            raise WireError(f"invalid exit_code tag: {ec_tag}")
        out_len = r.get_u32()
        if out_len > MAX_CHANNEL_OUTPUT_BYTES:
            raise WireError("channel stdout exceeds MAX_CHANNEL_OUTPUT_BYTES")
        r.account_bytes(out_len)
        stdout = r.take(out_len)
        err_len = r.get_u32()
        if err_len > MAX_CHANNEL_OUTPUT_BYTES:
            raise WireError("channel stderr exceeds MAX_CHANNEL_OUTPUT_BYTES")
        r.account_bytes(err_len)
        stderr = r.take(err_len)
        truncated = r.get_bool()
        msg = ChannelResult(
            req_id=req_id,
            kind=ck,
            ok=ok,
            simulated=simulated,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
            error=r.get_opt_str(),
        )
    elif kind == _KIND_ACTION_RESULT:
        msg = ActionResult(
            req_id=r.get_u64(),
            action=r.get_str(),
            target_id=r.get_u32(),
            route=r.get_str(),
            ok=r.get_bool(),
            simulated=r.get_bool(),
            error=r.get_opt_str(),
        )
    elif kind == _KIND_ACTION_VERIFIED:
        msg = ActionVerified(
            req_id=r.get_u64(),
            action=r.get_str(),
            target_id=r.get_u32(),
            ok=r.get_bool(),
            caused_deltas=r.get_u32(),
            target_changed=r.get_bool(),
            seq=r.get_u64(),
            error=r.get_opt_str(),
        )
    else:
        raise WireError(f"unknown message kind: {kind}")

    if r.pos != len(data):
        raise WireError("trailing bytes after message body")
    return msg


def encode_message(msg: IpcMessage, codec: str = "binary") -> bytes:
    if codec == "binary":
        return encode_ipc_binary(msg)
    if codec == "json":
        return json.dumps(message_to_dict(msg), separators=(",", ":")).encode("utf-8")
    raise WireError(f"unsupported codec: {codec!r}")


def decode_message(payload: bytes | bytearray | memoryview) -> IpcMessage:
    raw = bytes(payload)
    if is_ai2pc_binary(raw):
        return decode_ipc_binary(raw)
    try:
        parsed = json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WireError(f"invalid json frame: {exc}") from exc
    if not isinstance(parsed, dict):
        raise WireError("JSON frame root must be an object")
    try:
        return message_from_dict(parsed)
    except (KeyError, TypeError, ValueError) as exc:
        raise WireError(str(exc)) from exc
