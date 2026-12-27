"""AI2PC/3.0 protocol data types mirroring `crates/ai2pc-protocol`."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

PROTOCOL_VERSION = "AI2PC/3.0"
DEFAULT_CAPABILITIES: Tuple[str, ...] = (
    "DIFF",
    "SNAPSHOT",
    "ACTION",
    "ACTION_RESULT",
    "ACTION_VERIFIED",
    "HEARTBEAT",
)

DIRTY_BOUNDS = 1 << 0
DIRTY_TYPE = 1 << 1
DIRTY_LABEL = 1 << 2
DIRTY_VALUE = 1 << 3
DIRTY_FOCUSED = 1 << 4
DIRTY_INTERACTABLE = 1 << 5
DIRTY_DISABLED = 1 << 6
DIRTY_SOURCE = 1 << 7
DIRTY_CLASS_NAME = 1 << 8
DIRTY_PHASH = 1 << 9
DIRTY_COLOR = 1 << 10
DIRTY_COLOR_HEX = 1 << 11
DIRTY_HOVERED = 1 << 12
DIRTY_PRESSED = 1 << 13
DIRTY_ANIMATING = 1 << 14
DIRTY_VELOCITY = 1 << 15
DIRTY_MOTION = 1 << 16
DIRTY_TAINT = 1 << 17


class NodeType(str, Enum):
    CONTAINER = "CONTAINER"
    BUTTON = "BUTTON"
    INPUT_FIELD = "INPUT_FIELD"
    TEXT = "TEXT"
    IMAGE = "IMAGE"
    LIST = "LIST"
    ICON = "ICON"

    @classmethod
    def from_wire(cls, value: object) -> "NodeType":
        try:
            return cls(str(value))
        except ValueError:
            raise ValueError(f"Unknown AI2PC node type: {value!r}") from None


class IntegrityLevel(str, Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"

    @classmethod
    def from_wire(cls, value: object) -> "IntegrityLevel":
        try:
            return cls(str(value))
        except ValueError:
            raise ValueError(f"Unknown integrity level: {value!r}") from None


class ConfidentialityLevel(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    SECRET = "SECRET"

    @classmethod
    def from_wire(cls, value: object) -> "ConfidentialityLevel":
        try:
            return cls(str(value))
        except ValueError:
            raise ValueError(f"Unknown confidentiality level: {value!r}") from None


class CapabilityMode(str, Enum):
    OBSERVE = "OBSERVE"
    PLAN = "PLAN"
    ASSIST = "ASSIST"
    ACT = "ACT"

    @classmethod
    def from_wire(cls, value: object) -> "CapabilityMode":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).upper())
        except ValueError:
            raise ValueError(f"Unknown capability mode: {value!r}") from None


class CropFormat(str, Enum):
    BGRA8 = "BGRA8"
    RGBA8 = "RGBA8"

    @classmethod
    def from_wire(cls, value: object) -> "CropFormat":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).upper())
        except ValueError:
            raise ValueError(f"Unknown crop format: {value!r}") from None


class ChannelKind(str, Enum):
    EXEC_READ = "EXEC_READ"
    EXEC_WRITE = "EXEC_WRITE"
    FS_READ = "FS_READ"

    @classmethod
    def from_wire(cls, value: object) -> "ChannelKind":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).upper())
        except ValueError:
            raise ValueError(f"Unknown channel kind: {value!r}") from None


MOD_SHIFT = 1 << 0
MOD_CTRL = 1 << 1
MOD_ALT = 1 << 2
MOD_META = 1 << 3
VALID_MODIFIERS = MOD_SHIFT | MOD_CTRL | MOD_ALT | MOD_META


@dataclass(frozen=True)
class Taint:
    integrity: IntegrityLevel
    confidentiality: ConfidentialityLevel

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Taint":
        return cls(
            integrity=IntegrityLevel.from_wire(data["integrity"]),
            confidentiality=ConfidentialityLevel.from_wire(data["confidentiality"]),
        )

    def to_dict(self) -> Dict[str, str]:
        return {
            "integrity": self.integrity.value,
            "confidentiality": self.confidentiality.value,
        }


@dataclass
class Viewport:
    width: int = 1920
    height: int = 1080
    scale_factor: float = 1.0
    origin_x: int = 0
    origin_y: int = 0

    def __post_init__(self) -> None:
        if not math.isfinite(self.scale_factor) or self.scale_factor <= 0.0:
            raise ValueError(f"Invalid viewport scale_factor: {self.scale_factor!r}")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Viewport":
        return cls(
            origin_x=int(data.get("origin_x", 0)),
            origin_y=int(data.get("origin_y", 0)),
            width=int(data.get("width", 0)),
            height=int(data.get("height", 0)),
            scale_factor=float(data.get("scale_factor", 1.0)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "origin_x": self.origin_x,
            "origin_y": self.origin_y,
            "width": self.width,
            "height": self.height,
            "scale_factor": self.scale_factor,
        }


@dataclass
class SceneNode:
    id: int
    node_type: NodeType
    bounds: List[int]
    label: Optional[str] = None
    value: Optional[str] = None
    focused: Optional[bool] = None
    interactable: Optional[bool] = None
    disabled: Optional[bool] = None
    hovered: Optional[bool] = None
    pressed: Optional[bool] = None
    animating: Optional[bool] = None
    velocity: Optional[Tuple[int, int]] = None
    motion: Optional[int] = None
    taint: Optional[Taint] = None
    source: Optional[str] = None
    class_name: Optional[str] = None
    phash: Optional[str] = None
    color: Optional[str] = None
    color_hex: Optional[str] = None
    children: List["SceneNode"] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SceneNode":
        raw_bounds = data.get("bounds", [0, 0, 0, 0])
        if len(raw_bounds) != 4:
            raise ValueError(f"Expected 4 bounds elements, got {len(raw_bounds)}")
        bounds = [int(v) for v in raw_bounds]
        raw_vel = data.get("velocity")
        velocity: Optional[Tuple[int, int]] = (
            (int(raw_vel[0]), int(raw_vel[1])) if raw_vel is not None else None
        )
        raw_taint = data.get("taint")
        taint = Taint.from_dict(raw_taint) if isinstance(raw_taint, dict) else None
        raw_motion = data.get("motion")
        return cls(
            id=int(data.get("id", 0)),
            node_type=NodeType.from_wire(data.get("type", data.get("node_type"))),
            bounds=bounds,
            label=data.get("label"),
            value=data.get("value"),
            focused=data.get("focused"),
            interactable=data.get("interactable"),
            disabled=data.get("disabled"),
            hovered=data.get("hovered"),
            pressed=data.get("pressed"),
            animating=data.get("animating"),
            velocity=velocity,
            motion=int(raw_motion) if raw_motion is not None else None,
            taint=taint,
            source=data.get("source"),
            class_name=data.get("class_name"),
            phash=data.get("phash"),
            color=data.get("color"),
            color_hex=data.get("color_hex"),
            children=[cls.from_dict(c) for c in data.get("children", [])],
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "type": self.node_type.value,
            "bounds": list(self.bounds),
        }
        if self.label is not None:
            out["label"] = self.label
        if self.value is not None:
            out["value"] = self.value
        if self.focused is not None:
            out["focused"] = self.focused
        if self.interactable is not None:
            out["interactable"] = self.interactable
        if self.disabled is not None:
            out["disabled"] = self.disabled
        if self.hovered is not None:
            out["hovered"] = self.hovered
        if self.pressed is not None:
            out["pressed"] = self.pressed
        if self.animating is not None:
            out["animating"] = self.animating
        if self.velocity is not None:
            out["velocity"] = [self.velocity[0], self.velocity[1]]
        if self.motion is not None:
            out["motion"] = self.motion
        if self.taint is not None:
            out["taint"] = self.taint.to_dict()
        if self.children:
            out["children"] = [c.to_dict() for c in self.children]
        if self.source is not None:
            out["source"] = self.source
        if self.class_name is not None:
            out["class_name"] = self.class_name
        if self.phash is not None:
            out["phash"] = self.phash
        if self.color is not None:
            out["color"] = self.color
        if self.color_hex is not None:
            out["color_hex"] = self.color_hex
        return out

    def rect(self) -> Tuple[int, int, int, int]:
        x1, y1, x2, y2 = self.bounds
        return (x1, y1, max(0, x2 - x1), max(0, y2 - y1))

    def center(self) -> Tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return ((x1 + x2) // 2, (y1 + y2) // 2)


@dataclass
class SceneGraph:
    protocol: str
    seq: int
    timestamp_us: int
    viewport: Viewport
    root: SceneNode
    active_window: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SceneGraph":
        return cls(
            protocol=str(data.get("protocol", PROTOCOL_VERSION)),
            seq=int(data.get("seq", 0)),
            timestamp_us=int(data.get("timestamp_us", 0)),
            viewport=Viewport.from_dict(data.get("viewport", {})),
            root=SceneNode.from_dict(
                data.get("root", {"id": 0, "type": "CONTAINER", "bounds": [0, 0, 0, 0]})
            ),
            active_window=data.get("active_window"),
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "protocol": self.protocol,
            "seq": self.seq,
            "timestamp_us": self.timestamp_us,
            "viewport": self.viewport.to_dict(),
            "root": self.root.to_dict(),
        }
        if self.active_window is not None:
            out["active_window"] = self.active_window
        return out


@dataclass
class NodePatch:
    dirty_mask: int = 0
    bounds: Optional[List[int]] = None
    node_type: Optional[NodeType] = None
    label: Optional[str] = None
    value: Optional[str] = None
    focused: Optional[bool] = None
    interactable: Optional[bool] = None
    disabled: Optional[bool] = None
    hovered: Optional[bool] = None
    pressed: Optional[bool] = None
    animating: Optional[bool] = None
    velocity: Optional[Tuple[int, int]] = None
    motion: Optional[int] = None
    taint: Optional[Taint] = None
    source: Optional[str] = None
    class_name: Optional[str] = None
    phash: Optional[str] = None
    color: Optional[str] = None
    color_hex: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NodePatch":
        raw_bounds = data.get("bounds")
        raw_type = data.get("type", data.get("node_type"))
        raw_vel = data.get("velocity")
        raw_motion = data.get("motion")
        raw_taint = data.get("taint")
        return cls(
            dirty_mask=int(data.get("dirty_mask", 0)),
            bounds=[int(v) for v in raw_bounds] if raw_bounds is not None else None,
            node_type=NodeType.from_wire(raw_type) if raw_type is not None else None,
            label=data.get("label"),
            value=data.get("value"),
            focused=data.get("focused"),
            interactable=data.get("interactable"),
            disabled=data.get("disabled"),
            hovered=data.get("hovered"),
            pressed=data.get("pressed"),
            animating=data.get("animating"),
            velocity=(int(raw_vel[0]), int(raw_vel[1])) if raw_vel is not None else None,
            motion=int(raw_motion) if raw_motion is not None else None,
            taint=Taint.from_dict(raw_taint) if isinstance(raw_taint, dict) else None,
            source=data.get("source"),
            class_name=data.get("class_name"),
            phash=data.get("phash"),
            color=data.get("color"),
            color_hex=data.get("color_hex"),
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"dirty_mask": self.dirty_mask}
        if self.bounds is not None:
            out["bounds"] = list(self.bounds)
        if self.node_type is not None:
            out["type"] = self.node_type.value
        if self.label is not None:
            out["label"] = self.label
        if self.value is not None:
            out["value"] = self.value
        if self.focused is not None:
            out["focused"] = self.focused
        if self.interactable is not None:
            out["interactable"] = self.interactable
        if self.disabled is not None:
            out["disabled"] = self.disabled
        if self.hovered is not None:
            out["hovered"] = self.hovered
        if self.pressed is not None:
            out["pressed"] = self.pressed
        if self.animating is not None:
            out["animating"] = self.animating
        if self.velocity is not None:
            out["velocity"] = [self.velocity[0], self.velocity[1]]
        if self.motion is not None:
            out["motion"] = self.motion
        if self.taint is not None:
            out["taint"] = self.taint.to_dict()
        if self.source is not None:
            out["source"] = self.source
        if self.class_name is not None:
            out["class_name"] = self.class_name
        if self.phash is not None:
            out["phash"] = self.phash
        if self.color is not None:
            out["color"] = self.color
        if self.color_hex is not None:
            out["color_hex"] = self.color_hex
        return out


@dataclass
class InsertMutation:
    parent_id: int
    node: SceneNode


@dataclass
class RemoveMutation:
    id: int


@dataclass
class UpdateMutation:
    id: int
    patch: NodePatch


@dataclass
class ReparentMutation:
    id: int
    new_parent_id: int
    index: int


@dataclass
class MoveBatchMutation:
    dx: int
    dy: int
    ids: List[int]


Mutation = Union[
    InsertMutation,
    RemoveMutation,
    UpdateMutation,
    ReparentMutation,
    MoveBatchMutation,
]


def mutation_from_dict(data: Dict[str, Any]) -> Mutation:
    op = data.get("op")
    if op == "INSERT":
        return InsertMutation(
            parent_id=int(data["parent_id"]),
            node=SceneNode.from_dict(data["node"]),
        )
    if op == "REMOVE":
        return RemoveMutation(id=int(data["id"]))
    if op == "UPDATE":
        return UpdateMutation(
            id=int(data["id"]),
            patch=NodePatch.from_dict(data["patch"]),
        )
    if op == "REPARENT":
        return ReparentMutation(
            id=int(data["id"]),
            new_parent_id=int(data["new_parent_id"]),
            index=int(data["index"]),
        )
    if op == "MOVE_BATCH":
        return MoveBatchMutation(
            dx=int(data["dx"]),
            dy=int(data["dy"]),
            ids=[int(x) for x in data["ids"]],
        )
    raise ValueError(f"Unknown mutation op: {op!r}")


def mutation_to_dict(m: Mutation) -> Dict[str, Any]:
    if isinstance(m, InsertMutation):
        return {"op": "INSERT", "parent_id": m.parent_id, "node": m.node.to_dict()}
    if isinstance(m, RemoveMutation):
        return {"op": "REMOVE", "id": m.id}
    if isinstance(m, UpdateMutation):
        return {"op": "UPDATE", "id": m.id, "patch": m.patch.to_dict()}
    if isinstance(m, ReparentMutation):
        return {
            "op": "REPARENT",
            "id": m.id,
            "new_parent_id": m.new_parent_id,
            "index": m.index,
        }
    if isinstance(m, MoveBatchMutation):
        return {"op": "MOVE_BATCH", "dx": m.dx, "dy": m.dy, "ids": list(m.ids)}
    raise TypeError(f"Unsupported mutation: {m!r}")


@dataclass
class DiffFrame:
    seq: int
    ack_seq: int
    mutations: List[Mutation] = field(default_factory=list)
    viewport: Optional[Viewport] = None
    active_window: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DiffFrame":
        raw_vp = data.get("viewport")
        return cls(
            seq=int(data["seq"]),
            ack_seq=int(data["ack_seq"]),
            viewport=Viewport.from_dict(raw_vp) if isinstance(raw_vp, dict) else None,
            active_window=data.get("active_window"),
            mutations=[mutation_from_dict(m) for m in data.get("mutations", [])],
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "seq": self.seq,
            "ack_seq": self.ack_seq,
            "mutations": [mutation_to_dict(m) for m in self.mutations],
        }
        if self.viewport is not None:
            out["viewport"] = self.viewport.to_dict()
        if self.active_window is not None:
            out["active_window"] = self.active_window
        return out


@dataclass
class Handshake:
    protocol: str = PROTOCOL_VERSION
    capabilities: List[str] = field(default_factory=lambda: list(DEFAULT_CAPABILITIES))
    mode: CapabilityMode = CapabilityMode.OBSERVE
    token: Optional[str] = None
    codec: Optional[str] = "binary"


@dataclass
class HandshakeAck:
    viewport: Viewport
    mode: CapabilityMode = CapabilityMode.OBSERVE
    codec: str = "binary"
    ok: bool = True
    error: Optional[str] = None


@dataclass
class Heartbeat:
    seq: int
    timestamp_us: int


@dataclass
class Action:
    action: str
    target_id: int
    req_id: int = 0
    text: Optional[str] = None
    delta_y: Optional[int] = None
    vk: Optional[int] = None
    label: Optional[str] = None
    action_result: Optional[str] = None
    expected_seq: Optional[int] = None
    expected_dhash: Optional[int] = None
    humanize: Optional[bool] = None
    verify_ms: Optional[int] = None
    key_code: Optional[str] = None
    hid_usage: Optional[int] = None
    modifiers: Optional[int] = None
    to_target_id: Optional[int] = None


@dataclass
class WaitPredicate:
    kind: str = "NONE"
    target_id: Optional[int] = None
    text: Optional[str] = None
    min_seq: Optional[int] = None
    prev_dhash: Optional[int] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WaitPredicate":
        kind = str(data.get("kind", "NONE"))
        return cls(
            kind=kind,
            target_id=int(data["target_id"]) if data.get("target_id") is not None else None,
            text=data.get("text"),
            min_seq=int(data["min_seq"]) if data.get("min_seq") is not None else None,
            prev_dhash=int(data["prev_dhash"]) if data.get("prev_dhash") is not None else None,
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"kind": self.kind}
        if self.target_id is not None:
            out["target_id"] = self.target_id
        if self.text is not None:
            out["text"] = self.text
        if self.min_seq is not None:
            out["min_seq"] = self.min_seq
        if self.prev_dhash is not None:
            out["prev_dhash"] = self.prev_dhash
        return out


@dataclass
class ActionStep:
    action: str
    target_id: int
    text: Optional[str] = None
    delta_y: Optional[int] = None
    vk: Optional[int] = None
    label: Optional[str] = None
    action_result: Optional[str] = None
    expected_seq: Optional[int] = None
    expected_dhash: Optional[int] = None
    humanize: Optional[bool] = None
    verify_ms: Optional[int] = None
    key_code: Optional[str] = None
    hid_usage: Optional[int] = None
    modifiers: Optional[int] = None
    to_target_id: Optional[int] = None
    wait_until: Optional[WaitPredicate] = None
    wait_timeout_ms: Optional[int] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ActionStep":
        raw_wu = data.get("wait_until")
        return cls(
            action=str(data["action"]),
            target_id=int(data["target_id"]),
            text=data.get("text"),
            delta_y=int(data["delta_y"]) if data.get("delta_y") is not None else None,
            vk=int(data["vk"]) if data.get("vk") is not None else None,
            label=data.get("label"),
            action_result=data.get("action_result"),
            expected_seq=int(data["expected_seq"]) if data.get("expected_seq") is not None else None,
            expected_dhash=int(data["expected_dhash"]) if data.get("expected_dhash") is not None else None,
            humanize=bool(data["humanize"]) if data.get("humanize") is not None else None,
            verify_ms=int(data["verify_ms"]) if data.get("verify_ms") is not None else None,
            key_code=data.get("key_code"),
            hid_usage=int(data["hid_usage"]) if data.get("hid_usage") is not None else None,
            modifiers=int(data["modifiers"]) if data.get("modifiers") is not None else None,
            to_target_id=int(data["to_target_id"]) if data.get("to_target_id") is not None else None,
            wait_until=WaitPredicate.from_dict(raw_wu) if isinstance(raw_wu, dict) else None,
            wait_timeout_ms=int(data["wait_timeout_ms"]) if data.get("wait_timeout_ms") is not None else None,
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"action": self.action, "target_id": self.target_id}
        for k in (
            "text",
            "delta_y",
            "vk",
            "label",
            "action_result",
            "expected_seq",
            "expected_dhash",
            "humanize",
            "verify_ms",
            "key_code",
            "hid_usage",
            "modifiers",
            "to_target_id",
            "wait_timeout_ms",
        ):
            v = getattr(self, k)
            if v is not None:
                out[k] = v
        if self.wait_until is not None:
            out["wait_until"] = self.wait_until.to_dict()
        return out


@dataclass
class BatchStepResult:
    index: int
    action: str
    target_id: int
    route: str
    ok: bool
    simulated: bool = False
    error: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BatchStepResult":
        return cls(
            index=int(data["index"]),
            action=str(data["action"]),
            target_id=int(data["target_id"]),
            route=str(data["route"]),
            ok=bool(data["ok"]),
            simulated=bool(data.get("simulated", False)),
            error=data.get("error"),
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "index": self.index,
            "action": self.action,
            "target_id": self.target_id,
            "route": self.route,
            "ok": self.ok,
            "simulated": self.simulated,
        }
        if self.error is not None:
            out["error"] = self.error
        return out


@dataclass
class ActionBatch:
    steps: List[ActionStep]
    req_id: int = 0
    stop_on_error: bool = True
    stop_on_dhash_drift: bool = True
    expected_seq: Optional[int] = None


@dataclass
class ActionBatchResult:
    req_id: int
    ok: bool
    completed: int
    simulated: bool = False
    results: List[BatchStepResult] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class CropQuery:
    req_id: int = 0
    target_id: Optional[int] = None
    rect: Optional[List[int]] = None
    target_dpi: Optional[float] = None
    expected_seq: Optional[int] = None
    format: CropFormat = CropFormat.BGRA8


@dataclass
class CropResult:
    req_id: int
    ok: bool
    seq: int
    rect: List[int]
    width: int
    height: int
    format: CropFormat = CropFormat.BGRA8
    zero_copy: bool = False
    pixels: bytes = b""
    error: Optional[str] = None


@dataclass
class ChannelCmd:
    kind: ChannelKind
    req_id: int = 0
    program: Optional[str] = None
    args: List[str] = field(default_factory=list)
    path: Optional[str] = None
    max_bytes: Optional[int] = None
    timeout_ms: Optional[int] = None
    source_node_id: Optional[int] = None
    taint: Optional[Taint] = None


@dataclass
class ChannelResult:
    req_id: int
    kind: ChannelKind
    ok: bool
    simulated: bool = False
    exit_code: Optional[int] = None
    stdout: bytes = b""
    stderr: bytes = b""
    truncated: bool = False
    error: Optional[str] = None


@dataclass
class ActionResult:
    ok: bool
    action: str = ""
    route: str = "DIRECT"
    target_id: int = 0
    req_id: int = 0
    simulated: bool = False
    error: Optional[str] = None


@dataclass
class ActionVerified:
    req_id: int
    action: str
    target_id: int
    ok: bool
    caused_deltas: int
    target_changed: bool
    seq: int
    error: Optional[str] = None


IpcMessage = Union[
    Handshake,
    HandshakeAck,
    SceneGraph,
    DiffFrame,
    Heartbeat,
    Action,
    ActionResult,
    ActionVerified,
    ActionBatch,
    ActionBatchResult,
    CropQuery,
    CropResult,
    ChannelCmd,
    ChannelResult,
]


def message_from_dict(data: Dict[str, Any]) -> IpcMessage:
    msg_type = data.get("type")
    if msg_type == "HANDSHAKE":
        return Handshake(
            protocol=str(data.get("protocol", PROTOCOL_VERSION)),
            capabilities=[str(c) for c in data.get("capabilities", [])],
            mode=CapabilityMode.from_wire(data.get("mode", "OBSERVE")),
            token=data.get("token"),
            codec=data.get("codec"),
        )
    if msg_type == "HANDSHAKE_ACK":
        return HandshakeAck(
            viewport=Viewport.from_dict(data.get("viewport", {})),
            mode=CapabilityMode.from_wire(data.get("mode", "OBSERVE")),
            codec=str(data.get("codec", "binary")),
            ok=bool(data.get("ok", True)),
            error=data.get("error"),
        )
    if msg_type == "SNAPSHOT":
        inner = data["graph"] if "graph" in data and isinstance(data["graph"], dict) else data
        return SceneGraph.from_dict(inner)
    if msg_type == "DIFF":
        inner = data["diff"] if "diff" in data and isinstance(data["diff"], dict) else data
        return DiffFrame.from_dict(inner)
    if msg_type == "HEARTBEAT":
        return Heartbeat(
            seq=int(data["seq"]),
            timestamp_us=int(data["timestamp_us"]),
        )
    if msg_type == "ACTION":
        return Action(
            req_id=int(data.get("req_id", 0)),
            action=str(data["action"]),
            target_id=int(data["target_id"]),
            text=data.get("text"),
            delta_y=int(data["delta_y"]) if data.get("delta_y") is not None else None,
            vk=int(data["vk"]) if data.get("vk") is not None else None,
            label=data.get("label"),
            action_result=data.get("action_result"),
            expected_seq=int(data["expected_seq"]) if data.get("expected_seq") is not None else None,
            expected_dhash=int(data["expected_dhash"]) if data.get("expected_dhash") is not None else None,
            humanize=bool(data["humanize"]) if data.get("humanize") is not None else None,
            verify_ms=int(data["verify_ms"]) if data.get("verify_ms") is not None else None,
            key_code=data.get("key_code"),
            hid_usage=int(data["hid_usage"]) if data.get("hid_usage") is not None else None,
            modifiers=int(data["modifiers"]) if data.get("modifiers") is not None else None,
            to_target_id=int(data["to_target_id"]) if data.get("to_target_id") is not None else None,
        )
    if msg_type == "ACTION_RESULT":
        return ActionResult(
            req_id=int(data.get("req_id", 0)),
            action=str(data.get("action", "")),
            target_id=int(data.get("target_id", 0)),
            route=str(data.get("route", "DIRECT")),
            ok=bool(data.get("ok", False)),
            simulated=bool(data.get("simulated", False)),
            error=data.get("error"),
        )
    if msg_type == "ACTION_VERIFIED":
        return ActionVerified(
            req_id=int(data.get("req_id", 0)),
            action=str(data["action"]),
            target_id=int(data["target_id"]),
            ok=bool(data["ok"]),
            caused_deltas=int(data["caused_deltas"]),
            target_changed=bool(data["target_changed"]),
            seq=int(data["seq"]),
            error=data.get("error"),
        )
    if msg_type == "ACTION_BATCH":
        return ActionBatch(
            req_id=int(data.get("req_id", 0)),
            stop_on_error=bool(data.get("stop_on_error", True)),
            stop_on_dhash_drift=bool(data.get("stop_on_dhash_drift", True)),
            expected_seq=int(data["expected_seq"]) if data.get("expected_seq") is not None else None,
            steps=[ActionStep.from_dict(s) for s in data.get("steps", [])],
        )
    if msg_type == "ACTION_BATCH_RESULT":
        return ActionBatchResult(
            req_id=int(data.get("req_id", 0)),
            ok=bool(data["ok"]),
            completed=int(data["completed"]),
            simulated=bool(data.get("simulated", False)),
            results=[BatchStepResult.from_dict(r) for r in data.get("results", [])],
            error=data.get("error"),
        )
    if msg_type == "CROP_QUERY":
        raw_rc = data.get("rect")
        return CropQuery(
            req_id=int(data.get("req_id", 0)),
            target_id=int(data["target_id"]) if data.get("target_id") is not None else None,
            rect=[int(x) for x in raw_rc] if raw_rc is not None else None,
            target_dpi=float(data["target_dpi"]) if data.get("target_dpi") is not None else None,
            expected_seq=int(data["expected_seq"]) if data.get("expected_seq") is not None else None,
            format=CropFormat.from_wire(data.get("format", "BGRA8")),
        )
    if msg_type == "CROP_RESULT":
        return CropResult(
            req_id=int(data.get("req_id", 0)),
            ok=bool(data["ok"]),
            seq=int(data["seq"]),
            rect=[int(x) for x in data["rect"]],
            width=int(data["width"]),
            height=int(data["height"]),
            format=CropFormat.from_wire(data.get("format", "BGRA8")),
            zero_copy=bool(data.get("zero_copy", False)),
            pixels=bytes(int(b) for b in data.get("pixels", [])),
            error=data.get("error"),
        )
    if msg_type == "CHANNEL_CMD":
        raw_t = data.get("taint")
        return ChannelCmd(
            req_id=int(data.get("req_id", 0)),
            kind=ChannelKind.from_wire(data["kind"]),
            program=data.get("program"),
            args=[str(a) for a in data.get("args", [])],
            path=data.get("path"),
            max_bytes=int(data["max_bytes"]) if data.get("max_bytes") is not None else None,
            timeout_ms=int(data["timeout_ms"]) if data.get("timeout_ms") is not None else None,
            source_node_id=int(data["source_node_id"]) if data.get("source_node_id") is not None else None,
            taint=Taint.from_dict(raw_t) if isinstance(raw_t, dict) else None,
        )
    if msg_type == "CHANNEL_RESULT":
        return ChannelResult(
            req_id=int(data.get("req_id", 0)),
            kind=ChannelKind.from_wire(data["kind"]),
            ok=bool(data["ok"]),
            simulated=bool(data.get("simulated", False)),
            exit_code=int(data["exit_code"]) if data.get("exit_code") is not None else None,
            stdout=bytes(int(b) for b in data.get("stdout", [])),
            stderr=bytes(int(b) for b in data.get("stderr", [])),
            truncated=bool(data.get("truncated", False)),
            error=data.get("error"),
        )
    raise ValueError(f"Unknown IPC message type: {msg_type!r}")


def message_to_dict(msg: IpcMessage) -> Dict[str, Any]:
    if isinstance(msg, Handshake):
        out: Dict[str, Any] = {
            "type": "HANDSHAKE",
            "protocol": msg.protocol,
            "capabilities": list(msg.capabilities),
            "mode": msg.mode.value,
        }
        if msg.token is not None:
            out["token"] = msg.token
        if msg.codec is not None:
            out["codec"] = msg.codec
        return out
    if isinstance(msg, HandshakeAck):
        out = {
            "type": "HANDSHAKE_ACK",
            "viewport": msg.viewport.to_dict(),
            "mode": msg.mode.value,
            "codec": msg.codec,
            "ok": msg.ok,
        }
        if msg.error is not None:
            out["error"] = msg.error
        return out
    if isinstance(msg, SceneGraph):
        out = msg.to_dict()
        out["type"] = "SNAPSHOT"
        return out
    if isinstance(msg, DiffFrame):
        out = msg.to_dict()
        out["type"] = "DIFF"
        return out
    if isinstance(msg, Heartbeat):
        return {
            "type": "HEARTBEAT",
            "seq": msg.seq,
            "timestamp_us": msg.timestamp_us,
        }
    if isinstance(msg, Action):
        out = {
            "type": "ACTION",
            "req_id": msg.req_id,
            "action": msg.action,
            "target_id": msg.target_id,
        }
        if msg.text is not None:
            out["text"] = msg.text
        if msg.delta_y is not None:
            out["delta_y"] = msg.delta_y
        if msg.vk is not None:
            out["vk"] = msg.vk
        if msg.label is not None:
            out["label"] = msg.label
        if msg.action_result is not None:
            out["action_result"] = msg.action_result
        if msg.expected_seq is not None:
            out["expected_seq"] = msg.expected_seq
        if msg.expected_dhash is not None:
            out["expected_dhash"] = msg.expected_dhash
        if msg.humanize is not None:
            out["humanize"] = msg.humanize
        if msg.verify_ms is not None:
            out["verify_ms"] = msg.verify_ms
        if msg.key_code is not None:
            out["key_code"] = msg.key_code
        if msg.hid_usage is not None:
            out["hid_usage"] = msg.hid_usage
        if msg.modifiers is not None:
            out["modifiers"] = msg.modifiers
        if msg.to_target_id is not None:
            out["to_target_id"] = msg.to_target_id
        return out
    if isinstance(msg, ActionResult):
        out = {
            "type": "ACTION_RESULT",
            "req_id": msg.req_id,
            "action": msg.action,
            "target_id": msg.target_id,
            "route": msg.route,
            "ok": msg.ok,
            "simulated": msg.simulated,
        }
        if msg.error is not None:
            out["error"] = msg.error
        return out
    if isinstance(msg, ActionVerified):
        out = {
            "type": "ACTION_VERIFIED",
            "req_id": msg.req_id,
            "action": msg.action,
            "target_id": msg.target_id,
            "ok": msg.ok,
            "caused_deltas": msg.caused_deltas,
            "target_changed": msg.target_changed,
            "seq": msg.seq,
        }
        if msg.error is not None:
            out["error"] = msg.error
        return out
    if isinstance(msg, ActionBatch):
        out = {
            "type": "ACTION_BATCH",
            "req_id": msg.req_id,
            "stop_on_error": msg.stop_on_error,
            "stop_on_dhash_drift": msg.stop_on_dhash_drift,
            "steps": [s.to_dict() for s in msg.steps],
        }
        if msg.expected_seq is not None:
            out["expected_seq"] = msg.expected_seq
        return out
    if isinstance(msg, ActionBatchResult):
        out = {
            "type": "ACTION_BATCH_RESULT",
            "req_id": msg.req_id,
            "ok": msg.ok,
            "completed": msg.completed,
            "simulated": msg.simulated,
            "results": [r.to_dict() for r in msg.results],
        }
        if msg.error is not None:
            out["error"] = msg.error
        return out
    if isinstance(msg, CropQuery):
        out = {
            "type": "CROP_QUERY",
            "req_id": msg.req_id,
            "format": msg.format.value,
        }
        if msg.target_id is not None:
            out["target_id"] = msg.target_id
        if msg.rect is not None:
            out["rect"] = list(msg.rect)
        if msg.target_dpi is not None:
            out["target_dpi"] = msg.target_dpi
        if msg.expected_seq is not None:
            out["expected_seq"] = msg.expected_seq
        return out
    if isinstance(msg, CropResult):
        out = {
            "type": "CROP_RESULT",
            "req_id": msg.req_id,
            "ok": msg.ok,
            "seq": msg.seq,
            "rect": list(msg.rect),
            "width": msg.width,
            "height": msg.height,
            "format": msg.format.value,
            "zero_copy": msg.zero_copy,
            "pixels": list(msg.pixels),
        }
        if msg.error is not None:
            out["error"] = msg.error
        return out
    if isinstance(msg, ChannelCmd):
        out = {
            "type": "CHANNEL_CMD",
            "req_id": msg.req_id,
            "kind": msg.kind.value,
            "args": list(msg.args),
        }
        if msg.program is not None:
            out["program"] = msg.program
        if msg.path is not None:
            out["path"] = msg.path
        if msg.max_bytes is not None:
            out["max_bytes"] = msg.max_bytes
        if msg.timeout_ms is not None:
            out["timeout_ms"] = msg.timeout_ms
        if msg.source_node_id is not None:
            out["source_node_id"] = msg.source_node_id
        if msg.taint is not None:
            out["taint"] = msg.taint.to_dict()
        return out
    if isinstance(msg, ChannelResult):
        out = {
            "type": "CHANNEL_RESULT",
            "req_id": msg.req_id,
            "kind": msg.kind.value,
            "ok": msg.ok,
            "simulated": msg.simulated,
            "stdout": list(msg.stdout),
            "stderr": list(msg.stderr),
            "truncated": msg.truncated,
        }
        if msg.exit_code is not None:
            out["exit_code"] = msg.exit_code
        if msg.error is not None:
            out["error"] = msg.error
        return out
    raise TypeError(f"Unsupported IPC message: {msg!r}")
