"""Scene graph temporal diff application (`apply_diff`) and hydration."""

from __future__ import annotations

import copy
from typing import Callable, List, Optional, Set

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
    DiffFrame,
    InsertMutation,
    MoveBatchMutation,
    NodePatch,
    RemoveMutation,
    ReparentMutation,
    SceneGraph,
    SceneNode,
    UpdateMutation,
)


def apply_patch(node: SceneNode, patch: NodePatch) -> None:
    """Apply a field-level `NodePatch` in-place to `node`."""
    m = patch.dirty_mask
    if (m & DIRTY_BOUNDS) or patch.bounds is not None:
        if patch.bounds is not None:
            node.bounds = list(patch.bounds)
    if (m & DIRTY_TYPE) or patch.node_type is not None:
        if patch.node_type is not None:
            node.node_type = patch.node_type
    if (m & DIRTY_LABEL) or patch.label is not None:
        node.label = patch.label
    if (m & DIRTY_VALUE) or patch.value is not None:
        node.value = patch.value
    if (m & DIRTY_FOCUSED) or patch.focused is not None:
        node.focused = patch.focused
    if (m & DIRTY_INTERACTABLE) or patch.interactable is not None:
        node.interactable = patch.interactable
    if (m & DIRTY_DISABLED) or patch.disabled is not None:
        node.disabled = patch.disabled
    if (m & DIRTY_HOVERED) or patch.hovered is not None:
        node.hovered = patch.hovered
    if (m & DIRTY_PRESSED) or patch.pressed is not None:
        node.pressed = patch.pressed
    if (m & DIRTY_ANIMATING) or patch.animating is not None:
        node.animating = patch.animating
    if (m & DIRTY_VELOCITY) or patch.velocity is not None:
        node.velocity = patch.velocity
    if (m & DIRTY_MOTION) or patch.motion is not None:
        node.motion = patch.motion
    if (m & DIRTY_TAINT) or patch.taint is not None:
        node.taint = patch.taint
    if (m & DIRTY_SOURCE) or patch.source is not None:
        node.source = patch.source
    if (m & DIRTY_CLASS_NAME) or patch.class_name is not None:
        node.class_name = patch.class_name
    if (m & DIRTY_PHASH) or patch.phash is not None:
        node.phash = patch.phash
    if (m & DIRTY_COLOR) or patch.color is not None:
        node.color = patch.color
    if (m & DIRTY_COLOR_HEX) or patch.color_hex is not None:
        node.color_hex = patch.color_hex


def find_node(root: SceneNode, node_id: int) -> Optional[SceneNode]:
    stack = [root]
    while stack:
        curr = stack.pop()
        if curr.id == node_id:
            return curr
        stack.extend(reversed(curr.children))
    return None


def _take_node(root: SceneNode, target_id: int) -> Optional[SceneNode]:
    stack = [root]
    while stack:
        parent = stack.pop()
        for idx, child in enumerate(parent.children):
            if child.id == target_id:
                return parent.children.pop(idx)
        stack.extend(reversed(parent.children))
    return None


def _shift_nodes(root: SceneNode, ids: Set[int], dx: int, dy: int) -> None:
    stack = [root]
    while stack:
        curr = stack.pop()
        if curr.id in ids:
            curr.bounds[0] += dx
            curr.bounds[1] += dy
            curr.bounds[2] += dx
            curr.bounds[3] += dy
        stack.extend(curr.children)


def apply_diff(graph: SceneGraph, diff: DiffFrame) -> bool:
    """Apply `diff` to `graph` in place.

    Returns ``False`` without mutating ``graph`` when ``diff.ack_seq != graph.seq``.
    Handles ``Insert``, ``Remove``, ``Update``, ``Reparent``, and ``MoveBatch``.
    """
    if diff.ack_seq != graph.seq:
        return False

    for mut in diff.mutations:
        if isinstance(mut, InsertMutation):
            parent = find_node(graph.root, mut.parent_id) or graph.root
            parent.children.append(copy.deepcopy(mut.node))
        elif isinstance(mut, RemoveMutation):
            _take_node(graph.root, mut.id)
        elif isinstance(mut, UpdateMutation):
            target = find_node(graph.root, mut.id)
            if target is not None:
                apply_patch(target, mut.patch)
        elif isinstance(mut, ReparentMutation):
            if mut.id == mut.new_parent_id:
                continue
            # Check destination exists BEFORE detaching so node is never dropped.
            if find_node(graph.root, mut.new_parent_id) is None:
                continue
            node = find_node(graph.root, mut.id)
            if node is None:
                continue
            # Reject cycles (reparenting into own descendant).
            if find_node(node, mut.new_parent_id) is not None:
                continue
            taken = _take_node(graph.root, mut.id)
            if taken is not None:
                dest = find_node(graph.root, mut.new_parent_id)
                if dest is not None:
                    pos = max(0, min(mut.index, len(dest.children)))
                    dest.children.insert(pos, taken)
        elif isinstance(mut, MoveBatchMutation):
            _shift_nodes(graph.root, set(mut.ids), mut.dx, mut.dy)

    if diff.viewport is not None:
        graph.viewport = copy.deepcopy(diff.viewport)
    if diff.active_window is not None:
        graph.active_window = diff.active_window
    graph.seq = diff.seq
    return True


class StateManager:
    """Stateful hydrated scene graph tracker."""

    def __init__(self) -> None:
        self._graph: Optional[SceneGraph] = None

    @property
    def is_hydrated(self) -> bool:
        return self._graph is not None

    @property
    def graph(self) -> SceneGraph:
        if self._graph is None:
            raise RuntimeError("Scene graph is not hydrated; wait for an initial SNAPSHOT.")
        return self._graph

    def load_snapshot(self, graph: SceneGraph) -> None:
        self._graph = graph

    def apply_diff(self, diff: DiffFrame) -> bool:
        if self._graph is None:
            raise RuntimeError("Cannot apply diff before receiving an initial SNAPSHOT.")
        return apply_diff(self._graph, diff)

    def reset(self) -> None:
        self._graph = None

    def find_by_id(self, node_id: int) -> Optional[SceneNode]:
        return find_node(self.graph.root, node_id)

    def query(self, predicate: Callable[[SceneNode], bool]) -> List[SceneNode]:
        out: List[SceneNode] = []
        stack = [self.graph.root]
        while stack:
            curr = stack.pop()
            if predicate(curr):
                out.append(curr)
            stack.extend(reversed(curr.children))
        return out
