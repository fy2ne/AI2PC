"""Synchronous and asynchronous AI2PC/3.0 clients."""

from __future__ import annotations

import asyncio
import time
from typing import Any, AsyncIterator, List, Optional

from .diff import StateManager
from .transport import AsyncTransport, DEFAULT_PIPE_PATH, SyncTransport
from .types import (
    DEFAULT_CAPABILITIES,
    PROTOCOL_VERSION,
    Action,
    ActionBatch,
    ActionBatchResult,
    ActionResult,
    ActionStep,
    ActionVerified,
    CapabilityMode,
    ChannelCmd,
    ChannelKind,
    ChannelResult,
    CropFormat,
    CropQuery,
    CropResult,
    DiffFrame,
    Handshake,
    HandshakeAck,
    Heartbeat,
    IpcMessage,
    SceneGraph,
    Taint,
    Viewport,
)
from .wire import decode_message, encode_message


class Ai2pcClient:
    """Synchronous AI2PC/3.0 client with full diff hydration and capability handshake."""

    def __init__(
        self,
        *,
        host: Optional[str] = None,
        port: Optional[int] = None,
        pipe_path: Optional[str] = None,
        unix_path: Optional[str] = None,
        mode: CapabilityMode | str = CapabilityMode.OBSERVE,
        token: Optional[str] = None,
        codec: str = "binary",
        capabilities: Optional[List[str]] = None,
        timeout_s: float = 10.0,
    ) -> None:
        self._transport = SyncTransport(
            host=host,
            port=port,
            pipe_path=pipe_path,
            unix_path=unix_path,
            timeout_s=timeout_s,
        )
        self.mode = CapabilityMode.from_wire(mode)
        self.token = token
        self.codec = codec
        self.capabilities = list(capabilities) if capabilities is not None else list(DEFAULT_CAPABILITIES)
        self.timeout_s = timeout_s
        self.viewport: Optional[Viewport] = None
        self._state = StateManager()
        self._req_id = 0
        self._last_heartbeat: Optional[Heartbeat] = None
        self._last_verified: Optional[ActionVerified] = None

    def connect(self) -> "Ai2pcClient":
        self._transport.connect()
        hs = Handshake(
            protocol=PROTOCOL_VERSION,
            capabilities=self.capabilities,
            mode=self.mode,
            token=self.token,
            codec=self.codec,
        )
        self._transport.send_frame(encode_message(hs, codec=self.codec))
        ack = decode_message(self._transport.recv_frame(self.timeout_s))
        if not isinstance(ack, HandshakeAck):
            self.close()
            raise ConnectionError(f"Expected HANDSHAKE_ACK, got {type(ack).__name__}")
        if not ack.ok:
            self.close()
            raise PermissionError(f"Handshake rejected by ai2pcd: {ack.error or 'denied'}")
        self.viewport = ack.viewport
        self.mode = ack.mode
        self.codec = ack.codec
        return self

    def is_connected(self) -> bool:
        return self._transport.is_connected

    def close(self) -> None:
        self._transport.close()
        self._state.reset()

    def __enter__(self) -> "Ai2pcClient":
        return self.connect()

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    @property
    def state(self) -> StateManager:
        return self._state

    @property
    def last_heartbeat(self) -> Optional[Heartbeat]:
        return self._last_heartbeat

    @property
    def last_verified(self) -> Optional[ActionVerified]:
        return self._last_verified

    def _ingest(self, msg: IpcMessage) -> IpcMessage:
        if isinstance(msg, SceneGraph):
            self._state.load_snapshot(msg)
        elif isinstance(msg, DiffFrame):
            if self._state.is_hydrated:
                if not self._state.apply_diff(msg):
                    self._state.reset()
        elif isinstance(msg, Heartbeat):
            self._last_heartbeat = msg
        elif isinstance(msg, ActionVerified):
            self._last_verified = msg
        return msg

    def next_message(self, timeout_s: Optional[float] = None) -> IpcMessage:
        raw = self._transport.recv_frame(self.timeout_s if timeout_s is None else timeout_s)
        return self._ingest(decode_message(raw))

    def get_scene(self, timeout_s: Optional[float] = None) -> SceneGraph:
        """Return the latest hydrated `SceneGraph` (applies any queued diffs)."""
        if not self.is_connected():
            raise ConnectionError("Not connected to ai2pcd; call connect() first.")
        # Drain immediately available frames so state is up-to-date.
        for _ in range(256):
            if not self._transport.has_data():
                break
            self.next_message(timeout_s=0.5)
        if self._state.is_hydrated:
            return self._state.graph

        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while not self._state.is_hydrated:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("Timed out waiting for initial SNAPSHOT from ai2pcd.")
            self.next_message(timeout_s=left)
        return self._state.graph

    def click(
        self,
        target_id: int,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "CLICK",
            target_id,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    def type_text(
        self,
        target_id: int,
        text: str,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "TYPE",
            target_id,
            text=text,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    def scroll(
        self,
        target_id: int,
        delta_y: int = -120,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "SCROLL",
            target_id,
            delta_y=delta_y,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    def key(
        self,
        target_id: int,
        vk: Optional[int] = None,
        *,
        key_code: Optional[str] = None,
        hid_usage: Optional[int] = None,
        modifiers: Optional[int] = None,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "KEY",
            target_id,
            vk=vk,
            key_code=key_code,
            hid_usage=hid_usage,
            modifiers=modifiers,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    def hotkey(
        self,
        target_id: int,
        key_code: str,
        modifiers: int,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "HOTKEY",
            target_id,
            key_code=key_code,
            modifiers=modifiers,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    def drag(
        self,
        target_id: int,
        to_target_id: int,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "DRAG",
            target_id,
            to_target_id=to_target_id,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            timeout_s=timeout_s,
        )

    def action_batch(
        self,
        steps: List[ActionStep],
        *,
        stop_on_error: bool = True,
        stop_on_dhash_drift: bool = True,
        expected_seq: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionBatchResult:
        if not self.is_connected():
            raise ConnectionError("Not connected to ai2pcd; call connect() first.")
        self._req_id += 1
        req_id = self._req_id
        msg = ActionBatch(
            req_id=req_id,
            stop_on_error=stop_on_error,
            stop_on_dhash_drift=stop_on_dhash_drift,
            expected_seq=expected_seq,
            steps=steps,
        )
        self._transport.send_frame(encode_message(msg, codec=self.codec))
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("Timed out waiting for ACTION_BATCH_RESULT")
            incoming = self.next_message(timeout_s=left)
            if isinstance(incoming, ActionBatchResult) and incoming.req_id == req_id:
                return incoming

    def crop(
        self,
        *,
        target_id: Optional[int] = None,
        rect: Optional[List[int]] = None,
        target_dpi: Optional[float] = None,
        expected_seq: Optional[int] = None,
        fmt: CropFormat = CropFormat.BGRA8,
        timeout_s: Optional[float] = None,
    ) -> CropResult:
        if not self.is_connected():
            raise ConnectionError("Not connected to ai2pcd; call connect() first.")
        self._req_id += 1
        req_id = self._req_id
        msg = CropQuery(
            req_id=req_id,
            target_id=target_id,
            rect=rect,
            target_dpi=target_dpi,
            expected_seq=expected_seq,
            format=fmt,
        )
        self._transport.send_frame(encode_message(msg, codec=self.codec))
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("Timed out waiting for CROP_RESULT")
            incoming = self.next_message(timeout_s=left)
            if isinstance(incoming, CropResult) and incoming.req_id == req_id:
                return incoming

    def channel(
        self,
        kind: ChannelKind,
        *,
        program: Optional[str] = None,
        args: Optional[List[str]] = None,
        path: Optional[str] = None,
        max_bytes: Optional[int] = None,
        timeout_ms: Optional[int] = None,
        source_node_id: Optional[int] = None,
        taint: Optional[Taint] = None,
        timeout_s: Optional[float] = None,
    ) -> ChannelResult:
        if not self.is_connected():
            raise ConnectionError("Not connected to ai2pcd; call connect() first.")
        self._req_id += 1
        req_id = self._req_id
        msg = ChannelCmd(
            req_id=req_id,
            kind=kind,
            program=program,
            args=list(args or []),
            path=path,
            max_bytes=max_bytes,
            timeout_ms=timeout_ms,
            source_node_id=source_node_id,
            taint=taint,
        )
        self._transport.send_frame(encode_message(msg, codec=self.codec))
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("Timed out waiting for CHANNEL_RESULT")
            incoming = self.next_message(timeout_s=left)
            if isinstance(incoming, ChannelResult) and incoming.req_id == req_id:
                return incoming

    def focus(
        self,
        target_id: int,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "FOCUS",
            target_id,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    def learn(
        self,
        target_id: int,
        label: str,
        action_result: Optional[str] = None,
        *,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return self._dispatch(
            "LEARN",
            target_id,
            label=label,
            action_result=action_result,
            timeout_s=timeout_s,
        )

    def _dispatch(
        self,
        action: str,
        target_id: int,
        *,
        text: Optional[str] = None,
        delta_y: Optional[int] = None,
        vk: Optional[int] = None,
        key_code: Optional[str] = None,
        hid_usage: Optional[int] = None,
        modifiers: Optional[int] = None,
        to_target_id: Optional[int] = None,
        label: Optional[str] = None,
        action_result: Optional[str] = None,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        if not self.is_connected():
            raise ConnectionError("Not connected to ai2pcd; call connect() first.")
        self._req_id += 1
        req_id = self._req_id
        msg = Action(
            req_id=req_id,
            action=action,
            target_id=target_id,
            text=text,
            delta_y=delta_y,
            vk=vk,
            key_code=key_code,
            hid_usage=hid_usage,
            modifiers=modifiers,
            to_target_id=to_target_id,
            label=label,
            action_result=action_result,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
        )
        self._transport.send_frame(encode_message(msg, codec=self.codec))
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"Timed out waiting for ACTION_RESULT for {action} #{target_id}")
            incoming = self.next_message(timeout_s=left)
            if isinstance(incoming, ActionResult) and (
                incoming.req_id == req_id or incoming.req_id == 0
            ):
                return incoming


class AsyncAi2pcClient:
    """Asynchronous AI2PC/3.0 client using Python stdlib `asyncio`."""

    def __init__(
        self,
        *,
        host: Optional[str] = None,
        port: Optional[int] = None,
        pipe_path: Optional[str] = None,
        unix_path: Optional[str] = None,
        mode: CapabilityMode | str = CapabilityMode.OBSERVE,
        token: Optional[str] = None,
        codec: str = "binary",
        capabilities: Optional[List[str]] = None,
        timeout_s: float = 10.0,
    ) -> None:
        self._transport = AsyncTransport(
            host=host,
            port=port,
            pipe_path=pipe_path,
            unix_path=unix_path,
            timeout_s=timeout_s,
        )
        self.mode = CapabilityMode.from_wire(mode)
        self.token = token
        self.codec = codec
        self.capabilities = list(capabilities) if capabilities is not None else list(DEFAULT_CAPABILITIES)
        self.timeout_s = timeout_s
        self.viewport: Optional[Viewport] = None
        self._state = StateManager()
        self._req_id = 0
        self._last_heartbeat: Optional[Heartbeat] = None
        self._last_verified: Optional[ActionVerified] = None

    async def connect(self) -> "AsyncAi2pcClient":
        await self._transport.connect()
        hs = Handshake(
            protocol=PROTOCOL_VERSION,
            capabilities=self.capabilities,
            mode=self.mode,
            token=self.token,
            codec=self.codec,
        )
        await self._transport.send_frame(encode_message(hs, codec=self.codec))
        ack = decode_message(await self._transport.recv_frame(self.timeout_s))
        if not isinstance(ack, HandshakeAck):
            await self.close()
            raise ConnectionError(f"Expected HANDSHAKE_ACK, got {type(ack).__name__}")
        if not ack.ok:
            await self.close()
            raise PermissionError(f"Handshake rejected by ai2pcd: {ack.error or 'denied'}")
        self.viewport = ack.viewport
        self.mode = ack.mode
        self.codec = ack.codec
        return self

    def is_connected(self) -> bool:
        return self._transport.is_connected

    async def close(self) -> None:
        await self._transport.close()
        self._state.reset()

    async def __aenter__(self) -> "AsyncAi2pcClient":
        return await self.connect()

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    @property
    def state(self) -> StateManager:
        return self._state

    def _ingest(self, msg: IpcMessage) -> IpcMessage:
        if isinstance(msg, SceneGraph):
            self._state.load_snapshot(msg)
        elif isinstance(msg, DiffFrame):
            if self._state.is_hydrated:
                if not self._state.apply_diff(msg):
                    self._state.reset()
        elif isinstance(msg, Heartbeat):
            self._last_heartbeat = msg
        elif isinstance(msg, ActionVerified):
            self._last_verified = msg
        return msg

    async def next_message(self, timeout_s: Optional[float] = None) -> IpcMessage:
        raw = await self._transport.recv_frame(self.timeout_s if timeout_s is None else timeout_s)
        return self._ingest(decode_message(raw))

    async def frames(self) -> AsyncIterator[IpcMessage]:
        """Yield incoming messages (hydrating `state` automatically) until close."""
        while self.is_connected():
            try:
                yield await self.next_message()
            except (ConnectionError, asyncio.CancelledError):
                break

    async def get_scene(self, timeout_s: Optional[float] = None) -> SceneGraph:
        if not self.is_connected():
            raise ConnectionError("Not connected to ai2pcd; call connect() first.")
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while not self._state.is_hydrated:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("Timed out waiting for initial SNAPSHOT from ai2pcd.")
            await self.next_message(timeout_s=left)
        return self._state.graph

    async def click(
        self,
        target_id: int,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return await self._dispatch(
            "CLICK",
            target_id,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    async def type_text(
        self,
        target_id: int,
        text: str,
        *,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        return await self._dispatch(
            "TYPE",
            target_id,
            text=text,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
            timeout_s=timeout_s,
        )

    async def _dispatch(
        self,
        action: str,
        target_id: int,
        *,
        text: Optional[str] = None,
        delta_y: Optional[int] = None,
        vk: Optional[int] = None,
        key_code: Optional[str] = None,
        hid_usage: Optional[int] = None,
        modifiers: Optional[int] = None,
        to_target_id: Optional[int] = None,
        label: Optional[str] = None,
        action_result: Optional[str] = None,
        expected_seq: Optional[int] = None,
        expected_dhash: Optional[int] = None,
        humanize: Optional[bool] = None,
        verify_ms: Optional[int] = None,
        timeout_s: Optional[float] = None,
    ) -> ActionResult:
        if not self.is_connected():
            raise ConnectionError("Not connected to ai2pcd; call connect() first.")
        self._req_id += 1
        req_id = self._req_id
        msg = Action(
            req_id=req_id,
            action=action,
            target_id=target_id,
            text=text,
            delta_y=delta_y,
            vk=vk,
            key_code=key_code,
            hid_usage=hid_usage,
            modifiers=modifiers,
            to_target_id=to_target_id,
            label=label,
            action_result=action_result,
            expected_seq=expected_seq,
            expected_dhash=expected_dhash,
            humanize=humanize,
            verify_ms=verify_ms,
        )
        await self._transport.send_frame(encode_message(msg, codec=self.codec))
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"Timed out waiting for ACTION_RESULT for {action} #{target_id}")
            incoming = await self.next_message(timeout_s=left)
            if isinstance(incoming, ActionResult) and (
                incoming.req_id == req_id or incoming.req_id == 0
            ):
                return incoming


__all__ = ["Ai2pcClient", "AsyncAi2pcClient", "DEFAULT_PIPE_PATH"]
