"""AI2PC/3.0 Python SDK contract, diff, and transport/client tests.

Compatible with both `pytest` and stdlib `python -m unittest`.
"""

from __future__ import annotations

import asyncio
import json
import math
import socket
import struct
import threading
import unittest
from pathlib import Path
from typing import List, Tuple

import sys

SDK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "benchmarks" / "fixtures"
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from ai2pc import (  # noqa: E402
    MAGIC,
    MAX_TREE_DEPTH,
    PROTOCOL_VERSION,
    WIRE_VERSION,
    Action,
    ActionResult,
    ActionVerified,
    Ai2pcClient,
    AsyncAi2pcClient,
    CapabilityMode,
    ConfidentialityLevel,
    DiffFrame,
    Handshake,
    HandshakeAck,
    Heartbeat,
    InsertMutation,
    IntegrityLevel,
    MoveBatchMutation,
    NodePatch,
    NodeType,
    RemoveMutation,
    ReparentMutation,
    SceneGraph,
    SceneNode,
    StateManager,
    Taint,
    UpdateMutation,
    Viewport,
    WireError,
    apply_diff,
    decode_ipc_binary,
    decode_message,
    encode_ipc_binary,
    encode_message,
    is_ai2pc_binary,
)
from ai2pc.types import DIRTY_LABEL  # noqa: E402

FIXTURE_NAMES = (
    "handshake",
    "handshake_ack",
    "snapshot",
    "diff",
    "action",
    "action_result",
    "action_verified",
    "heartbeat",
    "action_batch",
    "action_batch_result",
    "crop_query",
    "crop_result",
    "channel_cmd",
    "channel_result",
)


class TestGoldenWireContract(unittest.TestCase):
    def test_all_golden_fixtures_roundtrip_byte_exact(self) -> None:
        for name in FIXTURE_NAMES:
            with self.subTest(fixture=name):
                bin_bytes = (FIXTURES_DIR / f"{name}.bin").read_bytes()
                json_bytes = (FIXTURES_DIR / f"{name}.json").read_bytes()

                self.assertTrue(is_ai2pc_binary(bin_bytes))
                decoded_bin = decode_ipc_binary(bin_bytes)
                decoded_json = decode_message(json_bytes)
                self.assertEqual(decoded_bin, decoded_json)

                reencoded = encode_ipc_binary(decoded_bin)
                self.assertEqual(reencoded, bin_bytes)

    def test_rejects_corrupt_header_and_trailing_bytes(self) -> None:
        with self.assertRaises(WireError):
            decode_ipc_binary(b"\x00\x01\x02")
        with self.assertRaises(WireError):
            decode_ipc_binary(b"VACT\x03\x08\x00\x00")
        with self.assertRaises(WireError):
            decode_ipc_binary(b"A2PC\x02\x08\x00\x00")
        with self.assertRaises(WireError):
            decode_ipc_binary(b"A2PC\x03\x08\x01\x00")

        hb = encode_ipc_binary(Heartbeat(seq=1, timestamp_us=2))
        with self.assertRaises(WireError):
            decode_ipc_binary(hb + b"\xaa")

    def test_rejects_non_canonical_bool_and_invalid_scale(self) -> None:
        ar = bytearray(
            encode_ipc_binary(
                ActionResult(req_id=1, action="CLICK", target_id=1, route="DIRECT", ok=True)
            )
        )
        ar[-3] = 2  # non-canonical bool
        with self.assertRaises(WireError):
            decode_ipc_binary(bytes(ar))

        good_ack = encode_ipc_binary(
            HandshakeAck(viewport=Viewport(1920, 1080, 1.0), mode=CapabilityMode.OBSERVE)
        )
        for bad_scale in (0.0, -1.0, math.nan, math.inf):
            mutated = bytearray(good_ack)
            mutated[24:28] = struct.pack("<f", bad_scale)
            with self.assertRaises(WireError):
                decode_ipc_binary(bytes(mutated))

    def test_rejects_deep_tree_root_parent_and_oom_bomb(self) -> None:
        deep = SceneNode(id=200, node_type=NodeType.CONTAINER, bounds=[0, 0, 10, 10])
        for i in range(MAX_TREE_DEPTH, -1, -1):
            deep = SceneNode(id=i, node_type=NodeType.CONTAINER, bounds=[0, 0, 10, 10], children=[deep])
        sg = SceneGraph(PROTOCOL_VERSION, 1, 1, Viewport(100, 100, 1.0), deep)
        with self.assertRaises(WireError):
            encode_ipc_binary(sg)

        snap = bytearray(
            encode_ipc_binary(
                SceneGraph(
                    PROTOCOL_VERSION,
                    1,
                    1,
                    Viewport(100, 100, 1.0),
                    SceneNode(id=0, node_type=NodeType.CONTAINER, bounds=[0, 0, 100, 100]),
                )
            )
        )
        parent_idx_off = 8 + 13 + 16 + 20 + 1 + 4 + 4 + 4
        snap[parent_idx_off : parent_idx_off + 4] = struct.pack("<i", 0)
        with self.assertRaises(WireError):
            decode_ipc_binary(bytes(snap))

        # String-pool OOM amplification bomb (> 32 MiB decoded bytes)
        bomb = bytearray()
        bomb += MAGIC + bytes([WIRE_VERSION, 3, 0, 0])
        proto = PROTOCOL_VERSION.encode("utf-8")
        bomb += struct.pack("<I", len(proto)) + proto
        bomb += struct.pack("<QQ", 1, 1)
        bomb += struct.pack("<iiIIf", 0, 0, 100, 100, 1.0)
        bomb.append(0)  # active_window = None
        bomb += struct.pack("<I", 1)  # 1 pooled string
        big = b"A" * (64 * 1024)
        bomb += struct.pack("<I", len(big)) + big
        n = 100  # 100 * 7 * 64 KiB = 44.8 MiB > 32 MiB
        bomb += struct.pack("<I", n)
        for i in range(n):
            bomb += struct.pack("<IiBHiiiihhB", i, -1 if i == 0 else 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            bomb += struct.pack("<7I", 0, 0, 0, 0, 0, 0, 0)
        with self.assertRaises(WireError):
            decode_ipc_binary(bytes(bomb))

    def test_rejects_invalid_utf8(self) -> None:
        ack = bytearray(
            encode_ipc_binary(
                HandshakeAck(viewport=Viewport(100, 100, 1.0), mode=CapabilityMode.OBSERVE, codec="binary")
            )
        )
        idx = ack.index(b"binary")
        ack[idx] = 0xFF
        with self.assertRaises(WireError):
            decode_ipc_binary(bytes(ack))


class TestDiffHydration(unittest.TestCase):
    def _sample_graph(self) -> SceneGraph:
        child = SceneNode(id=3, node_type=NodeType.BUTTON, bounds=[10, 10, 50, 30], label="Go")
        old_p = SceneNode(id=2, node_type=NodeType.CONTAINER, bounds=[0, 0, 200, 200], children=[child])
        new_p = SceneNode(id=4, node_type=NodeType.CONTAINER, bounds=[200, 0, 400, 200])
        root = SceneNode(id=0, node_type=NodeType.CONTAINER, bounds=[0, 0, 1920, 1080], children=[old_p, new_p])
        return SceneGraph(PROTOCOL_VERSION, 1, 1000, Viewport(1920, 1080, 1.0), root, active_window="App")

    def test_reparent_before_remove_and_move_batch_and_update(self) -> None:
        sg = self._sample_graph()
        diff = DiffFrame(
            seq=2,
            ack_seq=1,
            active_window="App v2",
            mutations=[
                ReparentMutation(id=3, new_parent_id=4, index=0),
                RemoveMutation(id=2),
                MoveBatchMutation(dx=20, dy=-5, ids=[3]),
                UpdateMutation(
                    id=3,
                    patch=NodePatch(
                        dirty_mask=DIRTY_LABEL,
                        label=None,  # clear label via dirty_mask
                        hovered=True,
                        taint=Taint(IntegrityLevel.TRUSTED, ConfidentialityLevel.INTERNAL),
                    ),
                ),
                InsertMutation(
                    parent_id=4,
                    node=SceneNode(id=5, node_type=NodeType.TEXT, bounds=[0, 0, 10, 10], label="Hi"),
                ),
            ],
        )
        self.assertTrue(apply_diff(sg, diff))
        self.assertEqual(sg.seq, 2)
        self.assertEqual(sg.active_window, "App v2")
        self.assertEqual([c.id for c in sg.root.children], [4])
        p4 = sg.root.children[0]
        self.assertEqual([c.id for c in p4.children], [3, 5])
        n3 = p4.children[0]
        self.assertEqual(n3.bounds, [30, 5, 70, 25])
        self.assertIsNone(n3.label)
        self.assertTrue(n3.hovered)
        self.assertEqual(n3.taint, Taint(IntegrityLevel.TRUSTED, ConfidentialityLevel.INTERNAL))

    def test_ack_seq_mismatch_and_missing_reparent_target(self) -> None:
        sg = self._sample_graph()
        self.assertFalse(apply_diff(sg, DiffFrame(seq=5, ack_seq=99)))
        self.assertEqual(sg.seq, 1)

        # Missing new_parent_id must not drop node 3
        self.assertTrue(
            apply_diff(sg, DiffFrame(seq=2, ack_seq=1, mutations=[ReparentMutation(3, 999, 0)]))
        )
        sm = StateManager()
        sm.load_snapshot(sg)
        self.assertIsNotNone(sm.find_by_id(3))


def _start_mock_server(codec: str = "binary", accept_handshake: bool = True) -> Tuple[int, threading.Thread, List[object]]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(2)
    received: List[object] = []

    def send_msg(conn: socket.socket, msg: object) -> None:
        payload = encode_message(msg, codec=codec)  # type: ignore[arg-type]
        conn.sendall(struct.pack("<I", len(payload)) + payload)

    def recv_msg(conn: socket.socket) -> object:
        hdr = b""
        while len(hdr) < 4:
            chunk = conn.recv(4 - len(hdr))
            if not chunk:
                raise EOFError
            hdr += chunk
        (length,) = struct.unpack("<I", hdr)
        body = b""
        while len(body) < length:
            chunk = conn.recv(length - len(body))
            if not chunk:
                raise EOFError
            body += chunk
        return decode_message(body)

    def worker() -> None:
        try:
            conn, _addr = srv.accept()
            with conn:
                hs = recv_msg(conn)
                received.append(hs)
                assert isinstance(hs, Handshake)
                if not accept_handshake:
                    send_msg(
                        conn,
                        HandshakeAck(
                            viewport=Viewport(1920, 1080, 1.0),
                            mode=CapabilityMode.OBSERVE,
                            codec=codec,
                            ok=False,
                            error="ERR_AUTH_REQUIRED",
                        ),
                    )
                    return
                send_msg(
                    conn,
                    HandshakeAck(
                        viewport=Viewport(1920, 1080, 1.0),
                        mode=hs.mode,
                        codec=codec,
                        ok=True,
                    ),
                )
                snap = SceneGraph(
                    PROTOCOL_VERSION,
                    10,
                    1000,
                    Viewport(1920, 1080, 1.0),
                    SceneNode(
                        id=0,
                        node_type=NodeType.CONTAINER,
                        bounds=[0, 0, 1920, 1080],
                        children=[
                            SceneNode(id=7, node_type=NodeType.BUTTON, bounds=[10, 10, 90, 40], label="Run")
                        ],
                    ),
                    active_window="Demo",
                )
                send_msg(conn, snap)
                send_msg(
                    conn,
                    DiffFrame(
                        seq=11,
                        ack_seq=10,
                        mutations=[UpdateMutation(id=7, patch=NodePatch(label="Running"))],
                    ),
                )
                send_msg(conn, Heartbeat(seq=11, timestamp_us=2000))

                act = recv_msg(conn)
                received.append(act)
                assert isinstance(act, Action)
                send_msg(
                    conn,
                    ActionResult(
                        req_id=act.req_id,
                        action=act.action,
                        target_id=act.target_id,
                        route="PLAN",
                        ok=True,
                        simulated=(hs.mode == CapabilityMode.PLAN),
                    ),
                )
                send_msg(
                    conn,
                    ActionVerified(
                        req_id=act.req_id,
                        action=act.action,
                        target_id=act.target_id,
                        ok=True,
                        caused_deltas=1,
                        target_changed=True,
                        seq=12,
                    ),
                )
        except Exception:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    return port, t, received


class TestSyncAndAsyncClients(unittest.TestCase):
    def test_sync_client_binary_and_json_roundtrip(self) -> None:
        for codec in ("binary", "json"):
            with self.subTest(codec=codec):
                port, thread, received = _start_mock_server(codec=codec)
                with Ai2pcClient(
                    host="127.0.0.1",
                    port=port,
                    mode=CapabilityMode.PLAN,
                    token="tok-abc",
                    codec=codec,
                    timeout_s=3.0,
                ) as client:
                    scene = client.get_scene()
                    # Wait briefly until diff + heartbeat arrive if not already drained
                    while scene.seq < 11:
                        client.next_message(timeout_s=1.0)
                        scene = client.state.graph
                    btn = client.state.find_by_id(7)
                    self.assertIsNotNone(btn)
                    assert btn is not None
                    self.assertEqual(btn.label, "Running")

                    res = client.click(7, expected_seq=11, expected_dhash=0xDEAD, verify_ms=50)
                    self.assertTrue(res.ok)
                    self.assertTrue(res.simulated)
                    verified = client.next_message(timeout_s=1.0)
                    self.assertIsInstance(verified, ActionVerified)
                thread.join(timeout=2.0)
                self.assertEqual(len(received), 2)

    def test_sync_client_handshake_rejection(self) -> None:
        port, thread, _received = _start_mock_server(codec="binary", accept_handshake=False)
        client = Ai2pcClient(host="127.0.0.1", port=port, mode=CapabilityMode.ACT, timeout_s=2.0)
        with self.assertRaises(PermissionError):
            client.connect()
        thread.join(timeout=2.0)

    def test_async_client_binary(self) -> None:
        port, thread, _received = _start_mock_server(codec="binary")

        async def run() -> None:
            async with AsyncAi2pcClient(
                host="127.0.0.1",
                port=port,
                mode=CapabilityMode.PLAN,
                codec="binary",
                timeout_s=3.0,
            ) as client:
                scene = await client.get_scene()
                while scene.seq < 11:
                    await client.next_message(timeout_s=1.0)
                    scene = client.state.graph
                btn = client.state.find_by_id(7)
                assert btn is not None and btn.label == "Running"
                res = await client.click(7, expected_seq=11)
                self.assertTrue(res.ok)
                self.assertTrue(res.simulated)

        asyncio.run(run())
        thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
