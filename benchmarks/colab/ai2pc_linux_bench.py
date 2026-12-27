#!/usr/bin/env python3
"""Reproducible Google Colab Pro & Linux benchmark/verification suite for AI2PC v1.0.0.

Usage:
  Local smoke test (fast TCP mode):
    PYTHONPATH=sdks/python python benchmarks/colab/ai2pc_linux_bench.py --smoke

  Google Colab Pro (ephemeral VM, zero leak):
    colab run --gpu T4 --timeout 180 benchmarks/colab/ai2pc_linux_bench.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


REPO_URL = "https://github.com/fy2ne/AI2PC.git"
RELEASE_TAG = "v1.0.0"
WORK_DIR = Path("/tmp/ai2pc_colab_eval")


def run_cmd(cmd: List[str], cwd: Optional[Path] = None, env: Optional[Dict[str, str]] = None) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def collect_hardware_info() -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
    }
    if Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text(errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                info["cpu_model"] = line.split(":", 1)[1].strip()
                break
    if Path("/proc/meminfo").exists():
        for line in Path("/proc/meminfo").read_text(errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                info["ram_gb"] = round(kb / (1024 * 1024), 2)
                break
    if shutil.which("nvidia-smi"):
        try:
            gpu = run_cmd(
                ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"]
            ).strip()
            info["gpu"] = gpu or "none"
        except Exception:
            info["gpu"] = "unavailable"
    else:
        info["gpu"] = "none"
    return info


def ensure_colab_prereqs() -> Dict[str, Any]:
    """Install PyPI ai2pc==1.0.0 + ensure Rust toolchain + clone v1.0.0 repo on Linux."""
    print("[1/5] Installing PyPI ai2pc==1.0.0 & pytest...", flush=True)
    run_cmd([sys.executable, "-m", "pip", "install", "--quiet", "--no-cache-dir", "ai2pc==1.0.0", "pytest"])

    cargo_bin = Path.home() / ".cargo" / "bin"
    if cargo_bin.exists():
        os.environ["PATH"] = f"{cargo_bin}{os.pathsep}{os.environ.get('PATH', '')}"

    if not shutil.which("cargo"):
        print("[2/5] Installing minimal Rust toolchain via rustup...", flush=True)
        run_cmd(
            [
                "bash",
                "-lc",
                "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal",
            ]
        )
        os.environ["PATH"] = f"{cargo_bin}{os.pathsep}{os.environ.get('PATH', '')}"

    rustc_ver = run_cmd(["rustc", "--version"]).strip()

    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    print(f"[3/5] Cloning {REPO_URL}@{RELEASE_TAG}...", flush=True)
    run_cmd(["git", "clone", "--depth", "1", "--branch", RELEASE_TAG, REPO_URL, str(WORK_DIR)])

    print("[4/5] Running Rust Linux tests + PyPI pytest contract tests...", flush=True)
    rust_test_out = run_cmd(
        ["cargo", "test", "-p", "ai2pc-core", "-p", "ai2pc-protocol", "--release"],
        cwd=WORK_DIR,
    )
    rust_passed = sum(int(m) for m in re.findall(r"test result: ok\. (\d+) passed;", rust_test_out))

    # Run pytest against PyPI-installed `ai2pc` (verify import comes from site-packages, not clone)
    import ai2pc  # type: ignore[import-not-found]

    ai2pc_loc = str(Path(ai2pc.__file__).resolve())
    py_env = dict(os.environ)
    py_env["PYTHONPATH"] = str(Path(ai2pc.__file__).resolve().parents[1])
    pytest_out = run_cmd([sys.executable, "-m", "pytest", str(WORK_DIR / "sdks" / "python"), "-q"], env=py_env)

    print("[5/5] Running 3/3 Rust bench_protocol releases on Linux...", flush=True)
    bench_runs = []
    for run_idx in range(3):
        out = run_cmd(
            ["cargo", "run", "--quiet", "--release", "-p", "ai2pc-protocol", "--example", "bench_protocol"],
            cwd=WORK_DIR,
        )
        bench_runs.append(_parse_rust_bench(out, run_idx + 1))

    return {
        "rustc_version": rustc_ver,
        "pypi_package_path_in_site_packages": "site-packages" in ai2pc_loc or "dist-packages" in ai2pc_loc,
        "rust_tests_passed": rust_passed,
        "pytest_summary": pytest_out.strip().splitlines()[-1] if pytest_out.strip() else "ok",
        "rust_bench_3_of_3": bench_runs,
    }


def _parse_rust_bench(text: str, run_index: int) -> Dict[str, Any]:
    parsed: Dict[str, Any] = {"run": run_index, "digest": hashlib.sha256(text.encode()).hexdigest()[:16]}
    for line in text.splitlines():
        if line.startswith("hierarchy"):
            m = re.search(r"mean=([\d.]+)us p50=([\d.]+)us p99=([\d.]+)us", line)
            if m:
                parsed["hierarchy_500_us"] = {"mean": float(m[1]), "p50": float(m[2]), "p99": float(m[3])}
        elif line.startswith("diff (300"):
            m = re.search(r"mean=([\d.]+)us p50=([\d.]+)us p99=([\d.]+)us", line)
            if m:
                parsed["diff_300_us"] = {"mean": float(m[1]), "p50": float(m[2]), "p99": float(m[3])}
        elif line.startswith("snapshot"):
            m = re.search(
                r"bin=(\d+)B json=(\d+)B \(([\d.]+)% smaller\) enc=([\d.]+)us\(p50 ([\d.]+)us\) dec=([\d.]+)us\(p50 ([\d.]+)us\)",
                line,
            )
            if m:
                parsed["snapshot_300"] = {
                    "bin_bytes": int(m[1]),
                    "json_bytes": int(m[2]),
                    "reduction_pct": float(m[3]),
                    "enc_p50_us": float(m[5]),
                    "dec_p50_us": float(m[7]),
                }
        elif line.startswith("diff (10"):
            m = re.search(
                r"bin=(\d+)B json=(\d+)B \(([\d.]+)% smaller\) enc=([\d.]+)us\(p50 ([\d.]+)us\) dec=([\d.]+)us\(p50 ([\d.]+)us\)",
                line,
            )
            if m:
                parsed["diff_10"] = {
                    "bin_bytes": int(m[1]),
                    "json_bytes": int(m[2]),
                    "reduction_pct": float(m[3]),
                    "enc_p50_us": float(m[5]),
                    "dec_p50_us": float(m[7]),
                }
    return parsed


def _send_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack("<I", len(payload)) + payload)


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _recv_frame(sock: socket.socket) -> Optional[bytes]:
    hdr = _recv_exact(sock, 4)
    if hdr is None:
        return None
    (size,) = struct.unpack("<I", hdr)
    return _recv_exact(sock, size)


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int((len(sorted_vals) - 1) * pct))
    return sorted_vals[idx]


def run_python_sdk_benchmark(stream_frames: int, stress_frames: int, use_uds: bool) -> Dict[str, Any]:
    from ai2pc import (
        Action,
        ActionResult,
        Ai2pcClient,
        CapabilityMode,
        DiffFrame,
        Handshake,
        HandshakeAck,
        InsertMutation,
        MoveBatchMutation,
        NodePatch,
        NodeType,
        RemoveMutation,
        ReparentMutation,
        SceneGraph,
        SceneNode,
        StateManager,
        UpdateMutation,
        Viewport,
        WireError,
        apply_diff,
        decode_message,
        encode_message,
    )
    from ai2pc.types import DIRTY_HOVERED, PROTOCOL_VERSION

    def make_snapshot(seq: int = 1, n_nodes: int = 300) -> SceneGraph:
        children: List[SceneNode] = []
        for i in range(1, n_nodes + 1):
            col = i % 8
            row = i // 8
            x = 20 + col * 230
            y = 40 + row * 36
            children.append(
                SceneNode(
                    id=i,
                    node_type=NodeType.INPUT_FIELD if i % 4 == 0 else NodeType.BUTTON,
                    bounds=[x, y, x + 200, y + 28],
                    label=f"Control {i}",
                    interactable=True,
                    color="slate",
                    color_hex="#1e293b",
                )
            )
        root = SceneNode(id=0, node_type=NodeType.CONTAINER, bounds=[0, 0, 1920, 1080], children=children)
        return SceneGraph(
            protocol=PROTOCOL_VERSION,
            seq=seq,
            timestamp_us=seq * 16_666,
            viewport=Viewport(1920, 1080, 1.0),
            active_window="BenchmarkApp",
            root=root,
        )

    snap = make_snapshot(seq=1, n_nodes=300)
    sample_diff = DiffFrame(
        seq=2,
        ack_seq=1,
        mutations=[
            MoveBatchMutation(dx=4, dy=0, ids=list(range(1, 10))),
            UpdateMutation(id=1, patch=NodePatch(dirty_mask=DIRTY_HOVERED, hovered=True)),
        ],
    )
    snap_bin = encode_message(snap, codec="binary")
    snap_json = encode_message(snap, codec="json")
    diff_bin = encode_message(sample_diff, codec="binary")
    diff_json = encode_message(sample_diff, codec="json")

    sock_path = Path(tempfile.gettempdir()) / f"ai2pc_bench_{os.getpid()}.sock"
    if sock_path.exists():
        sock_path.unlink()

    if use_uds and hasattr(socket, "AF_UNIX"):
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        transport_label = "POSIX Unix Domain Socket"
        client_kwargs: Dict[str, Any] = {"unix_path": str(sock_path)}
    else:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        transport_label = "TCP Loopback (127.0.0.1)"
        client_kwargs = {"host": "127.0.0.1", "port": port}
    srv.listen(8)

    expected_token = "bench-secret-token"
    stop_evt = threading.Event()

    def serve() -> None:
        while not stop_evt.is_set():
            srv.settimeout(0.2)
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(5.0)
                raw = _recv_frame(conn)
                if not raw:
                    conn.close()
                    continue
                hs = decode_message(raw)
                if not isinstance(hs, Handshake):
                    conn.close()
                    continue
                if hs.mode == CapabilityMode.ACT and hs.token != expected_token:
                    _send_frame(
                        conn,
                        encode_message(
                            HandshakeAck(
                                viewport=Viewport(1920, 1080, 1.0),
                                mode=CapabilityMode.OBSERVE,
                                codec="binary",
                                ok=False,
                                error="ERR_AUTH_REQUIRED: invalid token",
                            ),
                            codec="binary",
                        ),
                    )
                    conn.close()
                    continue

                mode = hs.mode
                _send_frame(
                    conn,
                    encode_message(
                        HandshakeAck(viewport=Viewport(1920, 1080, 1.0), mode=mode, codec="binary", ok=True),
                        codec="binary",
                    ),
                )
                _send_frame(conn, snap_bin)

                while True:
                    req_raw = _recv_frame(conn)
                    if req_raw is None:
                        break
                    msg = decode_message(req_raw)
                    if isinstance(msg, Action):
                        if msg.label == "START_STREAM":
                            _send_frame(
                                conn,
                                encode_message(
                                    ActionResult(ok=True, action=msg.action, target_id=msg.target_id, req_id=msg.req_id, simulated=True),
                                    codec="binary",
                                ),
                            )
                            for step in range(stream_frames):
                                df = DiffFrame(
                                    seq=2 + step,
                                    ack_seq=1 + step,
                                    mutations=[
                                        MoveBatchMutation(dx=1 if step % 2 == 0 else -1, dy=0, ids=list(range(1, 10))),
                                        UpdateMutation(id=1, patch=NodePatch(dirty_mask=DIRTY_HOVERED, hovered=(step % 2 == 0))),
                                    ],
                                )
                                _send_frame(conn, encode_message(df, codec="binary"))
                        elif mode == CapabilityMode.OBSERVE:
                            _send_frame(
                                conn,
                                encode_message(
                                    ActionResult(
                                        ok=False,
                                        action=msg.action,
                                        target_id=msg.target_id,
                                        req_id=msg.req_id,
                                        simulated=False,
                                        error="ERR_CAPABILITY_DENIED: OBSERVE mode is read-only",
                                    ),
                                    codec="binary",
                                ),
                            )
                        elif msg.expected_seq is not None and msg.expected_seq != 1:
                            _send_frame(
                                conn,
                                encode_message(
                                    ActionResult(
                                        ok=False,
                                        action=msg.action,
                                        target_id=msg.target_id,
                                        req_id=msg.req_id,
                                        simulated=True,
                                        error=f"ERR_STALE_SEQ: expected {msg.expected_seq} != 1",
                                    ),
                                    codec="binary",
                                ),
                            )
                        elif mode == CapabilityMode.PLAN:
                            _send_frame(
                                conn,
                                encode_message(
                                    ActionResult(
                                        ok=True,
                                        action=msg.action,
                                        target_id=msg.target_id,
                                        req_id=msg.req_id,
                                        simulated=True,
                                    ),
                                    codec="binary",
                                ),
                            )
            except (ConnectionResetError, BrokenPipeError, OSError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    try:
        # 1. Security + live streaming benchmark in OBSERVE mode
        with Ai2pcClient(mode=CapabilityMode.OBSERVE, codec="binary", **client_kwargs) as obs:
            g = obs.get_scene(timeout_s=5.0)
            assert g.seq == 1 and len(g.root.children) == 300

            r_obs = obs.click(1, expected_seq=1)
            assert not r_obs.ok and "CAPABILITY" in (r_obs.error or "")

        # 2. PLAN dry-run + stale seq guard
        with Ai2pcClient(mode=CapabilityMode.PLAN, codec="binary", **client_kwargs) as plan:
            pg = plan.get_scene(timeout_s=5.0)
            r_ok = plan.click(1, expected_seq=pg.seq)
            assert r_ok.ok and r_ok.simulated
            r_stale = plan.click(1, expected_seq=pg.seq + 500)
            assert not r_stale.ok and "STALE_SEQ" in (r_stale.error or "")

            # Trigger continuous binary stream
            trigger = plan._dispatch("CLICK", 0, label="START_STREAM")  # triggers N binary diff frames
            assert trigger.ok

            lat_us: List[float] = []
            t_start = time.perf_counter_ns()
            for idx in range(stream_frames):
                t0 = time.perf_counter_ns()
                msg = plan.next_message(timeout_s=5.0)
                t1 = time.perf_counter_ns()
                assert isinstance(msg, DiffFrame), f"Expected DiffFrame at step {idx}, got {type(msg)}"
                lat_us.append((t1 - t0) / 1000.0)
            total_s = (time.perf_counter_ns() - t_start) / 1e9
            assert plan.state.graph.seq == 1 + stream_frames

        # 3. Invalid ACT token rejection
        act_rejected = False
        try:
            with Ai2pcClient(mode=CapabilityMode.ACT, token="wrong", codec="binary", **client_kwargs):
                pass
        except PermissionError:
            act_rejected = True
        assert act_rejected

        # 4. Malformed frame rejection
        bad_rejected = False
        try:
            decode_message(b"VACT\x03\x08\x00\x00")
        except WireError:
            bad_rejected = True
        assert bad_rejected
    finally:
        stop_evt.set()
        srv.close()
        thread.join(timeout=2.0)
        if sock_path.exists():
            sock_path.unlink()

    lat_sorted = sorted(lat_us)

    # 5. Pure StateManager structural mutation stress test (Insert/Reparent/MoveBatch/Remove)
    mgr = StateManager()
    mgr.load_snapshot(make_snapshot(seq=1, n_nodes=50))
    t_stress0 = time.perf_counter_ns()
    for step in range(stress_frames):
        nid = 10_000 + step
        seq_next = 2 + step
        df = DiffFrame(
            seq=seq_next,
            ack_seq=seq_next - 1,
            mutations=[
                InsertMutation(
                    parent_id=0,
                    node=SceneNode(id=nid, node_type=NodeType.BUTTON, bounds=[10, 10, 110, 40], label="Tmp"),
                ),
                ReparentMutation(id=nid, new_parent_id=1, index=0),
                MoveBatchMutation(dx=2, dy=1, ids=[nid]),
                RemoveMutation(id=nid),
            ],
        )
        ok = apply_diff(mgr.graph, df)
        assert ok
    stress_s = (time.perf_counter_ns() - t_stress0) / 1e9
    assert len(mgr.graph.root.children) == 50

    return {
        "transport": transport_label,
        "security_checks": {
            "observe_click_rejected": True,
            "plan_simulated_click_ok": True,
            "stale_seq_rejected": True,
            "invalid_act_token_rejected": act_rejected,
            "legacy_vact_magic_rejected": bad_rejected,
        },
        "wire_sizes_300_nodes": {
            "snapshot_binary_bytes": len(snap_bin),
            "snapshot_json_bytes": len(snap_json),
            "snapshot_reduction_pct": round((1.0 - len(snap_bin) / len(snap_json)) * 100.0, 1),
            "diff_10_binary_bytes": len(diff_bin),
            "diff_10_json_bytes": len(diff_json),
            "diff_reduction_pct": round((1.0 - len(diff_bin) / len(diff_json)) * 100.0, 1),
        },
        "python_sdk_stream": {
            "frames": stream_frames,
            "elapsed_ms": round(total_s * 1000.0, 2),
            "frames_per_sec": round(stream_frames / max(total_s, 1e-9), 1),
            "p50_us": round(_percentile(lat_sorted, 0.50), 1),
            "p95_us": round(_percentile(lat_sorted, 0.95), 1),
            "p99_us": round(_percentile(lat_sorted, 0.99), 1),
        },
        "state_manager_stress": {
            "frames": stress_frames,
            "mutations_total": stress_frames * 4,
            "elapsed_ms": round(stress_s * 1000.0, 2),
            "frames_per_sec": round(stress_frames / max(stress_s, 1e-9), 1),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AI2PC Linux & Colab Benchmark Suite")
    parser.add_argument("--smoke", action="store_true", help="Fast local smoke test (no git clone or pip/cargo install)")
    args = parser.parse_args()

    result: Dict[str, Any] = {
        "mode": "smoke" if args.smoke else "colab_full_linux",
        "hardware": collect_hardware_info(),
    }

    if not args.smoke:
        result["colab_repo_and_rust"] = ensure_colab_prereqs()
        result["python_sdk_live_uds"] = run_python_sdk_benchmark(
            stream_frames=1000, stress_frames=10_000, use_uds=True
        )
    else:
        result["python_sdk_smoke_tcp"] = run_python_sdk_benchmark(
            stream_frames=200, stress_frames=2_000, use_uds=False
        )

    print("=== AI2PC_COLAB_BENCH_JSON_START ===")
    print(json.dumps(result, indent=2, sort_keys=True))
    print("=== AI2PC_COLAB_BENCH_JSON_END ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
