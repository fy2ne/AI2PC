<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.png" />
    <img src="assets/banner.png" alt="AI(pc) — AI2PC Protocol" width="460" />
  </picture>
</p>

<h3 align="center">The AI-to-PC Protocol</h3>

<p align="center">
  Universal cross-OS perception, <code>AI2PC/3.0</code> binary delta scene-graph streaming, and capability-gated desktop control for enterprise AI agents.
</p>

<p align="center">
  <a href="https://github.com/fy2ne/AI2PC/actions/workflows/ci.yml"><img src="https://github.com/fy2ne/AI2PC/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://crates.io/crates/ai2pc-protocol"><img src="https://img.shields.io/crates/v/ai2pc-protocol?label=crates.io%20ai2pc-protocol" alt="crates.io" /></a>
  <a href="https://www.npmjs.com/package/ai2pc"><img src="https://img.shields.io/npm/v/ai2pc?label=npm%20ai2pc" alt="npm" /></a>
  <a href="https://pypi.org/project/ai2pc/"><img src="https://img.shields.io/pypi/v/ai2pc?label=PyPI%20ai2pc" alt="PyPI" /></a>
  <a href="docs/PROTOCOL.md"><img src="https://img.shields.io/badge/Protocol-AI2PC%2F3.0-111111" alt="Protocol AI2PC/3.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License Apache-2.0" /></a>
</p>

> **Formerly VACT:** AI2PC was originally built as VACT (Vector Agent Context Transport). Release `v1.0.0` renames the repository, Rust crates (`ai2pc-core`, `ai2pc-protocol`, `ai2pcd`), and SDKs (`ai2pc` on npm and PyPI) to **AI2PC** under Apache-2.0, activating the hardened `AI2PC/3.0` (`b"A2PC"` v3) binary protocol.

---

## Why AI2PC

Desktop agents usually fail along one of two axes:

| Approach | How It Sees the Screen | Structural Bottleneck |
|---|---|---|
| **Screenshot + VLM Loops** | Uploads compressed 1080p/4K bitmaps every turn | Seconds per turn, heavy vision-token burn on static pixels, blind coordinate guessing |
| **OS Accessibility Scrapers** | Reads UIAutomation / AX / AT-SPI2 trees | Blind inside `<video>`, WebGL/3D viewports, Electron canvases, Flutter, games, and remote desktops |
| **`AI2PC` (`AI2PC/3.0` + `ai2pcd`)** | **GPU-accelerated screen perception + dirty-region OCR + binary delta diffs** | **Sub-millisecond diffing (`289 B` binary), generational node IDs, closed-loop `ActionVerified`, capability-gated control** |

AI2PC gives companies and cross-OS AI agents (Windows, macOS, Linux) a single local-first protocol for live screen perception and verified input execution. The pure-Rust `ai2pc-core`/`ai2pc-protocol` crates and the `ai2pc` Python and TypeScript SDKs run across Windows, macOS, and Linux today; `ai2pcd` ships the native Windows GPU capture/OCR/control daemon in `v1.0.0`, extracting bounding boxes, visual states (`focused`, `hovered`, `pressed`, `animating`, `velocity`, `motion`, blinking carets, 64-bit `dHash`), FIDES taint labels, and OCR text into a compact differential scene graph streamed over local IPC. Cross-platform native backends (Linux X11/Wayland/AT-SPI2 and macOS ScreenCaptureKit/Metal/AXUIElement) are tracked for the `ai2pc-pal` phase.

---

## Benchmarks

### 1. Linux `v1.0.0` Protocol & Live Python SDK (`3/3` Reproducible Colab Runs)

Measured across **3 fresh `--release` runs** on Google Colab (`Linux 6.6.159+ x86_64`, Intel Xeon @ 2.00 GHz, 2 vCPU, 12.67 GiB RAM, `rustc 1.100.1`, Python 3.13.18, installed `ai2pc==1.0.0` straight from PyPI):

| Benchmark | Workload | Binary Size / Throughput | Observed p50 | Observed p99 |
|---|---|---|---|---|
| `ai2pc_core::build_hierarchy` | 500 bounding boxes (`O(N log N)` sweep) | 500-node DAG | **206.7 – 219.7 µs** | 269.7 – 382.5 µs |
| `StateTracker::process_frame` | 300 nodes, 10 changed | Minimal delta | **439.6 – 463.5 µs** | 556.1 – 970.5 µs |
| `wire::encode_ipc_binary` (`Snapshot`) | 300 nodes (`b"A2PC"` v3) | **22,554 B** (**45.0%** < JSON) | **64.1 – 67.4 µs** | — |
| `wire::decode_ipc_binary` (`Snapshot`) | 300 nodes (`b"A2PC"` v3) | **22,554 B** | **110.5 – 116.5 µs** | — |
| `wire::encode_ipc_binary` (`Diff`) | 10 mutations (`b"A2PC"` v3) | **289 B** (**72.2%** < JSON) | **0.4 µs** (400 ns) | — |
| `wire::decode_ipc_binary` (`Diff`) | 10 mutations (`b"A2PC"` v3) | **289 B** | **0.7 – 0.8 µs** | — |
| **PyPI `ai2pc` live UDS stream** | 1,000 frames (`300` nodes, `10` muts/frame) | **7,048.9 frames/sec** (`141.87 ms`) | **127.4 µs** | **280.5 µs** |
| **PyPI `ai2pc` `StateManager` stress** | 10,000 frames / **40,000** structural muts | **17,436.1 frames/sec** (`573.52 ms`, `0` err) | — | — |

*(Compared to an uncompressed 1080p BGRA frame of `8,294,400 B`, a `289 B` binary diff reduces wire bandwidth by **99.997%**.)*

### 2. GPU Perception Pipeline (Windows Baseline)

Measured at **1920x1080** (100 iterations, 470 extracted `GpuBoxDesc` components; see [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for exact hardware details):

| Stage / Path | Observed Result | Breakdown / Notes |
|---|---|---|
| 3-pass GPU compute (`cpu-upload` / `vram-srv`) | **7.82 ms p50** (cpu-upload) / **24.4 ms p50** (vram-srv) | 25.6 ms avg GPU timestamps (`pass0` **3.81 ms** · `pass1` **2.56 ms** · `pass2` **19.24 ms**) |
| Previous cross-backend fallback (64x64) | 36.45 ms | Replaced by native GPU compute pipeline |

Reproduce anytime via [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) or [`benchmarks/colab/ai2pc_linux_bench.py`](benchmarks/colab/ai2pc_linux_bench.py):

```powershell
cargo run --release -p ai2pc-protocol --example bench_protocol
cargo run --release -p ai2pcd -- bench
python benchmarks/colab/ai2pc_linux_bench.py --smoke
```

---

## Architecture

```text
OS Desktop Compositor
  |  GPU Frame Capture (Windows DXGI today; Linux/macOS PAL next)
  v
ai2pcd (Native Rust Daemon)
  |- Pass 0 (pass0_prep.hlsl)    2x downscale, luma/chroma, temporal delta, Reinhard HDR tone-map
  |- Pass 1 (pass1_edges.hlsl)   16x16 LDS Sobel, Lab color gradient, motion, saturation halo
  |- Pass 2 (pass2_ccl.hlsl)     Tile-local CCL -> global union-find -> slot reduction -> 64B GpuBoxDesc
  |- ai2pc-core                  O(N log N) sweep-line hierarchy, CaretTracker, visual state inference
  |- Local OCR                   Single-pass OCR (skipped when geometry signature is unchanged)
  |- ai2pc-protocol (AI2PC/3.0)  Generational IDs, Insert->Reparent->Remove diffs, binary codec (b"A2PC" v3)
  |- Local IPC                   Owner-only Named Pipe (\\.\pipe\AI2PC) + TCP 127.0.0.1:4242
  `- I/O Bus + Safety            Capability modes, atomic seq/dHash check, micro-step F12 kill-switch
```

---

## Installation & Quick Start

### Install Published SDKs

| Platform / Package | Install Command | Platforms |
|---|---|---|
| **Python SDK** | `pip install ai2pc` | Linux, macOS, Windows (zero runtime deps; UDS / TCP / `ctypes` Named Pipe) |
| **TypeScript / Node SDK** | `npm install ai2pc` | Linux, macOS, Windows |
| **Rust Core & Protocol** | `cargo add ai2pc-protocol ai2pc-core` | Linux, macOS, Windows (pure Rust, zero Win32 deps) |

### 1. Start the Perception Daemon (Windows 10/11, Rust 1.80+)

```powershell
# Run full workspace test suite
cargo test --workspace

# Start in default read-only OBSERVE mode (adds live F3 wireframe overlay with --overlay)
cargo run --release -p ai2pcd -- start --overlay

# Start with ACT capability unlocked (prints CSPRNG 256-bit bearer token if --token is omitted)
cargo run --release -p ai2pcd -- start --overlay --allow-control

# Verify running daemon + DXGI surface
npm.cmd run doctor --prefix apps/agent-runner
```

### 2. Python (`ai2pc`)

```python
from ai2pc import Ai2pcClient, CapabilityMode

# Default OBSERVE mode (read-only)
with Ai2pcClient(mode=CapabilityMode.OBSERVE, codec="binary") as client:
    scene = client.get_scene(timeout_s=5.0)
    print(f"seq={scene.seq} window={scene.active_window} nodes={len(scene.root.children)}")

# Dry-run PLAN mode (validates expected_seq/expected_dhash without OS input)
with Ai2pcClient(mode=CapabilityMode.PLAN, codec="binary") as plan:
    s = plan.get_scene(timeout_s=5.0)
    print(plan.click(1, expected_seq=s.seq))  # -> ActionResult(ok=True, simulated=True, ...)
```

Async usage is provided via `AsyncAi2pcClient`.

### 3. TypeScript (`ai2pc`)

```ts
import { Ai2pcClient } from 'ai2pc';

const client = new Ai2pcClient({
  mode: 'OBSERVE', // 'OBSERVE' | 'PLAN' | 'ASSIST' | 'ACT' (+ token)
  codec: 'binary',
});

await client.connect();
const graph = await client.waitForHydration();
console.log(graph.seq, graph.active_window, graph.root.children.length);
client.close();
```

### 4. Rust (`ai2pc-protocol`)

```rust
use ai2pc_protocol::ipc::{CapabilityMode, IpcMessage};
use ai2pc_protocol::wire::{decode_ipc_binary, encode_ipc_binary};
use ai2pc_protocol::PROTOCOL_VERSION;

let hello = IpcMessage::Handshake {
    protocol: PROTOCOL_VERSION.to_string(),
    capabilities: vec!["DIFF_STREAM".to_string()],
    mode: CapabilityMode::Observe,
    token: None,
    codec: Some("binary".to_string()),
};

let frame = encode_ipc_binary(&hello)?;
let decoded = decode_ipc_binary(&frame)?;
assert_eq!(hello, decoded);
```

---

## Capability Modes & Safety Controls

Every session binds an **immutable** capability mode at `Handshake`. `ai2pcd` sends zero scene frames prior to `HandshakeAck` and rejects any second `Handshake` (`ERR_ESCALATION_DENIED`).

| Mode | Default | Requirements | Behavior |
|---|---|---|---|
| `OBSERVE` | Yes | Owner IPC ACL | Read-only perception stream. Rejects `Action` and `Learn` (`ERR_CAPABILITY_DENIED`). |
| `PLAN` | No | Owner IPC ACL | Dry-run mode. Validates `expected_seq`/`expected_dhash` and returns `ActionResult { simulated: true }` with zero OS input. |
| `ASSIST` | No | Constant-time bearer `--token` | Authenticated control on safe targets; gates `Learn` behind `memory.write`. |
| `ACT` | No | `--allow-control` + bearer `--token` | Full autonomous input (`CLICK`, `TYPE`, `SCROLL`, `KEY`, `FOCUS`, `LEARN`) with pre-commit `seq`/`dHash` re-check and `ActionVerified`. |

- **Emergency Kill-Switch:** Press `F12` at any time to halt synthetic input mid-glide/mid-keystroke and release held modifiers (`VK_F12` synthetic injection is blocklisted). Press physical `Ctrl+F12` to re-arm.
- **Capture Exclusion:** The HUD overlay sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so debug visuals never leak back into DXGI detection.
- **Threat Model & Taint:** See [`docs/SECURITY.md`](docs/SECURITY.md) for FIDES taint provenance (`integrity`, `confidentiality`), owner-only pipe DACLs, and constant-time token verification.

---

## Formal Verification (`Z3` + `3/3` Cross-Language Parity)

Protocol invariants and parser bounds are backed by executable specs in [`.fy2/specs`](.fy2/specs):

| Spec | Target Property | Verification Method |
|---|---|---|
| [`cap_auth_bmc.py`](.fy2/specs/cap_auth_bmc.py) | No unauthorized OS injection, zero mid-session escalation, zero pre-handshake scene egress, micro-step `F12` halt | Z3 BMC (`k=0..8`, `unsat`, 3/3 runs) |
| [`state_concurrency.py`](.fy2/specs/state_concurrency.py) | Zero generational ID collisions, slot-0 root isolation, `Insert -> Reparent -> Remove` order, pre-commit `expected_seq`/`expected_dhash` | Z3 BitVec allocator + interleaving (`unsat`, 3/3 runs) |
| [`wire_bounds.py`](.fy2/specs/wire_bounds.py) | `10 MiB` frame cap, `16,384` max nodes, `128` max tree depth, `32 MiB` decoded-byte cap | Z3 bounds model (`unsat`, 3/3 runs) |
| [`wire_parity.py`](.fy2/specs/wire_parity.py) | Byte-exact `b"A2PC"` v3 roundtrip across Rust ↔ TypeScript ↔ Python on all 8 golden fixtures | `3/3` cross-language replay (`benchmarks/fixtures/`) |

---

## Workspace Layout

- [`crates/ai2pc-core`](crates/ai2pc-core): Cross-platform 64-byte `GpuBoxDesc`, `VisualFlags`, `CaretTracker`, `infer_visual_states`, `O(N log N)` `build_hierarchy`, 64-bit `dHash`, color analysis.
- [`crates/ai2pc-protocol`](crates/ai2pc-protocol): Cross-platform `AI2PC/3.0` scene graph, generational `StateTracker`, FIDES `Taint`, hardened binary codec (`b"A2PC"` v3), IPC types.
- [`crates/ai2pcd`](crates/ai2pcd): Native daemon (`v1.0.0` ships Windows DXGI/GDI capture, GPU compute shaders, WinRT OCR, owner-only Named Pipe + loopback TCP IPC, SQLite spatial memory, HUD overlay, `F12` kill-switch).
- [`sdks/typescript`](sdks/typescript): Published `ai2pc` npm package (`Ai2pcClient`, `StateManager`, canonical binary + JSON codecs).
- [`sdks/python`](sdks/python): Published `ai2pc` PyPI package (pure-stdlib TCP/UDS/Named Pipe, sync + async clients, canonical binary + JSON codecs).
- [`apps/agent-runner`](apps/agent-runner): Standalone autonomous agent runner and `doctor` diagnostics CLI.
- [`benchmarks/fixtures`](benchmarks/fixtures) & [`benchmarks/colab`](benchmarks/colab): Cross-language golden wire fixtures and reproducible Linux/Colab benchmark suite.
- [`.fy2/specs`](.fy2/specs): Z3 SMT formal specs and cross-language wire parity verifiers.

## Documentation

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — Formal `AI2PC/3.0` binary/JSON specification, limits, generational IDs, and FIDES taint rules.
- [`docs/SECURITY.md`](docs/SECURITY.md) — Capability modes, IPC ACLs, bearer tokens, anti-TOCTOU verification, and kill-switch semantics.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — Hardware & Google Colab Linux benchmark methodology and full observed tables.
- [`CHANGELOG.md`](CHANGELOG.md) — Release notes covering the VACT → AI2PC `v1.0.0` upgrade.

## License

Apache License 2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Maintained by [fy2ne](https://github.com/fy2ne/AI2PC).
