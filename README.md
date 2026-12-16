# AI2PC

**Native Direct3D 11 GPU screen perception, `AI2PC/3.0` binary delta scene graph protocol, and capability-gated desktop control for AI agents.**

> **Project rename:** AI2PC was formerly named **VACT** (Vector Agent Context Transport). Release `v1.0.0` renames the workspace, daemon (`ai2pcd`), crates (`ai2pc-core`, `ai2pc-protocol`), and SDK packages (`ai2pc`) to **AI2PC** under the Apache-2.0 license and upgrades the wire protocol to `AI2PC/3.0`.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80+-orange.svg)](https://www.rust-lang.org)
[![Direct3D 11 CS 5.0](https://img.shields.io/badge/Direct3D-11_CS_5.0_/_DXGI-0078D7)](https://learn.microsoft.com/en-us/windows/win32/direct3d11/direct3d-11-graphics)
[![Protocol AI2PC/3.0](https://img.shields.io/badge/Protocol-AI2PC%2F3.0-111111)](docs/PROTOCOL.md)

## Why AI2PC

Desktop agents hit two common bottlenecks:

- **Screenshot + VLM loops** upload full 1080p/4K bitmaps every turn, burn vision tokens on unchanged UI, and guess pixel coordinates at low frame rates.
- **OS Accessibility APIs** (UIAutomation, MSAA, DOM) break on custom-drawn surfaces such as WebGL, Electron canvases, Flutter, games, 3D viewports, and remote desktops.

`ai2pcd` reads the composited Windows display directly on the GPU with native Direct3D 11 Compute Shaders (Shader Model 5.0) on the same `ID3D11Device` that owns DXGI Output Duplication. It extracts bounding boxes, visual states (focus, hover, press, motion, blinking carets, 64-bit `dHash`), FIDES taint labels, and WinRT OCR text into a differential Scene Graph DAG streamed over local IPC.

## Architecture

```text
Windows DWM Compositor
  |  IDXGIOutputDuplication (ID3D11Device)
  v
ai2pcd (Windows Rust Daemon)
  |- Pass 0 (pass0_prep.hlsl)    2x downscale, luma/chroma, temporal delta, Reinhard HDR tone-map
  |- Pass 1 (pass1_edges.hlsl)   16x16 LDS Sobel, Lab color gradient, motion, saturation halo
  |- Pass 2 (pass2_ccl.hlsl)     Tile-local CCL -> global union-find -> slot reduction -> 64B GpuBoxDesc
  |- ai2pc-core                  O(N log N) sweep-line hierarchy, CaretTracker, visual state inference
  |- WinRT OCR                   Single-pass OCR (skipped when geometry signature is unchanged)
  |- ai2pc-protocol (AI2PC/3.0)  Generational IDs, multi-cue diffing, binary codec (b"A2PC" v3)
  |- Local IPC                   Owner-only Named Pipe (\\.\pipe\AI2PC) + TCP 127.0.0.1:4242
  `- I/O Bus + Safety            Capability gate, atomic seq/dHash check, micro-step F12 kill-switch
```

All compute shaders target `cs_5_0` via `D3DCompile`, running on DX11-class hardware (including Intel HD 4400 integrated graphics) without Vulkan or DX12.

## Capability Modes

Every client negotiates an immutable capability mode during `Handshake`. The daemon sends zero scene frames prior to `HandshakeAck` and rejects any second `Handshake` (`ERR_ESCALATION_DENIED`).

| Mode | Default | Requirements | Behavior |
|---|---|---|---|
| `OBSERVE` | Yes | None | Read-only `Snapshot`/`Diff`/`Heartbeat` stream. Rejects `Action` and `Learn` (`ERR_CAPABILITY_DENIED`). |
| `PLAN` | No | None | Dry-run mode. Validates `expected_seq`/`expected_dhash` and returns `ActionResult { simulated: true }` without OS input. |
| `ASSIST` | No | Bearer token (`--token` or generated `session.token`) | Authenticated control on safe targets; gates `LEARN` behind `memory.write`. |
| `ACT` | No | `--allow-control` flag + bearer token | Full OS input dispatch (`CLICK`, `TYPE`, `SCROLL`, `KEY`, `FOCUS`, `LEARN`). |

See [`docs/SECURITY.md`](docs/SECURITY.md) for the full threat model, FIDES taint rules, and hardware kill-switch guarantees.

## Quick Start

### 1. Run the Daemon (Windows 10/11, Rust 1.80+)

```powershell
# Run workspace tests
cargo test --workspace

# Build release daemon
cargo build --release -p ai2pcd

# Start in read-only OBSERVE mode (default; optional --overlay for live HUD)
cargo run --release -p ai2pcd -- start --overlay

# Start with ACT capability enabled (prints/writes 256-bit CSPRNG token if --token omitted)
cargo run --release -p ai2pcd -- start --allow-control

# Check running daemon status and handshake RTT
cargo run --release -p ai2pcd -- status

# Single-frame capture
cargo run --release -p ai2pcd -- once
```

### 2. Rust (`ai2pc-core`, `ai2pc-protocol`)

Both crates compile and test on Linux, macOS, and Windows:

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

### 3. TypeScript SDK (`ai2pc`)

```ts
import { Ai2pcClient } from 'ai2pc';

const client = new Ai2pcClient({
  mode: 'OBSERVE', // default; pass 'PLAN', 'ASSIST', or 'ACT' (+ token) when needed
  codec: 'binary',
});

await client.connect();
const graph = await client.waitForHydration();
console.log(graph.seq, graph.active_window, graph.root.children.length);
client.close();
```

### 4. Python SDK (`ai2pc`)

Cross-platform standard-library transports (Windows Named Pipe, TCP loopback, Unix Domain Socket) with zero mandatory third-party runtime dependencies:

```python
from ai2pc import Ai2pcClient, CapabilityMode

with Ai2pcClient(mode=CapabilityMode.OBSERVE) as client:
    graph = client.get_scene()
    print(graph.seq, graph.active_window, len(graph.root.children))
```

Async clients are exposed as `AsyncAi2pcClient`.

## Benchmarks

Measured on **Intel(R) HD Graphics 4400** (1920x1080, Windows, release builds). Full methodology and baseline notes live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

| Benchmark | Command | Observed Result |
|---|---|---|
| D3D11 3-pass GPU pipeline (1080p, 470 boxes) | `cargo run --release -p ai2pcd -- bench` | **7.82 ms p50** cpu-upload / **25.6 ms** avg GPU (`pass0` 3.81 ms, `pass1` 2.56 ms, `pass2` 19.24 ms) |
| Sweep-line hierarchy (500 boxes) | `cargo run --release -p ai2pc-protocol --example bench_protocol` | **283.2 µs p50** (304.0 µs mean) |
| `StateTracker` diff (300 nodes, 10 changed) | `bench_protocol` | **1.63 ms p50** (2.32 ms mean) |
| Binary Snapshot (300 nodes, v2 baseline) | `bench_protocol` | **22,553 B** (45.0% smaller than JSON), **74.1 µs** p50 encode |
| Binary Diff (10 mutations, v2 baseline) | `bench_protocol` | **288 B** (72.3% smaller than JSON), **0.5 µs** p50 encode |

## Workspace Layout

- [`crates/ai2pc-core`](crates/ai2pc-core): Cross-platform 64-byte `GpuBoxDesc`, `VisualFlags`, `CaretTracker`, `infer_visual_states`, `O(N log N)` `build_hierarchy`, 64-bit `dHash`, and color classification.
- [`crates/ai2pc-protocol`](crates/ai2pc-protocol): Cross-platform `AI2PC/3.0` scene graph, generational `StateTracker`, FIDES `Taint`, hardened binary wire codec (`b"A2PC"` v3), and IPC message types.
- [`crates/ai2pcd`](crates/ai2pcd): Windows daemon with DXGI capture (GDI fallback), D3D11 CS 5.0 compute pipeline, WinRT OCR, owner-only Named Pipe + loopback TCP IPC, SQLite spatial memory, transparent debug overlay (`WDA_EXCLUDEFROMCAPTURE`), I/O bus, and `F12` kill-switch.
- [`sdks/typescript`](sdks/typescript): `ai2pc` TypeScript/Node.js SDK with full `AI2PC/3.0` binary and JSON codecs.
- [`sdks/python`](sdks/python): `ai2pc` Python SDK with sync and async clients and full `AI2PC/3.0` binary and JSON codecs.
- [`apps/agent-runner`](apps/agent-runner): Standalone autonomous agent runner targeting `ai2pc` and `ai2pcd`.
- [`benchmarks/fixtures`](benchmarks/fixtures): Deterministic binary and JSON golden fixtures for cross-language wire parity tests.

## Documentation

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md): Formal `AI2PC/3.0` wire specification, bounds, generational IDs, and FIDES taint rules.
- [`docs/SECURITY.md`](docs/SECURITY.md): Capability tiers, IPC ACLs, bearer tokens, anti-TOCTOU verification, and `F12` kill-switch.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md): Reproducible hardware benchmark commands and measured numbers.
- [`CHANGELOG.md`](CHANGELOG.md): Release history including the VACT to AI2PC `v1.0.0` upgrade.

## Safety Controls

- **Emergency Kill-Switch:** Press `F12` at any time to freeze synthetic mouse and keyboard dispatch and release held modifiers. Synthetic `VK_F12` injection is blocklisted inside the I/O bus.
- **Re-Arm:** Press physical `Ctrl+F12`.
- **Capture Exclusion:** The debug overlay sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so HUD overlays never feed back into DXGI detection.

## License

Apache License 2.0. See [`LICENSE`](LICENSE). Maintained by [fy2ne](https://github.com/fy2ne/AI2PC).
