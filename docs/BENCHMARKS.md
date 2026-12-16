# AI2PC Benchmarks

Reproducible hardware measurements recorded on a low-power baseline machine (**Intel(R) HD Graphics 4400**, DX11.1, Windows 10/11, release builds).

AI2PC was formerly named **VACT**. The GPU, hierarchy, and diffing figures below are direct measurements from that baseline hardware run; codec payload sizes were captured on the pre-v3 (`b"VACT"` v2) wire format and will be updated when `AI2PC/3.0` (`b"A2PC"` v3) is re-profiled on hardware.

## How to Run

```powershell
# 1. Protocol, hierarchy, diffing, and binary wire codec (CPU)
cargo run --release -p ai2pc-protocol --example bench_protocol

# 2. Native Direct3D 11 CS 5.0 3-pass perception pipeline + GPU timestamps (1920x1080 x100)
cargo run --release -p ai2pcd -- bench
```

## Measured Results (Intel HD Graphics 4400)

### GPU Perception Pipeline (`ai2pcd bench`)

3-pass HLSL Compute Shader 5.0 pipeline (`pass0_prep.hlsl` -> `pass1_edges.hlsl` -> `pass2_ccl.hlsl`) at **1920x1080** over 100 iterations (470 extracted `GpuBoxDesc` components):

| Metric | Value | Notes |
|---|---|---|
| Per-pass GPU timestamps (20-run avg) | **25.6 ms total** | `pass0` **3.81 ms** · `pass1` **2.56 ms** · `pass2` **19.24 ms** (down from 52.35 ms) |
| VRAM-resident SRV (`vram-srv`) | **24.4 ms p50** | 26.3 ms mean · 45.2 ms p99 |
| CPU-upload path (`cpu-upload`) | **7.82 ms p50** | 27.5 ms mean · 54.4 ms p99 (down from 114.8 ms p99) |
| Previous `wgpu` baseline (64x64 passthrough) | **36.45 ms** | Fell back to OpenGL on HD 4400; removed |

### Core Geometry & Binary Wire Codec (`bench_protocol`)

| Stage | Workload | Mean | p50 | p99 |
|---|---|---|---|---|
| `ai2pc_core::build_hierarchy` | 500 boxes (`O(N log N)` sweep) | **304.0 µs** | **283.2 µs** | **743.7 µs** |
| `StateTracker::process_frame` | 300 nodes, 10 changed | **2.32 ms** | **1.63 ms** | **12.97 ms** (down from 25.2 ms p50, **15.4x faster**) |
| `wire::encode_ipc_binary` (Snapshot, v2 baseline) | 300 nodes | **81.1 µs** | **74.1 µs** | n/a |
| `wire::decode_ipc_binary` (Snapshot, v2 baseline) | 300 nodes | **132.8 µs** | **121.8 µs** | n/a |
| `wire::encode_ipc_binary` (Diff, v2 baseline) | 10 mutations | **0.5 µs** | **0.5 µs** | n/a |
| `wire::decode_ipc_binary` (Diff, v2 baseline) | 10 mutations | **1.7 µs** | **1.5 µs** | n/a |

### Wire Payload Sizes (Binary v2 Baseline vs JSON)

| Frame Type | JSON | Binary (`v2` baseline) | Reduction |
|---|---|---|---|
| Full Snapshot (300 nodes) | 40,997 B | **22,553 B** | **45.0% smaller** |
| Incremental Diff (10 mutations) | 1,038 B | **288 B** | **72.3% smaller** |
| Uncompressed 1080p BGRA frame | 8,294,400 B | n/a | **99.996% smaller** (vs 288 B diff) |

## Next Optimization Target

- **GPU Pass 2 (19.24 ms on Intel HD 4400):** `pass0 + pass1` run in **6.37 ms** total. Replacing the remaining per-pixel `cs_reduce_boxes` `InterlockedAdd` calls with full threadgroup parallel reduction in shared local memory is the target to bring total GPU frame time below 16.6 ms on older integrated graphics.
