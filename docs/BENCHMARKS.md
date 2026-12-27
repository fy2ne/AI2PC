# AI2PC Benchmarks

Reproducible hardware measurements across two verified environments:

1. **Linux (`v1.0.0`, Google Colab Pro):** Reproducible `3/3` run profile on `Linux 6.6.159+` (`x86_64`), Intel Xeon @ 2.00 GHz (2 vCPU), 12.67 GiB RAM, Tesla T4 (15,360 MiB), `rustc 1.100.1`, Python 3.13.18, and published `ai2pc==1.0.0` from PyPI.
2. **Windows D3D11 Baseline (`Intel HD Graphics 4400`):** Direct3D 11 CS 5.0 GPU capture/perception measurements on low-power integrated graphics (`1920x1080`, Windows 10/11, release builds).

AI2PC was formerly named **VACT**. Windows D3D11 GPU timings were captured directly on HD 4400 hardware; the `AI2PC/3.0` (`b"A2PC"` v3) wire codec and cross-language SDK benchmarks below were verified directly on `v1.0.0`.

## How to Run

```powershell
# 1. Core geometry, diffing, and AI2PC/3.0 binary wire codec (CPU)
cargo run --release -p ai2pc-protocol --example bench_protocol

# 2. Native Direct3D 11 CS 5.0 3-pass perception pipeline + GPU timestamps (Windows, 1920x1080 x100)
cargo run --release -p ai2pcd -- bench

# 3. Full Linux + PyPI SDK streaming benchmark (local TCP smoke or Google Colab T4)
python benchmarks/colab/ai2pc_linux_bench.py --smoke
colab run --gpu T4 --timeout 240 benchmarks/colab/ai2pc_linux_bench.py
```

---

## Linux `v1.0.0` Benchmark Suite (`3/3` Reproducible Colab Runs)

Verified across **3 fresh `--release` process invocations** after installing `ai2pc==1.0.0` from PyPI (`48/48` Linux pure-Rust tests pass, `10/10` PyPI Python SDK contract subtests pass in `0.08 s`).

### Rust Protocol & Geometry (`bench_protocol`, Linux x86_64, 3/3 Runs)

| Stage | Workload | Binary / Output | Run 1–3 p50 Range | p99 Range |
|---|---|---|---|---|
| `ai2pc_core::build_hierarchy` | 500 bounding boxes (`O(N log N)` sweep) | 500-node DAG | **206.7 – 219.7 µs** | 269.7 – 382.5 µs |
| `StateTracker::process_frame` | 300 nodes, 10 changed | Minimal diff | **439.6 – 463.5 µs** | 556.1 – 970.5 µs |
| `wire::encode_ipc_binary` (`Snapshot`) | 300 nodes (`AI2PC/3.0` `b"A2PC"` v3) | **22,554 B** (**45.0%** < 40,998 B JSON) | **64.1 – 67.4 µs** | — |
| `wire::decode_ipc_binary` (`Snapshot`) | 300 nodes (`AI2PC/3.0` `b"A2PC"` v3) | **22,554 B** | **110.5 – 116.5 µs** | — |
| `wire::encode_ipc_binary` (`Diff`) | 10 mutations (`AI2PC/3.0` `b"A2PC"` v3) | **289 B** (**72.2%** < 1,038 B JSON) | **0.4 µs** (400 ns) | — |
| `wire::decode_ipc_binary` (`Diff`) | 10 mutations (`AI2PC/3.0` `b"A2PC"` v3) | **289 B** | **0.7 – 0.8 µs** | — |

*(Note: Uncompressed 1080p BGRA RGBA bitmap is `8,294,400 B` vs `289 B` binary diff — **99.997% bandwidth reduction**.)*

### Published PyPI Python SDK (`ai2pc==1.0.0`, POSIX Unix Domain Socket)

End-to-end streaming benchmark over `/tmp/*.sock` using pure-stdlib `Ai2pcClient` (`codec="binary"`):

| Benchmark | Workload | Observed Result |
|---|---|---|
| Live UDS `DiffFrame` streaming + hydration | 1,000 sequential binary frames (`300` nodes, `10` muts/frame) | **7,048.9 frames/sec** (`141.87 ms` total) · **127.4 µs p50** · `222.1 µs` p95 · `280.5 µs` p99 |
| `StateManager` structural mutation stress | 10,000 frames / **40,000** `Insert`+`Reparent`+`MoveBatch`+`Remove` ops | **17,436.1 frames/sec** (`573.52 ms`, `0` errors) |
| Live Linux capability & wire security assertions | `OBSERVE` denial, `PLAN` sim, stale `expected_seq`, invalid `ACT` token, legacy `VACT` header | **5 / 5** enforced |

*(PyPI wire sample for `MoveBatch(9 ids) + Update(hovered)` diff: `88 B` binary vs `175 B` JSON, **49.7% smaller**.)*

---

## Windows Direct3D 11 GPU Perception (`Intel HD Graphics 4400`)

3-pass HLSL Compute Shader 5.0 pipeline (`pass0_prep.hlsl` -> `pass1_edges.hlsl` -> `pass2_ccl.hlsl`) at **1920x1080** over 100 iterations (470 extracted `GpuBoxDesc` components):

| Metric | Value | Notes |
|---|---|---|
| Per-pass GPU timestamps (20-run avg) | **25.6 ms total** | `pass0` **3.81 ms** · `pass1` **2.56 ms** · `pass2` **19.24 ms** (down from 52.35 ms) |
| VRAM-resident SRV (`vram-srv`) | **24.4 ms p50** | 26.3 ms mean · 45.2 ms p99 |
| CPU-upload path (`cpu-upload`) | **7.82 ms p50** | 27.5 ms mean · 54.4 ms p99 (down from 114.8 ms p99) |
| Previous `wgpu` baseline (64x64 passthrough) | **36.45 ms** | Fell back to OpenGL on HD 4400; removed |

## Phase 1A Multi-Slot SLM Upgrade (`V3-GPU-04`, `3/3` Release Runs)

Apples-to-apples comparison at **1920x1080** (`100` iterations, `20`-run GPU timestamp avg, `470` boxes, canonical F1 digest `0x4bd8efd74cc42e4f` bit-exact match) on the same Windows laptop GPU (dual-GPU system with `NVIDIA T1200 Laptop GPU` / `Intel(R) UHD Graphics`, D3D11 default adapter):

| Metric (`3/3` runs) | Baseline `ff7280c` (1-slot) | Phase 1A (16-slot SLM + 64-bit `luma_sq`) | Change |
|---|---|---|---|
| `pass2` GPU avg | `3,779 – 4,036 µs` | **`2,659 – 2,975 µs`** | **-26% to -30% (1.36x–1.42x faster)** |
| `total_gpu` avg | `4,744 – 5,062 µs` | **`3,654 – 4,046 µs`** | **-20% to -23%** |
| `vram-srv` p50 | `5,358 – 5,419 µs` | **`4,201 – 4,360 µs`** | **-20% to -22%** |
| `vram-srv` p99 | `5,996 – 6,912 µs` | **`4,869 – 6,430 µs`** | **-7% to -19%** |
| `cpu-upload` mean | `6,942 – 7,201 µs` | **`5,773 – 6,211 µs`** | **-14% to -17%** |
| `cpu-upload` p99 | `13,302 – 14,554 µs` | **`10,933 – 11,382 µs`** | **-18% to -22%** |

*(Live `main.rs` also switched from CPU→GPU `upload_bgra` every frame to direct `DxgiCapture::capture_frame_vram` SRV binding. Z3 proof `H-005` in `.fy2/specs/ccl_slm_equiv.py` covers monoid equivalence, SLM bounds, 64-bit carry propagation, and Euclidean `div_u64_u32`.)*

## Next Optimization Target

- **Deterministic >1,024-slot eviction:** `cs_assign_slots` currently drops components past `max_slots = 1024` in GPU atomic scheduling order (observed on dense `640x360` `8x8` stress grid `F2`).
- **GPU-side swatch/color sampling:** Move color/memory swatch sampling onto GPU descriptors so static frames skip lazy CPU readback entirely.
- **Historical Intel HD Graphics 4400 re-bench:** Re-measure the 16-slot SLM shader on HD 4400 hardware when available to compare against the `19.24 ms` `pass2` baseline above.
