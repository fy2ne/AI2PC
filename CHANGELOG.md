# Changelog

All notable changes to AI2PC are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and AI2PC follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-15

AI2PC was formerly named **VACT** (Vector Agent Context Transport). Release `v1.0.0` renames the project, crates, binaries, and SDK packages to **AI2PC** under the Apache-2.0 license (`https://github.com/fy2ne/AI2PC`) and ships the `AI2PC/3.0` wire protocol and security kernel.

### Changed

- **Project and package rename (VACT to AI2PC):**
  - Rust workspace crates renamed to `ai2pc-core`, `ai2pc-protocol`, and `ai2pcd` (binary `ai2pcd`, launcher `ai2pc.cmd`).
  - TypeScript SDK renamed to `ai2pc` (`sdks/typescript`) and Python SDK renamed to `ai2pc` (`sdks/python`).
  - Autonomous runner (`apps/agent-runner`) updated to target `ai2pc`, `ai2pcd`, and `AI2PC/3.0`.
- **Default wire transport (`AI2PC/3.0`):**
  - Activated the binary `b"A2PC"` v3 wire codec as the default daemon IPC transport, with `"json"` opt-in via handshake negotiation.
  - Aligned `MAX_FRAME_BYTES` to `10 MiB` (`10 * 1024 * 1024`) across Rust, TypeScript, and Python.

### Added

- **Capability modes and authentication (`ai2pcd`, `AI2PC/3.0`):**
  - Added four session capability modes negotiated at `Handshake`: `Observe` (default, read-only), `Plan` (dry-run validation returning `ActionResult { simulated: true }`), `Assist` (authenticated gated control), and `Act` (requires `--allow-control` and bearer token).
  - Added `--allow-control` and `--token` CLI options (with CSPRNG bearer token generation and constant-time comparison).
  - Added deterministic FIDES taint metadata (`Taint { integrity, confidentiality }`) on `SceneNode`.
  - Wired `expected_seq`, `expected_dhash`, `humanize`, and `verify_ms` through daemon action dispatch, emitting `ActionVerified` after `verify_ms`.
- **Cross-language SDK parity:**
  - Implemented strict `AI2PC/3.0` (`b"A2PC"` v3) binary and JSON codecs across Rust, TypeScript, and Python verified against deterministic golden fixtures in `benchmarks/fixtures/`.
  - Rewrote the Python SDK (`sdks/python`) with cross-platform standard-library transports (TCP loopback, Unix domain sockets, and Windows named pipes), full `apply_diff` scene hydration, and sync/async clients.
- **CI and release automation:**
  - Added `.github/workflows/ci.yml` covering Linux, macOS, and Windows pure-Rust builds, Windows full daemon builds, TypeScript/Python SDK contract tests, and a tracked-file privacy and leak guard.
  - Added `.github/workflows/release.yml` for Windows `ai2pcd.exe` GitHub Releases with SHA-256 checksums plus optional crates.io, npm, and PyPI publishing.

### Fixed

- **Pre-handshake snapshot leak:** Daemon sends zero snapshots or diffs until a client completes a valid `Handshake`. Second `Handshake` frames are rejected to prevent mid-session privilege escalation.
- **Generational scene graph concurrency (`ai2pc-protocol/src/diff.rs`):**
  - `StateTracker::reset()` retires all live and tombstoned IDs to stop slot leaks.
  - Switched free-slot reuse to a FIFO `VecDeque<u32>` and bounded `next_slot < 0x0100_0000` so generational IDs cannot alias virtual root slot `0`.
  - Verified generation matching in `retire_id` and gated tombstone revival on `dhash` Hamming distance (`<= 12`).
  - Emitted `Mutation::Reparent` before `Mutation::Remove` in `compute_diff`, validated `diff.ack_seq == graph.seq` in `apply_diff`, and preserved `active_window` and `viewport` metadata on empty window-switch diffs.
- **Binary codec hardening (`ai2pc-protocol/src/wire.rs`):**
  - Enforced canonical limits (`MAX_FRAME_BYTES = 10 MiB`, `MAX_NODES = 16_384`, `MAX_TREE_DEPTH = 128`, `MAX_STRING_POOL = 16_384`, `MAX_DECODED_BYTES = 32 MiB`, `MAX_MUTATIONS = 65_536`, `MAX_CAPABILITIES = 256`).
  - Replaced recursive tree traversal with iterative traversal to prevent stack overflows.
  - Rejected trailing bytes, non-zero reserved bytes, unknown flag or mask bits, non-canonical booleans, invalid root parent indices, and non-finite or non-positive `scale_factor`.
- **I/O bus and kill-switch hardening (`ai2pcd/src/io_bus.rs`):**
  - Re-checked `expected_seq` and `expected_dhash` atomically immediately before synthetic mouse-down or key-down.
  - Checked `is_emergency_stopped()` inside every smooth glide micro-step, before button-down, and before every UTF-16 keystroke, and blocklisted synthetic `VK_F12`.
- **Perception state accuracy (`ai2pcd/src/main.rs`):**
  - Passed real cursor coordinates and button state into `infer_visual_states`, passed real per-monitor origin and DPI scale factor into viewport metadata, and kept an LRU per-HWND `StateTracker` cache across window switches.
