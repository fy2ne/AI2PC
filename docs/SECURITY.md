# AI2PC Security Model

AI2PC gives local AI agents structured perception of the Windows desktop and optional synthetic input dispatch. The daemon enforces a fail-closed local security boundary so passive observation cannot silently escalate into OS control.

## Threat Model

AI2PC defends against five primary local failure modes:

1. **Unintended OS mutation by read-only or misconfigured clients.** A newly connected client must not click, type, or write spatial memory without explicit opt-in from both the operator and the client handshake.
2. **Mid-session privilege escalation and unauthorized local IPC access.** Another local process or an unauthenticated client must not upgrade an `Observe` session into `Act` or receive scene frames before completing a valid handshake.
3. **TOCTOU stale-target clicks (UI races).** A window or button can move or close between the moment an agent plans an action and the moment the OS executes the click.
4. **Prompt injection via untrusted screen content.** Text extracted from web pages, chats, documents, or third-party windows via OCR is untrusted data, not trusted control instructions.
5. **Runaway synthetic input.** An agent loop must remain interruptible at sub-action granularity via a hardware key that synthetic input cannot spoof.

### Out of Scope

- A compromised Windows kernel, administrator-level malware running under the same user account with `SeDebugPrivilege`, or physical access to the unlocked machine.
- Remote network exposure. AI2PC binds strictly to local transports (`127.0.0.1` loopback TCP and local Windows Named Pipes with `PIPE_REJECT_REMOTE_CLIENTS`). Do not forward AI2PC IPC ports over untrusted networks.

## Capability Modes

Every client declares one session capability mode during `Handshake`. The mode is immutable for the lifetime of the connection. Sending a second `Handshake` on an established connection is rejected with `ERR_ESCALATION_DENIED`.

| Mode | Default | Daemon Requirements | Perception (`Snapshot`/`Diff`) | Input (`CLICK`/`TYPE`/`SCROLL`/`KEY`/`FOCUS`) | Spatial Memory (`LEARN`) |
|---|---|---|---|---|---|
| `Observe` | Yes | None | Allowed after `HandshakeAck` | Denied (`ERR_CAPABILITY_DENIED`) | Denied (`ERR_CAPABILITY_DENIED`) |
| `Plan` | No | None | Allowed after `HandshakeAck` | Validated dry-run (`ActionResult { simulated: true }`), zero OS injection | Dry-run only |
| `Assist` | No | Valid bearer token | Allowed after `HandshakeAck` | Allowed on non-restricted targets | Requires `memory.write` capability (`ERR_CAPABILITY_DENIED` otherwise) |
| `Act` | No | `--allow-control` flag + valid bearer token | Allowed after `HandshakeAck` | Full dispatch | Allowed |

Handshake failures return `HandshakeAck { ok: false, error }` with explicit error codes (`ERR_UNSUPPORTED_PROTOCOL`, `ERR_UNSUPPORTED_CODEC`, `ERR_AUTH_FAILED`, `ERR_CONTROL_DISABLED`, `ERR_ESCALATION_DENIED`). Actions sent before handshake completion fail with `ERR_NOT_HANDSHAKEN`.

### Pre-Handshake Silence

`ai2pcd` buffers and suppresses all `Snapshot`, `Diff`, and `Heartbeat` broadcasts for a connection until that client sends a valid `Handshake` and receives `HandshakeAck`. Unauthenticated sockets observe zero desktop state.

## IPC Access Control & Authentication

- **Local-only transport:** The Windows Named Pipe (`\\.\pipe\AI2PC`) is created with `PIPE_REJECT_REMOTE_CLIENTS` and an owner-only DACL (current user SID), preventing cross-session or remote SMB pipe access. TCP IPC binds exclusively to `127.0.0.1` (default `127.0.0.1:4242`).
- **Bearer tokens:** Privileged modes (`Assist`, `Act`) require a shared secret passed in `Handshake.token`. Operators supply `--token <hex>` or let `ai2pcd` generate a 256-bit CSPRNG hex token via Win32 `BCryptGenRandom` at startup, written to `%LOCALAPPDATA%\ai2pc\session.token` (never committed to source control).
- **Constant-time verification:** Token checks run in constant time over byte length and content (`constant_time_eq`) to eliminate timing side channels.

## FIDES & Progent Taint Boundaries

Desktop perception ingests arbitrary untrusted pixels and OCR strings. Every `SceneNode` carries deterministic FIDES taint metadata (`Taint { integrity, confidentiality }`):

- **Integrity** distinguishes trusted OS/chrome structure from untrusted rendered content (OCR text, third-party app surfaces).
- **Confidentiality** flags regions that may carry sensitive user data so downstream policy layers (such as Progent tool-call policies) can block exfiltration or privilege-sensitive actions triggered by tainted text.

Policy engines consuming AI2PC graphs should treat any OCR-derived string as untrusted input and forbid `Act`-level side effects (credential entry, shell execution, file deletion) derived solely from untrusted integrity levels without user confirmation.

## Atomic Target Verification (Anti-TOCTOU)

Actions can include `expected_seq`, `expected_dhash`, and `verify_ms`:

1. **Generational Node IDs:** Each `SceneNode.id` encodes a slot index (`1..0x00FF_FFFF`, reserving slot `0` for the virtual root) and an 8-bit generation counter. Free slots recycle FIFO, and tombstone revival requires a `dHash` Hamming distance `<= 12`. Stale IDs fail instead of hitting newly allocated widgets.
2. **Pre-commit check:** Immediately before dispatching `MOUSEEVENTF_LEFTDOWN` or synthetic key-down, `ai2pcd` re-verifies `expected_seq` and `expected_dhash` under the scene state guard. If the UI mutated during cursor transit, dispatch aborts before the click lands.
3. **Post-action verification:** When `verify_ms` is set, the daemon observes the resulting scene change after the delay and emits `ActionVerified`.

## Hardware Emergency Kill-Switch (`F12`)

- **Trigger:** Press `F12` at any time. The dedicated `SafetyMonitor` thread polls hardware key state (`GetAsyncKeyState`) and engages the `IoBus` emergency stop flag.
- **Micro-step enforcement:** `io_bus.rs` checks `is_emergency_stopped()` inside every smooth cursor glide micro-step, immediately before mouse button-down, and before every UTF-16 keystroke. Held modifiers are released on stop.
- **Anti-spoofing:** Synthetic `VK_F12` injection is blocklisted inside the I/O bus so an autonomous agent cannot press `Ctrl+F12` to re-arm itself or toggle the kill-switch.
- **Re-arm:** Only a physical `Ctrl+F12` clears the emergency stop lock.

## Binary Wire Hardening

Untrusted or buggy local clients cannot exhaust daemon memory or stack depth via malformed frames. `ai2pc-protocol` enforces strict decode bounds across all transports:

- `MAX_FRAME_BYTES = 10 MiB` (`10 * 1024 * 1024`)
- `MAX_NODES = 16_384`
- `MAX_TREE_DEPTH = 128` (iterative traversal only; no recursion)
- `MAX_STRING_POOL = 16_384`
- `MAX_DECODED_BYTES = 32 MiB` (`32 * 1024 * 1024`, preventing string-pool amplification OOM)
- `MAX_MUTATIONS = 65_536`
- `MAX_CAPABILITIES = 256`

Decoders reject trailing bytes, non-zero reserved bytes, unknown bitflags or dirty-mask bits, non-canonical booleans (`> 1`), invalid root parent indices (`nodes[0].parent_idx != -1`), and non-finite or non-positive `scale_factor` values.

## Reporting Vulnerabilities

Report security issues via GitHub Security Advisories on `https://github.com/fy2ne/AI2PC`. Do not post exploit details or local tokens in public issues.
