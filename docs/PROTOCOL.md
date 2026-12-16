# AI2PC/3.0 Wire Protocol Specification

`AI2PC/3.0` is the local IPC protocol between `ai2pcd` and client SDKs (Rust, TypeScript, Python). It streams differential UI scene graphs and dispatches capability-gated desktop actions over a length-prefixed binary stream (default) or JSON stream (opt-in).

## 1. Transport Framing

- **Default endpoints:**
  - Windows Named Pipe: `\\.\pipe\AI2PC`
  - TCP loopback: `127.0.0.1:4242`
  - POSIX clients also support Unix Domain Sockets when configured.
- **Frame envelope:** Every message on the wire is prefixed by a 4-byte unsigned little-endian length (`u32 LE`) giving the payload byte count (`1..=MAX_FRAME_BYTES`), followed immediately by `len` payload bytes.
- **Codec negotiation:** Binary (`b"A2PC"` v3) is the default codec. A client may request `"json"` in `Handshake.codec`. The daemon confirms the active codec in `HandshakeAck.codec`.
- **Pre-handshake silence:** The daemon sends zero `Snapshot`, `Diff`, or `Heartbeat` frames until the client completes a valid `Handshake`. Sending a second `Handshake` on an open connection is rejected.

## 2. Canonical Limits

All conforming encoders and decoders MUST enforce these hard limits:

| Constant | Value | Purpose |
|---|---|---|
| `PROTOCOL_VERSION` | `"AI2PC/3.0"` | Protocol identifier string |
| `MAGIC` | `b"A2PC"` (`0x41 0x32 0x50 0x43`) | Binary frame magic |
| `WIRE_VERSION` | `3` (`u8`) | Binary wire format version |
| `MAX_FRAME_BYTES` | `10_485_760` (10 MiB) | Maximum encoded payload length |
| `MAX_NODES` | `16_384` | Maximum nodes per `flat_subtree` or `MOVE_BATCH` |
| `MAX_TREE_DEPTH` | `128` | Maximum subtree depth (root depth = `0`) |
| `MAX_STRING_POOL` | `16_384` | Maximum unique interned strings per `flat_subtree` |
| `MAX_DECODED_BYTES` | `33_554_432` (32 MiB) | Cumulative decoded allocation budget (prevents string-pool amplification OOM) |
| `MAX_MUTATIONS` | `65_536` | Maximum mutations in a single `DIFF` frame |
| `MAX_CAPABILITIES` | `256` | Maximum capability strings in `HANDSHAKE` |

## 3. Binary Header & Strictness Rules

All multi-byte integers (`u16`, `i16`, `u32`, `i32`, `u64`) and IEEE-754 floats (`f32`) are encoded **little-endian**.

```
Offset  Size  Field     Requirement
0       4     magic     Must equal b"A2PC"
4       1     version   Must equal 3
5       1     kind      Message kind tag (1..=8)
6       2     reserved  Must equal 0 (non-zero rejected)
8       ...   body      Message-specific fields
```

Conforming decoders MUST reject:

- Frames shorter than 8 bytes or longer than `MAX_FRAME_BYTES`.
- Non-zero reserved header bytes or unknown flag/mask bits.
- Trailing bytes after the message body (`pos != buf.len()`).
- Non-canonical booleans (`> 1`), invalid `opt_str` tags (`> 1`), invalid `opt_bool` tags (`> 2`), or invalid enum tags.
- Invalid UTF-8 in any string field.
- Non-finite (`NaN`, `+/-Inf`) or non-positive (`<= 0.0`) `Viewport.scale_factor`.
- Recursive tree decoding (decoders MUST traverse trees iteratively so deep graphs cannot overflow the call stack).

## 4. Primitive Encodings

| Type | Wire Layout |
|---|---|
| `str` | `len: u32`, followed by `len` UTF-8 bytes |
| `opt_str` | `0u8` (`None`) or `1u8` followed by `str` (`Some`) |
| `bool` | `0u8` (`false`) or `1u8` (`true`) |
| `opt_bool` | `0u8` (`None`), `1u8` (`Some(false)`), `2u8` (`Some(true)`) |
| `viewport` | `origin_x: i32`, `origin_y: i32`, `width: u32`, `height: u32`, `scale_factor: f32` (20 bytes) |
| `mode` | `u8`: `0=OBSERVE`, `1=PLAN`, `2=ASSIST`, `3=ACT` |
| `node_type` | `u8`: `0=CONTAINER`, `1=BUTTON`, `2=INPUT_FIELD`, `3=TEXT`, `4=IMAGE`, `5=LIST`, `6=ICON` |
| `taint` | `integrity: u8` (`0=TRUSTED`, `1=UNTRUSTED`), `confidentiality: u8` (`0=PUBLIC`, `1=INTERNAL`, `2=SECRET`) (2 bytes) |

## 5. Message Kinds (`1..=8`)

### Kind 1: `HANDSHAKE`

Client-to-daemon session initialization.

```
protocol:    str
mode:        mode (u8)
flags:       u8         # bit 0 = token present, bit 1 = codec present; bits 2..7 = 0
token:       [str]      # present if flags & 0x01 != 0
codec:       [str]      # present if flags & 0x02 != 0 ("binary" | "json")
cap_count:   u32        # <= MAX_CAPABILITIES
caps:        str[cap_count]
```

### Kind 2: `HANDSHAKE_ACK`

Daemon-to-client handshake response.

```
viewport:    viewport
mode:        mode (u8)
codec:       str
ok:          bool
error:       opt_str
```

### Kind 3: `SNAPSHOT`

Full scene graph state.

```
protocol:      str
seq:           u64
timestamp_us:  u64
viewport:      viewport
active_window: opt_str
root:          flat_subtree
```

### Kind 4: `DIFF`

Incremental scene graph update from `ack_seq` to `seq`.

```
seq:           u64
ack_seq:       u64
meta_flags:    u8          # bit 0 = viewport present, bit 1 = active_window present; bits 2..7 = 0
viewport:      [viewport]  # present if meta_flags & 0x01 != 0
active_window: [str]       # present if meta_flags & 0x02 != 0
mut_count:     u32         # <= MAX_MUTATIONS
mutations:     mutation[mut_count]
```

Each `mutation` begins with a 1-byte tag:

| Tag | Op | Body |
|---|---|---|
| `1` | `INSERT` | `parent_id: u32`, `node: flat_subtree` |
| `2` | `REMOVE` | `id: u32` |
| `3` | `UPDATE` | `id: u32`, `patch: node_patch` |
| `4` | `REPARENT` | `id: u32`, `new_parent_id: u32`, `index: u16` |
| `5` | `MOVE_BATCH` | `dx: i32`, `dy: i32`, `count: u32` (`<= MAX_NODES`), `ids: u32[count]` |

### Kind 5: `ACTION`

Client-to-daemon action request (`CLICK`, `TYPE`, `SCROLL`, `KEY`, `FOCUS`, `LEARN`).

```
req_id:         u64
action:         str
target_id:      u32
flags:          u16        # bits 0..8 optional field presence; bits 9..15 = 0
text:           [str]      # bit 0
delta_y:        [i32]      # bit 1
vk:             [u16]      # bit 2
label:          [str]      # bit 3
action_result:  [str]      # bit 4
expected_seq:   [u64]      # bit 5
expected_dhash: [u64]      # bit 6
humanize:       [bool]     # bit 7
verify_ms:      [u16]      # bit 8
```

### Kind 6: `ACTION_RESULT`

Immediate dispatch outcome for an `ACTION`.

```
req_id:      u64
action:      str
target_id:   u32
route:       str        # e.g. "DIRECT", "GHOST"
ok:          bool
simulated:   bool       # true for dry-run Plan mode validation
error:       opt_str
```

### Kind 7: `ACTION_VERIFIED`

Post-action visual verification emitted after `verify_ms` elapses.

```
req_id:         u64
action:         str
target_id:      u32
ok:             bool
caused_deltas:  u32
target_changed: bool
seq:            u64
error:          opt_str
```

### Kind 8: `HEARTBEAT`

Keepalive emitted on unchanged frames.

```
seq:          u64
timestamp_us: u64
```

## 6. Flat Subtree Encoding (`flat_subtree`)

Trees are serialized iteratively in pre-order with an interned string pool:

```
str_count:   u32            # <= MAX_STRING_POOL
pool:        str[str_count]
node_count:  u32            # 1..=MAX_NODES
nodes:       flat_node[node_count]
```

Parent-index invariants:

- `nodes[0].parent_idx` MUST equal `-1` (root depth = `0`).
- For every `i > 0`, `0 <= nodes[i].parent_idx < i` and `depth[parent_idx] + 1 <= MAX_TREE_DEPTH`.

Each `flat_node` record:

```
id:          u32
parent_idx:  i32
node_type:   node_type (u8)
state_bits:  u16            # bit 15 MUST be 0
bounds:      [i32; 4]       # [x1, y1, x2, y2]
vx:          i16            # MUST be 0 if bit 12 is 0
vy:          i16            # MUST be 0 if bit 12 is 0
motion:      u8             # MUST be 0 if bit 13 is 0
taint:       [taint (2B)]   # present ONLY if bit 14 is 1
str_indices: [u32; 7]       # 0xFFFFFFFF = None; order below
```

`state_bits` layout:

| Bits | Field | Encoding |
|---|---|---|
| `0..1` | `focused` | `bit 0 = present`, `bit 1 = value` (if `present == 0`, `value` MUST be `0`) |
| `2..3` | `interactable` | `bit 2 = present`, `bit 3 = value` |
| `4..5` | `disabled` | `bit 4 = present`, `bit 5 = value` |
| `6..7` | `hovered` | `bit 6 = present`, `bit 7 = value` |
| `8..9` | `pressed` | `bit 8 = present`, `bit 9 = value` |
| `10..11` | `animating` | `bit 10 = present`, `bit 11 = value` |
| `12` | `velocity` | `1` if `Some([vx, vy])`, `0` if `None` (`vx, vy` must be `0`) |
| `13` | `motion` | `1` if `Some(motion)`, `0` if `None` (`motion` must be `0`) |
| `14` | `taint` | `1` if `taint` (2 bytes) follows `motion`, `0` if omitted |
| `15` | Reserved | MUST be `0` |

`str_indices` order (7 `u32` pool indices; every resolved string's byte length is accounted against `MAX_DECODED_BYTES`):

1. `label`
2. `value`
3. `source`
4. `class_name`
5. `phash`
6. `color`
7. `color_hex`

## 7. Node Patch Encoding (`node_patch`)

`node_patch` begins with `dirty_mask: u32` (bits `18..31` MUST be `0`). Present fields follow in ascending bit order:

| Bit | Constant | Payload When Set |
|---|---|---|
| `0` | `DIRTY_BOUNDS` | `[i32; 4]` |
| `1` | `DIRTY_TYPE` | `node_type (u8)` |
| `2` | `DIRTY_LABEL` | `opt_str` |
| `3` | `DIRTY_VALUE` | `opt_str` |
| `4` | `DIRTY_FOCUSED` | `opt_bool` |
| `5` | `DIRTY_INTERACTABLE` | `opt_bool` |
| `6` | `DIRTY_DISABLED` | `opt_bool` |
| `7` | `DIRTY_SOURCE` | `opt_str` |
| `8` | `DIRTY_CLASS_NAME` | `opt_str` |
| `9` | `DIRTY_PHASH` | `opt_str` |
| `10` | `DIRTY_COLOR` | `opt_str` |
| `11` | `DIRTY_COLOR_HEX` | `opt_str` |
| `12` | `DIRTY_HOVERED` | `opt_bool` |
| `13` | `DIRTY_PRESSED` | `opt_bool` |
| `14` | `DIRTY_ANIMATING` | `opt_bool` |
| `15` | `DIRTY_VELOCITY` | `0u8` (`None`) or `1u8` + `vx: i16`, `vy: i16` |
| `16` | `DIRTY_MOTION` | `0u8` (`None`) or `1u8` + `motion: u8` |
| `17` | `DIRTY_TAINT` | `0u8` (`None`) or `1u8` + `taint (2B)` |

## 8. Generational Node IDs & Diff Semantics

Every `SceneNode.id` is a 32-bit generational handle:

```
id = ((generation as u32) << 24) | (slot & 0x00FF_FFFF)
```

- **Slot `0`** is reserved for the virtual root (`id == 0`). Active nodes allocate slots in `1..0x0100_0000` (`MAX_SLOTS = 0x0100_0000`) so IDs never alias slot `0`.
- **Generations** start at `1` and increment on retirement (wrapping `255 -> 1`, never `0`). `retire_id` checks `id_generation(id) == slot_gens[slot]` before freeing a slot into the FIFO `VecDeque<u32>`.
- **Tombstones** persist for `300_000 µs` (300 ms). A newly detected node may revive a tombstoned ID only if its 64-bit `dHash` Hamming distance is `<= 12`.
- **Mutation ordering:** `compute_diff` emits `REPARENT` before `REMOVE` so surviving children moved out of a disappearing parent are preserved.
- **Sequence continuity:** `apply_diff` verifies `diff.ack_seq == graph.seq` (returning `false` on mismatch) and updates `viewport` and `active_window` metadata even when `mutations` is empty.

## 9. FIDES Taint Metadata

`Taint::classify_node` assigns deterministic metadata to each `SceneNode`:

- `integrity`: `TRUSTED` when `source` is `"taskbar"`, `"win32"`, or `"uiautomation"`; `UNTRUSTED` otherwise (including GPU/OCR nodes).
- `confidentiality`:
  - `SECRET` if `label` or `class_name` (case-insensitive) contains `password`, `passcode`, `secret`, `api key`, `token`, `credit card`, `cvv`, or `ssn`.
  - `INTERNAL` if `node_type == INPUT_FIELD`, or `value` is present, or `label` is present.
  - `PUBLIC` otherwise.

## 10. JSON Representation & Golden Fixtures

When `codec = "json"` is negotiated, `IpcMessage` uses internally tagged JSON (`"type"` in `SCREAMING_SNAKE_CASE`), `Mutation` uses `"op"` in `SCREAMING_SNAKE_CASE`, and `CapabilityMode`, `NodeType`, `IntegrityLevel`, and `ConfidentialityLevel` serialize in `SCREAMING_SNAKE_CASE`.

Deterministic binary and JSON golden fixtures for all 8 message kinds live in `benchmarks/fixtures/`:

- `handshake.{bin,json}`
- `handshake_ack.{bin,json}`
- `snapshot.{bin,json}`
- `diff.{bin,json}`
- `action.{bin,json}`
- `action_result.{bin,json}`
- `action_verified.{bin,json}`
- `heartbeat.{bin,json}`
