use std::collections::HashMap;
use std::fmt;

use crate::diff::{DiffFrame, Mutation, NodePatch};
use crate::ipc::{
    ActionStep, BatchStepResult, CapabilityMode, ChannelKind, CropFormat, IpcMessage, WaitPredicate,
};
use crate::keys::VALID_MODIFIERS;
use crate::{
    ConfidentialityLevel, IntegrityLevel, NodeType, SceneGraph, SceneNode, Taint, Viewport,
};

pub const MAGIC: [u8; 4] = *b"A2PC";
pub const WIRE_VERSION: u8 = 3;

pub const MAX_FRAME_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_NODES: usize = 16_384;
pub const MAX_TREE_DEPTH: usize = 128;
pub const MAX_STRING_POOL: usize = 16_384;
pub const MAX_DECODED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_MUTATIONS: usize = 65_536;
pub const MAX_CAPABILITIES: usize = 256;
pub const MAX_BATCH_STEPS: usize = 64;
pub const MAX_CROP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CHANNEL_ARGS: usize = 64;
pub const MAX_CHANNEL_OUTPUT_BYTES: usize = 1024 * 1024;

const KIND_HANDSHAKE: u8 = 1;
const KIND_HANDSHAKE_ACK: u8 = 2;
const KIND_SNAPSHOT: u8 = 3;
const KIND_DIFF: u8 = 4;
const KIND_ACTION: u8 = 5;
const KIND_ACTION_RESULT: u8 = 6;
const KIND_ACTION_VERIFIED: u8 = 7;
const KIND_HEARTBEAT: u8 = 8;
const KIND_ACTION_BATCH: u8 = 9;
const KIND_ACTION_BATCH_RESULT: u8 = 10;
const KIND_CROP_QUERY: u8 = 11;
const KIND_CROP_RESULT: u8 = 12;
const KIND_CHANNEL_CMD: u8 = 13;
const KIND_CHANNEL_RESULT: u8 = 14;

const MUT_INSERT: u8 = 1;
const MUT_REMOVE: u8 = 2;
const MUT_UPDATE: u8 = 3;
const MUT_REPARENT: u8 = 4;
const MUT_MOVE_BATCH: u8 = 5;

const WAIT_NONE: u8 = 0;
const WAIT_NODE_EXISTS: u8 = 1;
const WAIT_NODE_GONE: u8 = 2;
const WAIT_LABEL_CONTAINS: u8 = 3;
const WAIT_VALUE_EQUALS: u8 = 4;
const WAIT_SEQ_CHANGED: u8 = 5;
const WAIT_DHASH_CHANGED: u8 = 6;

const VALID_HANDSHAKE_FLAGS: u8 = 0b0000_0011;
const VALID_DIFF_META_FLAGS: u8 = 0b0000_0011;
const VALID_ACTION_FLAGS: u16 = (1 << 13) - 1;
const VALID_STEP_FLAGS: u16 = (1 << 15) - 1;
const VALID_BATCH_FLAGS: u8 = 0b0000_0111;
const VALID_CROP_QUERY_FLAGS: u8 = 0b0000_1111;
const VALID_CHANNEL_CMD_FLAGS: u8 = 0b0011_1111;
const VALID_STATE_BITS: u16 = (1 << 15) - 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u8),
    UnknownKind(u8),
    InvalidUtf8,
    InvalidEnum(u8),
    TrailingBytes,
    LimitExceeded(&'static str),
    CorruptData(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::TooShort => write!(f, "frame too short"),
            WireError::BadMagic => write!(f, "bad magic"),
            WireError::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
            WireError::UnknownKind(k) => write!(f, "unknown message kind {k}"),
            WireError::InvalidUtf8 => write!(f, "invalid utf-8"),
            WireError::InvalidEnum(v) => write!(f, "invalid enum tag {v}"),
            WireError::TrailingBytes => write!(f, "trailing bytes after message body"),
            WireError::LimitExceeded(msg) => write!(f, "limit exceeded: {msg}"),
            WireError::CorruptData(msg) => write!(f, "corrupt data: {msg}"),
        }
    }
}

impl std::error::Error for WireError {}

#[inline]
pub fn is_ai2pc_binary(buf: &[u8]) -> bool {
    buf.len() >= 8 && buf[0..4] == MAGIC && buf[4] == WIRE_VERSION
}

pub fn encode_ipc_binary(msg: &IpcMessage) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&MAGIC);
    out.push(WIRE_VERSION);
    let kind = match msg {
        IpcMessage::Handshake { .. } => KIND_HANDSHAKE,
        IpcMessage::HandshakeAck { .. } => KIND_HANDSHAKE_ACK,
        IpcMessage::Snapshot(_) => KIND_SNAPSHOT,
        IpcMessage::Diff(_) => KIND_DIFF,
        IpcMessage::Action { .. } => KIND_ACTION,
        IpcMessage::ActionResult { .. } => KIND_ACTION_RESULT,
        IpcMessage::ActionVerified { .. } => KIND_ACTION_VERIFIED,
        IpcMessage::Heartbeat { .. } => KIND_HEARTBEAT,
        IpcMessage::ActionBatch { .. } => KIND_ACTION_BATCH,
        IpcMessage::ActionBatchResult { .. } => KIND_ACTION_BATCH_RESULT,
        IpcMessage::CropQuery { .. } => KIND_CROP_QUERY,
        IpcMessage::CropResult { .. } => KIND_CROP_RESULT,
        IpcMessage::ChannelCmd { .. } => KIND_CHANNEL_CMD,
        IpcMessage::ChannelResult { .. } => KIND_CHANNEL_RESULT,
    };
    out.push(kind);
    out.extend_from_slice(&0u16.to_le_bytes());

    match msg {
        IpcMessage::Handshake {
            protocol,
            capabilities,
            mode,
            token,
            codec,
        } => {
            if capabilities.len() > MAX_CAPABILITIES {
                return Err(WireError::LimitExceeded(
                    "capabilities exceed MAX_CAPABILITIES",
                ));
            }
            put_str(&mut out, protocol)?;
            out.push(mode_to_u8(*mode));
            let mut flags = 0u8;
            if token.is_some() {
                flags |= 1 << 0;
            }
            if codec.is_some() {
                flags |= 1 << 1;
            }
            out.push(flags);
            if let Some(t) = token {
                put_str(&mut out, t)?;
            }
            if let Some(c) = codec {
                put_str(&mut out, c)?;
            }
            put_u32(&mut out, checked_u32(capabilities.len(), "capabilities")?);
            for cap in capabilities {
                put_str(&mut out, cap)?;
            }
        }
        IpcMessage::HandshakeAck {
            viewport,
            mode,
            codec,
            ok,
            error,
        } => {
            put_viewport(&mut out, viewport)?;
            out.push(mode_to_u8(*mode));
            put_str(&mut out, codec)?;
            out.push(u8::from(*ok));
            put_opt_str(&mut out, error)?;
        }
        IpcMessage::Snapshot(sg) => {
            put_str(&mut out, &sg.protocol)?;
            put_u64(&mut out, sg.seq);
            put_u64(&mut out, sg.timestamp_us);
            put_viewport(&mut out, &sg.viewport)?;
            put_opt_str(&mut out, &sg.active_window)?;
            put_flat_subtree(&mut out, &sg.root)?;
        }
        IpcMessage::Diff(diff) => {
            if diff.mutations.len() > MAX_MUTATIONS {
                return Err(WireError::LimitExceeded("mutations exceed MAX_MUTATIONS"));
            }
            put_u64(&mut out, diff.seq);
            put_u64(&mut out, diff.ack_seq);
            let mut meta_flags = 0u8;
            if diff.viewport.is_some() {
                meta_flags |= 1 << 0;
            }
            if diff.active_window.is_some() {
                meta_flags |= 1 << 1;
            }
            out.push(meta_flags);
            if let Some(vp) = &diff.viewport {
                put_viewport(&mut out, vp)?;
            }
            if let Some(aw) = &diff.active_window {
                put_str(&mut out, aw)?;
            }
            put_u32(&mut out, checked_u32(diff.mutations.len(), "mutations")?);
            for m in &diff.mutations {
                match m {
                    Mutation::Insert { parent_id, node } => {
                        out.push(MUT_INSERT);
                        put_u32(&mut out, *parent_id);
                        put_flat_subtree(&mut out, node)?;
                    }
                    Mutation::Remove { id } => {
                        out.push(MUT_REMOVE);
                        put_u32(&mut out, *id);
                    }
                    Mutation::Update { id, patch } => {
                        out.push(MUT_UPDATE);
                        put_u32(&mut out, *id);
                        put_patch(&mut out, patch)?;
                    }
                    Mutation::Reparent {
                        id,
                        new_parent_id,
                        index,
                    } => {
                        out.push(MUT_REPARENT);
                        put_u32(&mut out, *id);
                        put_u32(&mut out, *new_parent_id);
                        out.extend_from_slice(&index.to_le_bytes());
                    }
                    Mutation::MoveBatch { dx, dy, ids } => {
                        if ids.len() > MAX_NODES {
                            return Err(WireError::LimitExceeded("move batch exceeds MAX_NODES"));
                        }
                        out.push(MUT_MOVE_BATCH);
                        put_i32(&mut out, *dx);
                        put_i32(&mut out, *dy);
                        put_u32(&mut out, checked_u32(ids.len(), "move_batch ids")?);
                        for &id in ids {
                            put_u32(&mut out, id);
                        }
                    }
                }
            }
        }
        IpcMessage::Heartbeat { seq, timestamp_us } => {
            put_u64(&mut out, *seq);
            put_u64(&mut out, *timestamp_us);
        }
        IpcMessage::Action {
            req_id,
            action,
            target_id,
            text,
            delta_y,
            vk,
            label,
            action_result,
            expected_seq,
            expected_dhash,
            humanize,
            verify_ms,
            key_code,
            hid_usage,
            modifiers,
            to_target_id,
        } => {
            if let Some(m) = modifiers {
                if (m & !VALID_MODIFIERS) != 0 {
                    return Err(WireError::CorruptData("unknown modifier flag bits"));
                }
            }
            put_u64(&mut out, *req_id);
            put_str(&mut out, action)?;
            put_u32(&mut out, *target_id);
            let mut flags = 0u16;
            if text.is_some() {
                flags |= 1 << 0;
            }
            if delta_y.is_some() {
                flags |= 1 << 1;
            }
            if vk.is_some() {
                flags |= 1 << 2;
            }
            if label.is_some() {
                flags |= 1 << 3;
            }
            if action_result.is_some() {
                flags |= 1 << 4;
            }
            if expected_seq.is_some() {
                flags |= 1 << 5;
            }
            if expected_dhash.is_some() {
                flags |= 1 << 6;
            }
            if humanize.is_some() {
                flags |= 1 << 7;
            }
            if verify_ms.is_some() {
                flags |= 1 << 8;
            }
            if key_code.is_some() {
                flags |= 1 << 9;
            }
            if hid_usage.is_some() {
                flags |= 1 << 10;
            }
            if modifiers.is_some() {
                flags |= 1 << 11;
            }
            if to_target_id.is_some() {
                flags |= 1 << 12;
            }
            out.extend_from_slice(&flags.to_le_bytes());
            if let Some(s) = text {
                put_str(&mut out, s)?;
            }
            if let Some(d) = delta_y {
                put_i32(&mut out, *d);
            }
            if let Some(v) = vk {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if let Some(s) = label {
                put_str(&mut out, s)?;
            }
            if let Some(s) = action_result {
                put_str(&mut out, s)?;
            }
            if let Some(v) = expected_seq {
                put_u64(&mut out, *v);
            }
            if let Some(v) = expected_dhash {
                put_u64(&mut out, *v);
            }
            if let Some(b) = humanize {
                out.push(u8::from(*b));
            }
            if let Some(v) = verify_ms {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if let Some(s) = key_code {
                put_str(&mut out, s)?;
            }
            if let Some(v) = hid_usage {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if let Some(m) = modifiers {
                out.push(*m);
            }
            if let Some(t) = to_target_id {
                put_u32(&mut out, *t);
            }
        }
        IpcMessage::ActionResult {
            req_id,
            action,
            target_id,
            route,
            ok,
            simulated,
            error,
        } => {
            put_u64(&mut out, *req_id);
            put_str(&mut out, action)?;
            put_u32(&mut out, *target_id);
            put_str(&mut out, route)?;
            out.push(u8::from(*ok));
            out.push(u8::from(*simulated));
            put_opt_str(&mut out, error)?;
        }
        IpcMessage::ActionVerified {
            req_id,
            action,
            target_id,
            ok,
            caused_deltas,
            target_changed,
            seq,
            error,
        } => {
            put_u64(&mut out, *req_id);
            put_str(&mut out, action)?;
            put_u32(&mut out, *target_id);
            out.push(u8::from(*ok));
            put_u32(&mut out, *caused_deltas);
            out.push(u8::from(*target_changed));
            put_u64(&mut out, *seq);
            put_opt_str(&mut out, error)?;
        }
        IpcMessage::ActionBatch {
            req_id,
            stop_on_error,
            stop_on_dhash_drift,
            expected_seq,
            steps,
        } => {
            if steps.is_empty() || steps.len() > MAX_BATCH_STEPS {
                return Err(WireError::LimitExceeded(
                    "batch steps must be in 1..=MAX_BATCH_STEPS",
                ));
            }
            put_u64(&mut out, *req_id);
            let mut flags = 0u8;
            if *stop_on_error {
                flags |= 1 << 0;
            }
            if *stop_on_dhash_drift {
                flags |= 1 << 1;
            }
            if expected_seq.is_some() {
                flags |= 1 << 2;
            }
            out.push(flags);
            if let Some(s) = expected_seq {
                put_u64(&mut out, *s);
            }
            out.push(steps.len() as u8);
            for step in steps {
                put_action_step(&mut out, step)?;
            }
        }
        IpcMessage::ActionBatchResult {
            req_id,
            ok,
            completed,
            simulated,
            results,
            error,
        } => {
            if results.len() > MAX_BATCH_STEPS {
                return Err(WireError::LimitExceeded(
                    "batch results exceed MAX_BATCH_STEPS",
                ));
            }
            put_u64(&mut out, *req_id);
            out.push(u8::from(*ok));
            out.extend_from_slice(&completed.to_le_bytes());
            out.push(u8::from(*simulated));
            out.push(results.len() as u8);
            for r in results {
                out.extend_from_slice(&r.index.to_le_bytes());
                put_str(&mut out, &r.action)?;
                put_u32(&mut out, r.target_id);
                put_str(&mut out, &r.route)?;
                out.push(u8::from(r.ok));
                out.push(u8::from(r.simulated));
                put_opt_str(&mut out, &r.error)?;
            }
            put_opt_str(&mut out, error)?;
        }
        IpcMessage::CropQuery {
            req_id,
            target_id,
            rect,
            target_dpi,
            expected_seq,
            format,
        } => {
            if let Some(dpi) = target_dpi {
                if !dpi.is_finite() || *dpi <= 0.0 || *dpi > 4.0 {
                    return Err(WireError::CorruptData("invalid crop target_dpi"));
                }
            }
            put_u64(&mut out, *req_id);
            let mut flags = 0u8;
            if target_id.is_some() {
                flags |= 1 << 0;
            }
            if rect.is_some() {
                flags |= 1 << 1;
            }
            if target_dpi.is_some() {
                flags |= 1 << 2;
            }
            if expected_seq.is_some() {
                flags |= 1 << 3;
            }
            out.push(flags);
            if let Some(id) = target_id {
                put_u32(&mut out, *id);
            }
            if let Some(rc) = rect {
                for c in rc {
                    put_i32(&mut out, *c);
                }
            }
            if let Some(dpi) = target_dpi {
                out.extend_from_slice(&dpi.to_le_bytes());
            }
            if let Some(seq) = expected_seq {
                put_u64(&mut out, *seq);
            }
            out.push(crop_format_to_u8(*format));
        }
        IpcMessage::CropResult {
            req_id,
            ok,
            seq,
            rect,
            width,
            height,
            format,
            zero_copy,
            pixels,
            error,
        } => {
            if pixels.len() > MAX_CROP_BYTES {
                return Err(WireError::LimitExceeded(
                    "crop pixels exceed MAX_CROP_BYTES",
                ));
            }
            if *ok {
                let expected = (u64::from(*width))
                    .saturating_mul(u64::from(*height))
                    .saturating_mul(4);
                if pixels.len() as u64 != expected {
                    return Err(WireError::CorruptData(
                        "crop pixels length does not match width*height*4",
                    ));
                }
            } else if !pixels.is_empty() {
                return Err(WireError::CorruptData("failed crop must have empty pixels"));
            }
            put_u64(&mut out, *req_id);
            out.push(u8::from(*ok));
            put_u64(&mut out, *seq);
            for c in rect {
                put_i32(&mut out, *c);
            }
            put_u32(&mut out, *width);
            put_u32(&mut out, *height);
            out.push(crop_format_to_u8(*format));
            out.push(u8::from(*zero_copy));
            put_u32(&mut out, checked_u32(pixels.len(), "crop pixels")?);
            out.extend_from_slice(pixels);
            put_opt_str(&mut out, error)?;
        }
        IpcMessage::ChannelCmd {
            req_id,
            kind,
            program,
            args,
            path,
            max_bytes,
            timeout_ms,
            source_node_id,
            taint,
        } => {
            if args.len() > MAX_CHANNEL_ARGS {
                return Err(WireError::LimitExceeded(
                    "channel args exceed MAX_CHANNEL_ARGS",
                ));
            }
            put_u64(&mut out, *req_id);
            out.push(channel_kind_to_u8(*kind));
            let mut flags = 0u8;
            if program.is_some() {
                flags |= 1 << 0;
            }
            if path.is_some() {
                flags |= 1 << 1;
            }
            if max_bytes.is_some() {
                flags |= 1 << 2;
            }
            if timeout_ms.is_some() {
                flags |= 1 << 3;
            }
            if source_node_id.is_some() {
                flags |= 1 << 4;
            }
            if taint.is_some() {
                flags |= 1 << 5;
            }
            out.push(flags);
            if let Some(p) = program {
                put_str(&mut out, p)?;
            }
            put_u32(&mut out, checked_u32(args.len(), "channel args")?);
            for a in args {
                put_str(&mut out, a)?;
            }
            if let Some(p) = path {
                put_str(&mut out, p)?;
            }
            if let Some(m) = max_bytes {
                put_u32(&mut out, *m);
            }
            if let Some(t) = timeout_ms {
                out.extend_from_slice(&t.to_le_bytes());
            }
            if let Some(id) = source_node_id {
                put_u32(&mut out, *id);
            }
            if let Some(t) = taint {
                put_taint(&mut out, *t);
            }
        }
        IpcMessage::ChannelResult {
            req_id,
            kind,
            ok,
            simulated,
            exit_code,
            stdout,
            stderr,
            truncated,
            error,
        } => {
            if stdout.len() > MAX_CHANNEL_OUTPUT_BYTES || stderr.len() > MAX_CHANNEL_OUTPUT_BYTES {
                return Err(WireError::LimitExceeded(
                    "channel output exceeds MAX_CHANNEL_OUTPUT_BYTES",
                ));
            }
            put_u64(&mut out, *req_id);
            out.push(channel_kind_to_u8(*kind));
            out.push(u8::from(*ok));
            out.push(u8::from(*simulated));
            match exit_code {
                Some(c) => {
                    out.push(1);
                    put_i32(&mut out, *c);
                }
                None => out.push(0),
            }
            put_u32(&mut out, checked_u32(stdout.len(), "channel stdout")?);
            out.extend_from_slice(stdout);
            put_u32(&mut out, checked_u32(stderr.len(), "channel stderr")?);
            out.extend_from_slice(stderr);
            out.push(u8::from(*truncated));
            put_opt_str(&mut out, error)?;
        }
    }

    if out.len() > MAX_FRAME_BYTES {
        return Err(WireError::LimitExceeded(
            "encoded frame exceeds MAX_FRAME_BYTES",
        ));
    }

    Ok(out)
}

pub fn decode_ipc_binary(buf: &[u8]) -> Result<IpcMessage, WireError> {
    if buf.len() > MAX_FRAME_BYTES {
        return Err(WireError::LimitExceeded("frame exceeds MAX_FRAME_BYTES"));
    }
    if buf.len() < 8 {
        return Err(WireError::TooShort);
    }
    if buf[0..4] != MAGIC {
        return Err(WireError::BadMagic);
    }
    if buf[4] != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion(buf[4]));
    }
    let kind = buf[5];
    if buf[6] != 0 || buf[7] != 0 {
        return Err(WireError::CorruptData("non-zero reserved header bytes"));
    }

    let mut r = Reader {
        buf,
        pos: 8,
        decoded_bytes: 0,
    };

    let msg = match kind {
        KIND_HANDSHAKE => {
            let protocol = r.get_str()?;
            let mode = u8_to_mode(r.get_u8()?)?;
            let flags = r.get_u8()?;
            if (flags & !VALID_HANDSHAKE_FLAGS) != 0 {
                return Err(WireError::CorruptData("unknown handshake flag bits"));
            }
            let token = if flags & (1 << 0) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let codec = if flags & (1 << 1) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let count = r.get_u32()? as usize;
            if count > MAX_CAPABILITIES {
                return Err(WireError::LimitExceeded(
                    "capabilities exceed MAX_CAPABILITIES",
                ));
            }
            let mut capabilities = Vec::with_capacity(count);
            for _ in 0..count {
                capabilities.push(r.get_str()?);
            }
            IpcMessage::Handshake {
                protocol,
                capabilities,
                mode,
                token,
                codec,
            }
        }
        KIND_HANDSHAKE_ACK => {
            let viewport = r.get_viewport()?;
            let mode = u8_to_mode(r.get_u8()?)?;
            let codec = r.get_str()?;
            let ok = r.get_bool()?;
            let error = r.get_opt_str()?;
            IpcMessage::HandshakeAck {
                viewport,
                mode,
                codec,
                ok,
                error,
            }
        }
        KIND_SNAPSHOT => {
            let protocol = r.get_str()?;
            let seq = r.get_u64()?;
            let timestamp_us = r.get_u64()?;
            let viewport = r.get_viewport()?;
            let active_window = r.get_opt_str()?;
            let root = r.get_flat_subtree()?;
            IpcMessage::Snapshot(SceneGraph {
                protocol,
                seq,
                timestamp_us,
                viewport,
                active_window,
                root,
            })
        }
        KIND_DIFF => {
            let seq = r.get_u64()?;
            let ack_seq = r.get_u64()?;
            let meta_flags = r.get_u8()?;
            if (meta_flags & !VALID_DIFF_META_FLAGS) != 0 {
                return Err(WireError::CorruptData("unknown diff meta flag bits"));
            }
            let viewport = if meta_flags & (1 << 0) != 0 {
                Some(r.get_viewport()?)
            } else {
                None
            };
            let active_window = if meta_flags & (1 << 1) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let count = r.get_u32()? as usize;
            if count > MAX_MUTATIONS {
                return Err(WireError::LimitExceeded("mutations exceed MAX_MUTATIONS"));
            }
            r.account_bytes(count.saturating_mul(std::mem::size_of::<Mutation>()))?;
            let mut mutations = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                let tag = r.get_u8()?;
                let m = match tag {
                    MUT_INSERT => {
                        let parent_id = r.get_u32()?;
                        let node = r.get_flat_subtree()?;
                        Mutation::Insert { parent_id, node }
                    }
                    MUT_REMOVE => Mutation::Remove { id: r.get_u32()? },
                    MUT_UPDATE => {
                        let id = r.get_u32()?;
                        let patch = r.get_patch()?;
                        Mutation::Update { id, patch }
                    }
                    MUT_REPARENT => {
                        let id = r.get_u32()?;
                        let new_parent_id = r.get_u32()?;
                        let index = r.get_u16()?;
                        Mutation::Reparent {
                            id,
                            new_parent_id,
                            index,
                        }
                    }
                    MUT_MOVE_BATCH => {
                        let dx = r.get_i32()?;
                        let dy = r.get_i32()?;
                        let n = r.get_u32()? as usize;
                        if n > MAX_NODES {
                            return Err(WireError::LimitExceeded("move batch exceeds MAX_NODES"));
                        }
                        r.account_bytes(n.saturating_mul(4))?;
                        let mut ids = Vec::with_capacity(n.min(4096));
                        for _ in 0..n {
                            ids.push(r.get_u32()?);
                        }
                        Mutation::MoveBatch { dx, dy, ids }
                    }
                    other => return Err(WireError::InvalidEnum(other)),
                };
                mutations.push(m);
            }
            IpcMessage::Diff(DiffFrame::with_meta(
                seq,
                ack_seq,
                viewport,
                active_window,
                mutations,
            ))
        }
        KIND_HEARTBEAT => {
            let seq = r.get_u64()?;
            let timestamp_us = r.get_u64()?;
            IpcMessage::Heartbeat { seq, timestamp_us }
        }
        KIND_ACTION => {
            let req_id = r.get_u64()?;
            let action = r.get_str()?;
            let target_id = r.get_u32()?;
            let flags = r.get_u16()?;
            if (flags & !VALID_ACTION_FLAGS) != 0 {
                return Err(WireError::CorruptData("unknown action flag bits"));
            }
            let text = if flags & (1 << 0) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let delta_y = if flags & (1 << 1) != 0 {
                Some(r.get_i32()?)
            } else {
                None
            };
            let vk = if flags & (1 << 2) != 0 {
                Some(r.get_u16()?)
            } else {
                None
            };
            let label = if flags & (1 << 3) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let action_result = if flags & (1 << 4) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let expected_seq = if flags & (1 << 5) != 0 {
                Some(r.get_u64()?)
            } else {
                None
            };
            let expected_dhash = if flags & (1 << 6) != 0 {
                Some(r.get_u64()?)
            } else {
                None
            };
            let humanize = if flags & (1 << 7) != 0 {
                Some(r.get_bool()?)
            } else {
                None
            };
            let verify_ms = if flags & (1 << 8) != 0 {
                Some(r.get_u16()?)
            } else {
                None
            };
            let key_code = if flags & (1 << 9) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let hid_usage = if flags & (1 << 10) != 0 {
                Some(r.get_u16()?)
            } else {
                None
            };
            let modifiers = if flags & (1 << 11) != 0 {
                let m = r.get_u8()?;
                if (m & !VALID_MODIFIERS) != 0 {
                    return Err(WireError::CorruptData("unknown modifier flag bits"));
                }
                Some(m)
            } else {
                None
            };
            let to_target_id = if flags & (1 << 12) != 0 {
                Some(r.get_u32()?)
            } else {
                None
            };
            IpcMessage::Action {
                req_id,
                action,
                target_id,
                text,
                delta_y,
                vk,
                label,
                action_result,
                expected_seq,
                expected_dhash,
                humanize,
                verify_ms,
                key_code,
                hid_usage,
                modifiers,
                to_target_id,
            }
        }
        KIND_ACTION_RESULT => {
            let req_id = r.get_u64()?;
            let action = r.get_str()?;
            let target_id = r.get_u32()?;
            let route = r.get_str()?;
            let ok = r.get_bool()?;
            let simulated = r.get_bool()?;
            let error = r.get_opt_str()?;
            IpcMessage::ActionResult {
                req_id,
                action,
                target_id,
                route,
                ok,
                simulated,
                error,
            }
        }
        KIND_ACTION_VERIFIED => {
            let req_id = r.get_u64()?;
            let action = r.get_str()?;
            let target_id = r.get_u32()?;
            let ok = r.get_bool()?;
            let caused_deltas = r.get_u32()?;
            let target_changed = r.get_bool()?;
            let seq = r.get_u64()?;
            let error = r.get_opt_str()?;
            IpcMessage::ActionVerified {
                req_id,
                action,
                target_id,
                ok,
                caused_deltas,
                target_changed,
                seq,
                error,
            }
        }
        KIND_ACTION_BATCH => {
            let req_id = r.get_u64()?;
            let flags = r.get_u8()?;
            if (flags & !VALID_BATCH_FLAGS) != 0 {
                return Err(WireError::CorruptData("unknown batch flag bits"));
            }
            let stop_on_error = (flags & (1 << 0)) != 0;
            let stop_on_dhash_drift = (flags & (1 << 1)) != 0;
            let expected_seq = if (flags & (1 << 2)) != 0 {
                Some(r.get_u64()?)
            } else {
                None
            };
            let count = r.get_u8()? as usize;
            if count == 0 || count > MAX_BATCH_STEPS {
                return Err(WireError::LimitExceeded(
                    "batch steps must be in 1..=MAX_BATCH_STEPS",
                ));
            }
            let mut steps = Vec::with_capacity(count);
            for _ in 0..count {
                steps.push(r.get_action_step()?);
            }
            IpcMessage::ActionBatch {
                req_id,
                stop_on_error,
                stop_on_dhash_drift,
                expected_seq,
                steps,
            }
        }
        KIND_ACTION_BATCH_RESULT => {
            let req_id = r.get_u64()?;
            let ok = r.get_bool()?;
            let completed = r.get_u16()?;
            let simulated = r.get_bool()?;
            let count = r.get_u8()? as usize;
            if count > MAX_BATCH_STEPS {
                return Err(WireError::LimitExceeded(
                    "batch results exceed MAX_BATCH_STEPS",
                ));
            }
            let mut results = Vec::with_capacity(count);
            for _ in 0..count {
                let index = r.get_u16()?;
                let action = r.get_str()?;
                let target_id = r.get_u32()?;
                let route = r.get_str()?;
                let step_ok = r.get_bool()?;
                let step_sim = r.get_bool()?;
                let step_err = r.get_opt_str()?;
                results.push(BatchStepResult {
                    index,
                    action,
                    target_id,
                    route,
                    ok: step_ok,
                    simulated: step_sim,
                    error: step_err,
                });
            }
            let error = r.get_opt_str()?;
            IpcMessage::ActionBatchResult {
                req_id,
                ok,
                completed,
                simulated,
                results,
                error,
            }
        }
        KIND_CROP_QUERY => {
            let req_id = r.get_u64()?;
            let flags = r.get_u8()?;
            if (flags & !VALID_CROP_QUERY_FLAGS) != 0 {
                return Err(WireError::CorruptData("unknown crop query flag bits"));
            }
            let target_id = if (flags & (1 << 0)) != 0 {
                Some(r.get_u32()?)
            } else {
                None
            };
            let rect = if (flags & (1 << 1)) != 0 {
                Some([r.get_i32()?, r.get_i32()?, r.get_i32()?, r.get_i32()?])
            } else {
                None
            };
            let target_dpi = if (flags & (1 << 2)) != 0 {
                let dpi = r.get_f32()?;
                if !dpi.is_finite() || dpi <= 0.0 || dpi > 4.0 {
                    return Err(WireError::CorruptData("invalid crop target_dpi"));
                }
                Some(dpi)
            } else {
                None
            };
            let expected_seq = if (flags & (1 << 3)) != 0 {
                Some(r.get_u64()?)
            } else {
                None
            };
            let format = u8_to_crop_format(r.get_u8()?)?;
            IpcMessage::CropQuery {
                req_id,
                target_id,
                rect,
                target_dpi,
                expected_seq,
                format,
            }
        }
        KIND_CROP_RESULT => {
            let req_id = r.get_u64()?;
            let ok = r.get_bool()?;
            let seq = r.get_u64()?;
            let rect = [r.get_i32()?, r.get_i32()?, r.get_i32()?, r.get_i32()?];
            let width = r.get_u32()?;
            let height = r.get_u32()?;
            let format = u8_to_crop_format(r.get_u8()?)?;
            let zero_copy = r.get_bool()?;
            let px_len = r.get_u32()? as usize;
            if px_len > MAX_CROP_BYTES {
                return Err(WireError::LimitExceeded(
                    "crop pixels exceed MAX_CROP_BYTES",
                ));
            }
            if ok {
                let expected = u64::from(width)
                    .saturating_mul(u64::from(height))
                    .saturating_mul(4);
                if px_len as u64 != expected {
                    return Err(WireError::CorruptData(
                        "crop pixels length does not match width*height*4",
                    ));
                }
            } else if px_len != 0 {
                return Err(WireError::CorruptData("failed crop must have empty pixels"));
            }
            r.account_bytes(px_len)?;
            let pixels = r.take(px_len)?.to_vec();
            let error = r.get_opt_str()?;
            IpcMessage::CropResult {
                req_id,
                ok,
                seq,
                rect,
                width,
                height,
                format,
                zero_copy,
                pixels,
                error,
            }
        }
        KIND_CHANNEL_CMD => {
            let req_id = r.get_u64()?;
            let kind = u8_to_channel_kind(r.get_u8()?)?;
            let flags = r.get_u8()?;
            if (flags & !VALID_CHANNEL_CMD_FLAGS) != 0 {
                return Err(WireError::CorruptData("unknown channel cmd flag bits"));
            }
            let program = if (flags & (1 << 0)) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let arg_count = r.get_u32()? as usize;
            if arg_count > MAX_CHANNEL_ARGS {
                return Err(WireError::LimitExceeded(
                    "channel args exceed MAX_CHANNEL_ARGS",
                ));
            }
            let mut args = Vec::with_capacity(arg_count);
            for _ in 0..arg_count {
                args.push(r.get_str()?);
            }
            let path = if (flags & (1 << 1)) != 0 {
                Some(r.get_str()?)
            } else {
                None
            };
            let max_bytes = if (flags & (1 << 2)) != 0 {
                Some(r.get_u32()?)
            } else {
                None
            };
            let timeout_ms = if (flags & (1 << 3)) != 0 {
                Some(r.get_u16()?)
            } else {
                None
            };
            let source_node_id = if (flags & (1 << 4)) != 0 {
                Some(r.get_u32()?)
            } else {
                None
            };
            let taint = if (flags & (1 << 5)) != 0 {
                Some(r.get_taint()?)
            } else {
                None
            };
            IpcMessage::ChannelCmd {
                req_id,
                kind,
                program,
                args,
                path,
                max_bytes,
                timeout_ms,
                source_node_id,
                taint,
            }
        }
        KIND_CHANNEL_RESULT => {
            let req_id = r.get_u64()?;
            let kind = u8_to_channel_kind(r.get_u8()?)?;
            let ok = r.get_bool()?;
            let simulated = r.get_bool()?;
            let exit_code = match r.get_u8()? {
                0 => None,
                1 => Some(r.get_i32()?),
                other => return Err(WireError::InvalidEnum(other)),
            };
            let stdout_len = r.get_u32()? as usize;
            if stdout_len > MAX_CHANNEL_OUTPUT_BYTES {
                return Err(WireError::LimitExceeded(
                    "channel stdout exceeds MAX_CHANNEL_OUTPUT_BYTES",
                ));
            }
            r.account_bytes(stdout_len)?;
            let stdout = r.take(stdout_len)?.to_vec();
            let stderr_len = r.get_u32()? as usize;
            if stderr_len > MAX_CHANNEL_OUTPUT_BYTES {
                return Err(WireError::LimitExceeded(
                    "channel stderr exceeds MAX_CHANNEL_OUTPUT_BYTES",
                ));
            }
            r.account_bytes(stderr_len)?;
            let stderr = r.take(stderr_len)?.to_vec();
            let truncated = r.get_bool()?;
            let error = r.get_opt_str()?;
            IpcMessage::ChannelResult {
                req_id,
                kind,
                ok,
                simulated,
                exit_code,
                stdout,
                stderr,
                truncated,
                error,
            }
        }
        other => return Err(WireError::UnknownKind(other)),
    };

    if r.pos != buf.len() {
        return Err(WireError::TrailingBytes);
    }

    Ok(msg)
}

// ── Encoding Helpers ─────────────────────────────────────────────────────────

#[inline]
fn checked_u32(len: usize, field: &'static str) -> Result<u32, WireError> {
    u32::try_from(len).map_err(|_| WireError::LimitExceeded(field))
}

#[inline]
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), WireError> {
    let bytes = s.as_bytes();
    let len = checked_u32(bytes.len(), "string length")?;
    put_u32(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_opt_str(out: &mut Vec<u8>, s: &Option<String>) -> Result<(), WireError> {
    match s {
        Some(v) => {
            out.push(1);
            put_str(out, v)?;
        }
        None => out.push(0),
    }
    Ok(())
}

fn put_opt_bool(out: &mut Vec<u8>, v: Option<bool>) {
    match v {
        None => out.push(0),
        Some(false) => out.push(1),
        Some(true) => out.push(2),
    }
}

fn put_viewport(out: &mut Vec<u8>, vp: &Viewport) -> Result<(), WireError> {
    if !vp.scale_factor.is_finite() || vp.scale_factor <= 0.0 {
        return Err(WireError::CorruptData("invalid viewport scale_factor"));
    }
    put_i32(out, vp.origin_x);
    put_i32(out, vp.origin_y);
    put_u32(out, vp.width);
    put_u32(out, vp.height);
    out.extend_from_slice(&vp.scale_factor.to_le_bytes());
    Ok(())
}

fn mode_to_u8(m: CapabilityMode) -> u8 {
    match m {
        CapabilityMode::Observe => 0,
        CapabilityMode::Plan => 1,
        CapabilityMode::Assist => 2,
        CapabilityMode::Act => 3,
    }
}

fn u8_to_mode(v: u8) -> Result<CapabilityMode, WireError> {
    match v {
        0 => Ok(CapabilityMode::Observe),
        1 => Ok(CapabilityMode::Plan),
        2 => Ok(CapabilityMode::Assist),
        3 => Ok(CapabilityMode::Act),
        _ => Err(WireError::InvalidEnum(v)),
    }
}

fn crop_format_to_u8(f: CropFormat) -> u8 {
    match f {
        CropFormat::Bgra8 => 0,
        CropFormat::Rgba8 => 1,
    }
}

fn u8_to_crop_format(v: u8) -> Result<CropFormat, WireError> {
    match v {
        0 => Ok(CropFormat::Bgra8),
        1 => Ok(CropFormat::Rgba8),
        _ => Err(WireError::InvalidEnum(v)),
    }
}

fn channel_kind_to_u8(k: ChannelKind) -> u8 {
    match k {
        ChannelKind::ExecRead => 0,
        ChannelKind::ExecWrite => 1,
        ChannelKind::FsRead => 2,
    }
}

fn u8_to_channel_kind(v: u8) -> Result<ChannelKind, WireError> {
    match v {
        0 => Ok(ChannelKind::ExecRead),
        1 => Ok(ChannelKind::ExecWrite),
        2 => Ok(ChannelKind::FsRead),
        _ => Err(WireError::InvalidEnum(v)),
    }
}

fn put_wait_predicate(out: &mut Vec<u8>, pred: &WaitPredicate) -> Result<(), WireError> {
    match pred {
        WaitPredicate::None => out.push(WAIT_NONE),
        WaitPredicate::NodeExists { target_id } => {
            out.push(WAIT_NODE_EXISTS);
            put_u32(out, *target_id);
        }
        WaitPredicate::NodeGone { target_id } => {
            out.push(WAIT_NODE_GONE);
            put_u32(out, *target_id);
        }
        WaitPredicate::LabelContains { target_id, text } => {
            out.push(WAIT_LABEL_CONTAINS);
            put_u32(out, *target_id);
            put_str(out, text)?;
        }
        WaitPredicate::ValueEquals { target_id, text } => {
            out.push(WAIT_VALUE_EQUALS);
            put_u32(out, *target_id);
            put_str(out, text)?;
        }
        WaitPredicate::SeqChanged { min_seq } => {
            out.push(WAIT_SEQ_CHANGED);
            put_u64(out, *min_seq);
        }
        WaitPredicate::DhashChanged {
            target_id,
            prev_dhash,
        } => {
            out.push(WAIT_DHASH_CHANGED);
            put_u32(out, *target_id);
            put_u64(out, *prev_dhash);
        }
    }
    Ok(())
}

fn put_action_step(out: &mut Vec<u8>, s: &ActionStep) -> Result<(), WireError> {
    if let Some(m) = s.modifiers {
        if (m & !VALID_MODIFIERS) != 0 {
            return Err(WireError::CorruptData("unknown modifier flag bits"));
        }
    }
    put_str(out, &s.action)?;
    put_u32(out, s.target_id);
    let mut flags = 0u16;
    if s.text.is_some() {
        flags |= 1 << 0;
    }
    if s.delta_y.is_some() {
        flags |= 1 << 1;
    }
    if s.vk.is_some() {
        flags |= 1 << 2;
    }
    if s.label.is_some() {
        flags |= 1 << 3;
    }
    if s.action_result.is_some() {
        flags |= 1 << 4;
    }
    if s.expected_seq.is_some() {
        flags |= 1 << 5;
    }
    if s.expected_dhash.is_some() {
        flags |= 1 << 6;
    }
    if s.humanize.is_some() {
        flags |= 1 << 7;
    }
    if s.verify_ms.is_some() {
        flags |= 1 << 8;
    }
    if s.key_code.is_some() {
        flags |= 1 << 9;
    }
    if s.hid_usage.is_some() {
        flags |= 1 << 10;
    }
    if s.modifiers.is_some() {
        flags |= 1 << 11;
    }
    if s.to_target_id.is_some() {
        flags |= 1 << 12;
    }
    if s.wait_until.is_some() {
        flags |= 1 << 13;
    }
    if s.wait_timeout_ms.is_some() {
        flags |= 1 << 14;
    }
    out.extend_from_slice(&flags.to_le_bytes());
    if let Some(ref v) = s.text {
        put_str(out, v)?;
    }
    if let Some(v) = s.delta_y {
        put_i32(out, v);
    }
    if let Some(v) = s.vk {
        out.extend_from_slice(&v.to_le_bytes());
    }
    if let Some(ref v) = s.label {
        put_str(out, v)?;
    }
    if let Some(ref v) = s.action_result {
        put_str(out, v)?;
    }
    if let Some(v) = s.expected_seq {
        put_u64(out, v);
    }
    if let Some(v) = s.expected_dhash {
        put_u64(out, v);
    }
    if let Some(v) = s.humanize {
        out.push(u8::from(v));
    }
    if let Some(v) = s.verify_ms {
        out.extend_from_slice(&v.to_le_bytes());
    }
    if let Some(ref v) = s.key_code {
        put_str(out, v)?;
    }
    if let Some(v) = s.hid_usage {
        out.extend_from_slice(&v.to_le_bytes());
    }
    if let Some(v) = s.modifiers {
        out.push(v);
    }
    if let Some(v) = s.to_target_id {
        put_u32(out, v);
    }
    if let Some(ref pred) = s.wait_until {
        put_wait_predicate(out, pred)?;
    }
    if let Some(v) = s.wait_timeout_ms {
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(())
}

fn put_taint(out: &mut Vec<u8>, t: Taint) {
    out.push(match t.integrity {
        IntegrityLevel::Trusted => 0,
        IntegrityLevel::Untrusted => 1,
    });
    out.push(match t.confidentiality {
        ConfidentialityLevel::Public => 0,
        ConfidentialityLevel::Internal => 1,
        ConfidentialityLevel::Secret => 2,
    });
}

fn node_type_to_u8(nt: &NodeType) -> u8 {
    match nt {
        NodeType::Container => 0,
        NodeType::Button => 1,
        NodeType::InputField => 2,
        NodeType::Text => 3,
        NodeType::Image => 4,
        NodeType::List => 5,
        NodeType::Icon => 6,
    }
}

fn u8_to_node_type(v: u8) -> Result<NodeType, WireError> {
    match v {
        0 => Ok(NodeType::Container),
        1 => Ok(NodeType::Button),
        2 => Ok(NodeType::InputField),
        3 => Ok(NodeType::Text),
        4 => Ok(NodeType::Image),
        5 => Ok(NodeType::List),
        6 => Ok(NodeType::Icon),
        _ => Err(WireError::InvalidEnum(v)),
    }
}

fn pack_opt_bool_bits(bits: &mut u16, shift: u8, v: Option<bool>) {
    if let Some(b) = v {
        *bits |= 1u16 << shift;
        if b {
            *bits |= 1u16 << (shift + 1);
        }
    }
}

fn unpack_opt_bool_bits(bits: u16, shift: u8) -> Result<Option<bool>, WireError> {
    let present = (bits & (1u16 << shift)) != 0;
    let value = (bits & (1u16 << (shift + 1))) != 0;
    if !present && value {
        return Err(WireError::CorruptData(
            "non-canonical unset state bit value",
        ));
    }
    Ok(if present { Some(value) } else { None })
}

struct StringPool<'a> {
    list: Vec<&'a str>,
    map: HashMap<&'a str, u32>,
}

impl<'a> StringPool<'a> {
    fn new() -> Self {
        Self {
            list: Vec::new(),
            map: HashMap::new(),
        }
    }

    fn intern(&mut self, s: &'a Option<String>) -> Result<u32, WireError> {
        let Some(text) = s.as_deref() else {
            return Ok(u32::MAX);
        };
        if let Some(&idx) = self.map.get(text) {
            return Ok(idx);
        }
        if self.list.len() >= MAX_STRING_POOL {
            return Err(WireError::LimitExceeded(
                "string pool exceeds MAX_STRING_POOL",
            ));
        }
        let idx = checked_u32(self.list.len(), "string pool")?;
        self.list.push(text);
        self.map.insert(text, idx);
        Ok(idx)
    }
}

fn put_flat_subtree(out: &mut Vec<u8>, root: &SceneNode) -> Result<(), WireError> {
    struct Entry<'a> {
        parent_idx: i32,
        node: &'a SceneNode,
    }

    // Iterative pre-order flatten with strict depth and node-count bounds.
    let mut entries: Vec<Entry<'_>> = Vec::new();
    let mut stack: Vec<(&SceneNode, i32, usize)> = vec![(root, -1, 0)];
    while let Some((node, parent_idx, depth)) = stack.pop() {
        if depth > MAX_TREE_DEPTH {
            return Err(WireError::LimitExceeded(
                "tree depth exceeds MAX_TREE_DEPTH",
            ));
        }
        if entries.len() >= MAX_NODES {
            return Err(WireError::LimitExceeded("node count exceeds MAX_NODES"));
        }
        let my_idx = i32::try_from(entries.len())
            .map_err(|_| WireError::LimitExceeded("node index overflow"))?;
        entries.push(Entry { parent_idx, node });
        for c in node.children.iter().rev() {
            stack.push((c, my_idx, depth + 1));
        }
    }

    let mut pool = StringPool::new();
    let mut str_indices = Vec::with_capacity(entries.len());
    for e in &entries {
        let n = e.node;
        str_indices.push([
            pool.intern(&n.label)?,
            pool.intern(&n.value)?,
            pool.intern(&n.source)?,
            pool.intern(&n.class_name)?,
            pool.intern(&n.phash)?,
            pool.intern(&n.color)?,
            pool.intern(&n.color_hex)?,
        ]);
    }

    put_u32(out, checked_u32(pool.list.len(), "string pool")?);
    for s in pool.list {
        put_str(out, s)?;
    }

    put_u32(out, checked_u32(entries.len(), "node count")?);
    for (i, e) in entries.iter().enumerate() {
        let n = e.node;
        put_u32(out, n.id);
        put_i32(out, e.parent_idx);
        out.push(node_type_to_u8(&n.node_type));

        let mut state_bits = 0u16;
        pack_opt_bool_bits(&mut state_bits, 0, n.focused);
        pack_opt_bool_bits(&mut state_bits, 2, n.interactable);
        pack_opt_bool_bits(&mut state_bits, 4, n.disabled);
        pack_opt_bool_bits(&mut state_bits, 6, n.hovered);
        pack_opt_bool_bits(&mut state_bits, 8, n.pressed);
        pack_opt_bool_bits(&mut state_bits, 10, n.animating);
        if n.velocity.is_some() {
            state_bits |= 1 << 12;
        }
        if n.motion.is_some() {
            state_bits |= 1 << 13;
        }
        if n.taint.is_some() {
            state_bits |= 1 << 14;
        }
        out.extend_from_slice(&state_bits.to_le_bytes());

        for coord in n.bounds {
            put_i32(out, coord);
        }
        let vel = n.velocity.unwrap_or([0, 0]);
        out.extend_from_slice(&vel[0].to_le_bytes());
        out.extend_from_slice(&vel[1].to_le_bytes());
        out.push(n.motion.unwrap_or(0));
        if let Some(t) = n.taint {
            put_taint(out, t);
        }

        for idx in str_indices[i] {
            put_u32(out, idx);
        }
    }

    Ok(())
}

fn put_patch(out: &mut Vec<u8>, p: &NodePatch) -> Result<(), WireError> {
    if (p.dirty_mask & !NodePatch::VALID_DIRTY_MASK) != 0 {
        return Err(WireError::CorruptData("unknown patch dirty_mask bits"));
    }
    let mut mask = p.dirty_mask;
    if p.bounds.is_some() {
        mask |= NodePatch::DIRTY_BOUNDS;
    }
    if p.node_type.is_some() {
        mask |= NodePatch::DIRTY_TYPE;
    }
    if p.label.is_some() {
        mask |= NodePatch::DIRTY_LABEL;
    }
    if p.value.is_some() {
        mask |= NodePatch::DIRTY_VALUE;
    }
    if p.focused.is_some() {
        mask |= NodePatch::DIRTY_FOCUSED;
    }
    if p.interactable.is_some() {
        mask |= NodePatch::DIRTY_INTERACTABLE;
    }
    if p.disabled.is_some() {
        mask |= NodePatch::DIRTY_DISABLED;
    }
    if p.source.is_some() {
        mask |= NodePatch::DIRTY_SOURCE;
    }
    if p.class_name.is_some() {
        mask |= NodePatch::DIRTY_CLASS_NAME;
    }
    if p.phash.is_some() {
        mask |= NodePatch::DIRTY_PHASH;
    }
    if p.color.is_some() {
        mask |= NodePatch::DIRTY_COLOR;
    }
    if p.color_hex.is_some() {
        mask |= NodePatch::DIRTY_COLOR_HEX;
    }
    if p.hovered.is_some() {
        mask |= NodePatch::DIRTY_HOVERED;
    }
    if p.pressed.is_some() {
        mask |= NodePatch::DIRTY_PRESSED;
    }
    if p.animating.is_some() {
        mask |= NodePatch::DIRTY_ANIMATING;
    }
    if p.velocity.is_some() {
        mask |= NodePatch::DIRTY_VELOCITY;
    }
    if p.motion.is_some() {
        mask |= NodePatch::DIRTY_MOTION;
    }
    if p.taint.is_some() {
        mask |= NodePatch::DIRTY_TAINT;
    }

    put_u32(out, mask);
    if mask & NodePatch::DIRTY_BOUNDS != 0 {
        let b = p.bounds.unwrap_or([0; 4]);
        for c in b {
            put_i32(out, c);
        }
    }
    if mask & NodePatch::DIRTY_TYPE != 0 {
        out.push(node_type_to_u8(
            p.node_type.as_ref().unwrap_or(&NodeType::Container),
        ));
    }
    if mask & NodePatch::DIRTY_LABEL != 0 {
        put_opt_str(out, &p.label)?;
    }
    if mask & NodePatch::DIRTY_VALUE != 0 {
        put_opt_str(out, &p.value)?;
    }
    if mask & NodePatch::DIRTY_FOCUSED != 0 {
        put_opt_bool(out, p.focused);
    }
    if mask & NodePatch::DIRTY_INTERACTABLE != 0 {
        put_opt_bool(out, p.interactable);
    }
    if mask & NodePatch::DIRTY_DISABLED != 0 {
        put_opt_bool(out, p.disabled);
    }
    if mask & NodePatch::DIRTY_SOURCE != 0 {
        put_opt_str(out, &p.source)?;
    }
    if mask & NodePatch::DIRTY_CLASS_NAME != 0 {
        put_opt_str(out, &p.class_name)?;
    }
    if mask & NodePatch::DIRTY_PHASH != 0 {
        put_opt_str(out, &p.phash)?;
    }
    if mask & NodePatch::DIRTY_COLOR != 0 {
        put_opt_str(out, &p.color)?;
    }
    if mask & NodePatch::DIRTY_COLOR_HEX != 0 {
        put_opt_str(out, &p.color_hex)?;
    }
    if mask & NodePatch::DIRTY_HOVERED != 0 {
        put_opt_bool(out, p.hovered);
    }
    if mask & NodePatch::DIRTY_PRESSED != 0 {
        put_opt_bool(out, p.pressed);
    }
    if mask & NodePatch::DIRTY_ANIMATING != 0 {
        put_opt_bool(out, p.animating);
    }
    if mask & NodePatch::DIRTY_VELOCITY != 0 {
        match p.velocity {
            Some([vx, vy]) => {
                out.push(1);
                out.extend_from_slice(&vx.to_le_bytes());
                out.extend_from_slice(&vy.to_le_bytes());
            }
            None => out.push(0),
        }
    }
    if mask & NodePatch::DIRTY_MOTION != 0 {
        match p.motion {
            Some(v) => {
                out.push(1);
                out.push(v);
            }
            None => out.push(0),
        }
    }
    if mask & NodePatch::DIRTY_TAINT != 0 {
        match p.taint {
            Some(t) => {
                out.push(1);
                put_taint(out, t);
            }
            None => out.push(0),
        }
    }
    Ok(())
}

// ── Decoding Helpers ─────────────────────────────────────────────────────────

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    decoded_bytes: usize,
}

impl<'a> Reader<'a> {
    fn account_bytes(&mut self, n: usize) -> Result<(), WireError> {
        self.decoded_bytes = self
            .decoded_bytes
            .checked_add(n)
            .ok_or(WireError::LimitExceeded("decoded bytes overflow"))?;
        if self.decoded_bytes > MAX_DECODED_BYTES {
            return Err(WireError::LimitExceeded(
                "decoded bytes exceed MAX_DECODED_BYTES",
            ));
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.pos.saturating_add(n) > self.buf.len() {
            return Err(WireError::TooShort);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn get_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn get_bool(&mut self) -> Result<bool, WireError> {
        match self.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(WireError::InvalidEnum(other)),
        }
    }

    fn get_u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn get_i16(&mut self) -> Result<i16, WireError> {
        Ok(i16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn get_u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn get_i32(&mut self) -> Result<i32, WireError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn get_u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn get_f32(&mut self) -> Result<f32, WireError> {
        Ok(f32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn get_str(&mut self) -> Result<String, WireError> {
        let len = self.get_u32()? as usize;
        self.account_bytes(len)?;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(|s| s.to_string())
            .map_err(|_| WireError::InvalidUtf8)
    }

    fn get_opt_str(&mut self) -> Result<Option<String>, WireError> {
        match self.get_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.get_str()?)),
            other => Err(WireError::InvalidEnum(other)),
        }
    }

    fn get_opt_bool(&mut self) -> Result<Option<bool>, WireError> {
        match self.get_u8()? {
            0 => Ok(None),
            1 => Ok(Some(false)),
            2 => Ok(Some(true)),
            other => Err(WireError::InvalidEnum(other)),
        }
    }

    fn get_taint(&mut self) -> Result<Taint, WireError> {
        let integrity = match self.get_u8()? {
            0 => IntegrityLevel::Trusted,
            1 => IntegrityLevel::Untrusted,
            other => return Err(WireError::InvalidEnum(other)),
        };
        let confidentiality = match self.get_u8()? {
            0 => ConfidentialityLevel::Public,
            1 => ConfidentialityLevel::Internal,
            2 => ConfidentialityLevel::Secret,
            other => return Err(WireError::InvalidEnum(other)),
        };
        Ok(Taint {
            integrity,
            confidentiality,
        })
    }

    fn get_viewport(&mut self) -> Result<Viewport, WireError> {
        let origin_x = self.get_i32()?;
        let origin_y = self.get_i32()?;
        let width = self.get_u32()?;
        let height = self.get_u32()?;
        let scale_factor = self.get_f32()?;
        if !scale_factor.is_finite() || scale_factor <= 0.0 {
            return Err(WireError::CorruptData("invalid viewport scale_factor"));
        }
        Ok(Viewport {
            origin_x,
            origin_y,
            width,
            height,
            scale_factor,
        })
    }

    fn resolve_pool_str(
        &mut self,
        strings: &[String],
        idx: u32,
    ) -> Result<Option<String>, WireError> {
        if idx == u32::MAX {
            Ok(None)
        } else {
            let s = strings
                .get(idx as usize)
                .ok_or(WireError::CorruptData("string index out of bounds"))?;
            self.account_bytes(s.len())?;
            Ok(Some(s.clone()))
        }
    }

    fn get_flat_subtree(&mut self) -> Result<SceneNode, WireError> {
        let str_count = self.get_u32()? as usize;
        if str_count > MAX_STRING_POOL {
            return Err(WireError::LimitExceeded(
                "string pool exceeds MAX_STRING_POOL",
            ));
        }
        let mut strings = Vec::with_capacity(str_count.min(4096));
        for _ in 0..str_count {
            strings.push(self.get_str()?);
        }

        let node_count = self.get_u32()? as usize;
        if node_count == 0 {
            return Err(WireError::CorruptData("empty flat node table"));
        }
        if node_count > MAX_NODES {
            return Err(WireError::LimitExceeded("node count exceeds MAX_NODES"));
        }
        self.account_bytes(node_count.saturating_mul(std::mem::size_of::<SceneNode>()))?;

        let mut nodes: Vec<(i32, SceneNode)> = Vec::with_capacity(node_count.min(4096));
        let mut depths: Vec<usize> = Vec::with_capacity(node_count.min(4096));

        for i in 0..node_count {
            let id = self.get_u32()?;
            let parent_idx = self.get_i32()?;
            if i == 0 {
                if parent_idx != -1 {
                    return Err(WireError::CorruptData("root node parent_idx must be -1"));
                }
                depths.push(0);
            } else {
                if parent_idx < 0 || (parent_idx as usize) >= i {
                    return Err(WireError::CorruptData("invalid parent index"));
                }
                let d = depths[parent_idx as usize] + 1;
                if d > MAX_TREE_DEPTH {
                    return Err(WireError::LimitExceeded(
                        "tree depth exceeds MAX_TREE_DEPTH",
                    ));
                }
                depths.push(d);
            }

            let node_type = u8_to_node_type(self.get_u8()?)?;
            let state_bits = self.get_u16()?;
            if (state_bits & !VALID_STATE_BITS) != 0 {
                return Err(WireError::CorruptData("unknown state_bits flag"));
            }
            let focused = unpack_opt_bool_bits(state_bits, 0)?;
            let interactable = unpack_opt_bool_bits(state_bits, 2)?;
            let disabled = unpack_opt_bool_bits(state_bits, 4)?;
            let hovered = unpack_opt_bool_bits(state_bits, 6)?;
            let pressed = unpack_opt_bool_bits(state_bits, 8)?;
            let animating = unpack_opt_bool_bits(state_bits, 10)?;

            let bounds = [
                self.get_i32()?,
                self.get_i32()?,
                self.get_i32()?,
                self.get_i32()?,
            ];
            let vx = self.get_i16()?;
            let vy = self.get_i16()?;
            let motion_val = self.get_u8()?;

            let velocity = if state_bits & (1 << 12) != 0 {
                Some([vx, vy])
            } else {
                if vx != 0 || vy != 0 {
                    return Err(WireError::CorruptData("non-zero velocity without flag"));
                }
                None
            };
            let motion = if state_bits & (1 << 13) != 0 {
                Some(motion_val)
            } else {
                if motion_val != 0 {
                    return Err(WireError::CorruptData("non-zero motion without flag"));
                }
                None
            };
            let taint = if state_bits & (1 << 14) != 0 {
                Some(self.get_taint()?)
            } else {
                None
            };

            let label_idx = self.get_u32()?;
            let value_idx = self.get_u32()?;
            let source_idx = self.get_u32()?;
            let class_name_idx = self.get_u32()?;
            let phash_idx = self.get_u32()?;
            let color_idx = self.get_u32()?;
            let color_hex_idx = self.get_u32()?;

            let label = self.resolve_pool_str(&strings, label_idx)?;
            let value = self.resolve_pool_str(&strings, value_idx)?;
            let source = self.resolve_pool_str(&strings, source_idx)?;
            let class_name = self.resolve_pool_str(&strings, class_name_idx)?;
            let phash = self.resolve_pool_str(&strings, phash_idx)?;
            let color = self.resolve_pool_str(&strings, color_idx)?;
            let color_hex = self.resolve_pool_str(&strings, color_hex_idx)?;

            let node = SceneNode {
                id,
                node_type,
                bounds,
                label,
                value,
                focused,
                interactable,
                disabled,
                hovered,
                pressed,
                animating,
                velocity,
                motion,
                taint,
                children: Vec::new(),
                source,
                class_name,
                phash,
                color,
                color_hex,
            };
            nodes.push((parent_idx, node));
        }

        // Reverse-order attachment guarantees parent_idx < current index in pre-order table.
        for i in (1..nodes.len()).rev() {
            let (parent_idx, node) = nodes.swap_remove(i);
            nodes[parent_idx as usize].1.children.push(node);
        }

        // Iterative child reversal back into original pre-order sequence (zero recursion).
        let (_, mut root) = nodes.into_iter().next().unwrap();
        let mut stack: Vec<&mut SceneNode> = vec![&mut root];
        while let Some(n) = stack.pop() {
            n.children.reverse();
            for c in &mut n.children {
                stack.push(c);
            }
        }
        Ok(root)
    }

    fn get_patch(&mut self) -> Result<NodePatch, WireError> {
        let mask = self.get_u32()?;
        if (mask & !NodePatch::VALID_DIRTY_MASK) != 0 {
            return Err(WireError::CorruptData("unknown patch dirty_mask bits"));
        }
        let mut p = NodePatch {
            dirty_mask: mask,
            ..Default::default()
        };
        if mask & NodePatch::DIRTY_BOUNDS != 0 {
            p.bounds = Some([
                self.get_i32()?,
                self.get_i32()?,
                self.get_i32()?,
                self.get_i32()?,
            ]);
        }
        if mask & NodePatch::DIRTY_TYPE != 0 {
            p.node_type = Some(u8_to_node_type(self.get_u8()?)?);
        }
        if mask & NodePatch::DIRTY_LABEL != 0 {
            p.label = self.get_opt_str()?;
        }
        if mask & NodePatch::DIRTY_VALUE != 0 {
            p.value = self.get_opt_str()?;
        }
        if mask & NodePatch::DIRTY_FOCUSED != 0 {
            p.focused = self.get_opt_bool()?;
        }
        if mask & NodePatch::DIRTY_INTERACTABLE != 0 {
            p.interactable = self.get_opt_bool()?;
        }
        if mask & NodePatch::DIRTY_DISABLED != 0 {
            p.disabled = self.get_opt_bool()?;
        }
        if mask & NodePatch::DIRTY_SOURCE != 0 {
            p.source = self.get_opt_str()?;
        }
        if mask & NodePatch::DIRTY_CLASS_NAME != 0 {
            p.class_name = self.get_opt_str()?;
        }
        if mask & NodePatch::DIRTY_PHASH != 0 {
            p.phash = self.get_opt_str()?;
        }
        if mask & NodePatch::DIRTY_COLOR != 0 {
            p.color = self.get_opt_str()?;
        }
        if mask & NodePatch::DIRTY_COLOR_HEX != 0 {
            p.color_hex = self.get_opt_str()?;
        }
        if mask & NodePatch::DIRTY_HOVERED != 0 {
            p.hovered = self.get_opt_bool()?;
        }
        if mask & NodePatch::DIRTY_PRESSED != 0 {
            p.pressed = self.get_opt_bool()?;
        }
        if mask & NodePatch::DIRTY_ANIMATING != 0 {
            p.animating = self.get_opt_bool()?;
        }
        if mask & NodePatch::DIRTY_VELOCITY != 0 {
            p.velocity = match self.get_u8()? {
                0 => None,
                1 => Some([self.get_i16()?, self.get_i16()?]),
                other => return Err(WireError::InvalidEnum(other)),
            };
        }
        if mask & NodePatch::DIRTY_MOTION != 0 {
            p.motion = match self.get_u8()? {
                0 => None,
                1 => Some(self.get_u8()?),
                other => return Err(WireError::InvalidEnum(other)),
            };
        }
        if mask & NodePatch::DIRTY_TAINT != 0 {
            p.taint = match self.get_u8()? {
                0 => None,
                1 => Some(self.get_taint()?),
                other => return Err(WireError::InvalidEnum(other)),
            };
        }
        Ok(p)
    }

    fn get_wait_predicate(&mut self) -> Result<WaitPredicate, WireError> {
        match self.get_u8()? {
            WAIT_NONE => Ok(WaitPredicate::None),
            WAIT_NODE_EXISTS => Ok(WaitPredicate::NodeExists {
                target_id: self.get_u32()?,
            }),
            WAIT_NODE_GONE => Ok(WaitPredicate::NodeGone {
                target_id: self.get_u32()?,
            }),
            WAIT_LABEL_CONTAINS => Ok(WaitPredicate::LabelContains {
                target_id: self.get_u32()?,
                text: self.get_str()?,
            }),
            WAIT_VALUE_EQUALS => Ok(WaitPredicate::ValueEquals {
                target_id: self.get_u32()?,
                text: self.get_str()?,
            }),
            WAIT_SEQ_CHANGED => Ok(WaitPredicate::SeqChanged {
                min_seq: self.get_u64()?,
            }),
            WAIT_DHASH_CHANGED => Ok(WaitPredicate::DhashChanged {
                target_id: self.get_u32()?,
                prev_dhash: self.get_u64()?,
            }),
            other => Err(WireError::InvalidEnum(other)),
        }
    }

    fn get_action_step(&mut self) -> Result<ActionStep, WireError> {
        let action = self.get_str()?;
        let target_id = self.get_u32()?;
        let flags = self.get_u16()?;
        if (flags & !VALID_STEP_FLAGS) != 0 {
            return Err(WireError::CorruptData("unknown action step flag bits"));
        }
        let text = if flags & (1 << 0) != 0 {
            Some(self.get_str()?)
        } else {
            None
        };
        let delta_y = if flags & (1 << 1) != 0 {
            Some(self.get_i32()?)
        } else {
            None
        };
        let vk = if flags & (1 << 2) != 0 {
            Some(self.get_u16()?)
        } else {
            None
        };
        let label = if flags & (1 << 3) != 0 {
            Some(self.get_str()?)
        } else {
            None
        };
        let action_result = if flags & (1 << 4) != 0 {
            Some(self.get_str()?)
        } else {
            None
        };
        let expected_seq = if flags & (1 << 5) != 0 {
            Some(self.get_u64()?)
        } else {
            None
        };
        let expected_dhash = if flags & (1 << 6) != 0 {
            Some(self.get_u64()?)
        } else {
            None
        };
        let humanize = if flags & (1 << 7) != 0 {
            Some(self.get_bool()?)
        } else {
            None
        };
        let verify_ms = if flags & (1 << 8) != 0 {
            Some(self.get_u16()?)
        } else {
            None
        };
        let key_code = if flags & (1 << 9) != 0 {
            Some(self.get_str()?)
        } else {
            None
        };
        let hid_usage = if flags & (1 << 10) != 0 {
            Some(self.get_u16()?)
        } else {
            None
        };
        let modifiers = if flags & (1 << 11) != 0 {
            let m = self.get_u8()?;
            if (m & !VALID_MODIFIERS) != 0 {
                return Err(WireError::CorruptData("unknown modifier flag bits"));
            }
            Some(m)
        } else {
            None
        };
        let to_target_id = if flags & (1 << 12) != 0 {
            Some(self.get_u32()?)
        } else {
            None
        };
        let wait_until = if flags & (1 << 13) != 0 {
            Some(self.get_wait_predicate()?)
        } else {
            None
        };
        let wait_timeout_ms = if flags & (1 << 14) != 0 {
            Some(self.get_u16()?)
        } else {
            None
        };
        Ok(ActionStep {
            action,
            target_id,
            text,
            delta_y,
            vk,
            label,
            action_result,
            expected_seq,
            expected_dhash,
            humanize,
            verify_ms,
            key_code,
            hid_usage,
            modifiers,
            to_target_id,
            wait_until,
            wait_timeout_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PROTOCOL_VERSION;

    fn sample_node() -> SceneNode {
        let mut child = SceneNode::container(100, [-500, 100, -300, 140]);
        child.node_type = NodeType::Button;
        child.label = Some("Save".into());
        child.focused = Some(true);
        child.hovered = Some(true);
        child.pressed = Some(false);
        child.animating = Some(true);
        child.velocity = Some([-4, 8]);
        child.motion = Some(77);
        child.taint = Some(Taint::new(
            IntegrityLevel::Untrusted,
            ConfidentialityLevel::Internal,
        ));
        child.source = Some("ocr".into());
        child.color = Some("blue".into());
        child.color_hex = Some("#0000FF".into());
        child
    }

    #[test]
    fn test_binary_roundtrip_all_variants() {
        let child = sample_node();
        let mut root = SceneNode::container(0, [-1920, 0, 1920, 1080]);
        root.taint = Some(Taint::new(
            IntegrityLevel::Trusted,
            ConfidentialityLevel::Public,
        ));
        root.children.push(child.clone());

        let sg = SceneGraph::new(
            42,
            1_700_000_000,
            Viewport::with_origin(-1920, 0, 3840, 1080, 1.5),
            Some("Editor".into()),
            root,
        );

        let messages = vec![
            IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec!["binary".into(), "deltas".into()],
                mode: CapabilityMode::Assist,
                token: Some("0123456789abcdef".into()),
                codec: Some("binary".into()),
            },
            IpcMessage::HandshakeAck {
                viewport: Viewport::with_origin(-1920, 0, 3840, 1080, 1.5),
                mode: CapabilityMode::Assist,
                codec: "binary".into(),
                ok: true,
                error: None,
            },
            IpcMessage::Snapshot(sg),
            IpcMessage::Diff(DiffFrame::with_meta(
                43,
                42,
                Some(Viewport::with_origin(0, 0, 1920, 1080, 1.25)),
                Some("Browser".into()),
                vec![
                    Mutation::Insert {
                        parent_id: 0,
                        node: child,
                    },
                    Mutation::Remove { id: 99 },
                    Mutation::Reparent {
                        id: 100,
                        new_parent_id: 200,
                        index: 2,
                    },
                    Mutation::MoveBatch {
                        dx: 0,
                        dy: -60,
                        ids: vec![10, 11, 12],
                    },
                    Mutation::Update {
                        id: 100,
                        patch: NodePatch {
                            dirty_mask: NodePatch::DIRTY_FOCUSED
                                | NodePatch::DIRTY_LABEL
                                | NodePatch::DIRTY_TAINT,
                            focused: None,
                            label: Some("Saved".into()),
                            taint: Some(Taint::new(
                                IntegrityLevel::Trusted,
                                ConfidentialityLevel::Secret,
                            )),
                            ..Default::default()
                        },
                    },
                ],
            )),
            IpcMessage::Heartbeat {
                seq: 44,
                timestamp_us: 1_700_050_000,
            },
            IpcMessage::Action {
                req_id: 7,
                action: "CLICK".into(),
                target_id: 100,
                text: None,
                delta_y: None,
                vk: None,
                label: Some("Save".into()),
                action_result: None,
                expected_seq: Some(43),
                expected_dhash: Some(0xdeadbeef),
                humanize: Some(false),
                verify_ms: Some(80),
                key_code: Some("Enter".into()),
                hid_usage: Some(0x28),
                modifiers: Some(0b0010),
                to_target_id: Some(200),
            },
            IpcMessage::ActionBatch {
                req_id: 8,
                stop_on_error: true,
                stop_on_dhash_drift: true,
                expected_seq: Some(43),
                steps: vec![ActionStep {
                    action: "HOTKEY".into(),
                    target_id: 100,
                    text: None,
                    delta_y: None,
                    vk: None,
                    label: None,
                    action_result: None,
                    expected_seq: Some(43),
                    expected_dhash: Some(0xdeadbeef),
                    humanize: Some(false),
                    verify_ms: None,
                    key_code: Some("KeyS".into()),
                    hid_usage: None,
                    modifiers: Some(0b0010),
                    to_target_id: None,
                    wait_until: Some(WaitPredicate::LabelContains {
                        target_id: 100,
                        text: "Saved".into(),
                    }),
                    wait_timeout_ms: Some(500),
                }],
            },
            IpcMessage::ActionBatchResult {
                req_id: 8,
                ok: true,
                completed: 1,
                simulated: true,
                results: vec![BatchStepResult {
                    index: 0,
                    action: "HOTKEY".into(),
                    target_id: 100,
                    route: "DIRECT".into(),
                    ok: true,
                    simulated: true,
                    error: None,
                }],
                error: None,
            },
            IpcMessage::CropQuery {
                req_id: 9,
                target_id: Some(100),
                rect: Some([0, 0, 2, 2]),
                target_dpi: Some(1.0),
                expected_seq: Some(43),
                format: CropFormat::Bgra8,
            },
            IpcMessage::CropResult {
                req_id: 9,
                ok: true,
                seq: 43,
                rect: [0, 0, 2, 2],
                width: 2,
                height: 2,
                format: CropFormat::Bgra8,
                zero_copy: true,
                pixels: vec![0x11; 16],
                error: None,
            },
            IpcMessage::ChannelCmd {
                req_id: 10,
                kind: ChannelKind::FsRead,
                program: None,
                args: vec![],
                path: Some("README.md".into()),
                max_bytes: Some(4096),
                timeout_ms: Some(1000),
                source_node_id: Some(100),
                taint: Some(Taint::new(
                    IntegrityLevel::Trusted,
                    ConfidentialityLevel::Public,
                )),
            },
            IpcMessage::ChannelResult {
                req_id: 10,
                kind: ChannelKind::FsRead,
                ok: true,
                simulated: false,
                exit_code: Some(0),
                stdout: b"ok".to_vec(),
                stderr: Vec::new(),
                truncated: false,
                error: None,
            },
            IpcMessage::ActionResult {
                req_id: 7,
                action: "CLICK".into(),
                target_id: 100,
                route: "DIRECT".into(),
                ok: true,
                simulated: true,
                error: None,
            },
            IpcMessage::ActionVerified {
                req_id: 7,
                action: "CLICK".into(),
                target_id: 100,
                ok: true,
                caused_deltas: 2,
                target_changed: true,
                seq: 44,
                error: None,
            },
        ];

        for msg in messages {
            let bytes = encode_ipc_binary(&msg).expect("encode failed");
            assert!(is_ai2pc_binary(&bytes));
            let decoded = decode_ipc_binary(&bytes).expect("decode failed");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn test_binary_corrupt_header_and_canonical_rejections() {
        assert_eq!(decode_ipc_binary(&[0, 1, 2]), Err(WireError::TooShort));
        assert_eq!(
            decode_ipc_binary(b"VACT\x03\x08\x00\x00"),
            Err(WireError::BadMagic)
        );
        assert_eq!(
            decode_ipc_binary(b"A2PC\x02\x08\x00\x00"),
            Err(WireError::UnsupportedVersion(2))
        );
        // Non-zero reserved header bytes
        assert_eq!(
            decode_ipc_binary(b"A2PC\x03\x08\x01\x00"),
            Err(WireError::CorruptData("non-zero reserved header bytes"))
        );

        // Trailing bytes rejected
        let mut hb = encode_ipc_binary(&IpcMessage::Heartbeat {
            seq: 1,
            timestamp_us: 2,
        })
        .unwrap();
        hb.push(0xAA);
        assert_eq!(decode_ipc_binary(&hb), Err(WireError::TrailingBytes));

        // Non-canonical bool (> 1) rejected
        let mut ar = encode_ipc_binary(&IpcMessage::ActionResult {
            req_id: 1,
            action: "CLICK".into(),
            target_id: 1,
            route: "DIRECT".into(),
            ok: true,
            simulated: false,
            error: None,
        })
        .unwrap();
        // Last 3 bytes are: ok(1), simulated(0), error_opt(0)
        let ok_pos = ar.len() - 3;
        ar[ok_pos] = 2;
        assert_eq!(decode_ipc_binary(&ar), Err(WireError::InvalidEnum(2)));

        // Non-finite or <= 0.0 scale_factor rejected on both encode & decode
        for bad_scale in [0.0f32, -1.0f32, f32::NAN, f32::INFINITY] {
            let bad_ack = IpcMessage::HandshakeAck {
                viewport: Viewport::new(1920, 1080, bad_scale),
                mode: CapabilityMode::Observe,
                codec: "binary".into(),
                ok: true,
                error: None,
            };
            assert!(encode_ipc_binary(&bad_ack).is_err());

            let mut good = encode_ipc_binary(&IpcMessage::HandshakeAck {
                viewport: Viewport::new(1920, 1080, 1.0),
                mode: CapabilityMode::Observe,
                codec: "binary".into(),
                ok: true,
                error: None,
            })
            .unwrap();
            // scale_factor starts at offset 8 + 16 = 24
            good[24..28].copy_from_slice(&bad_scale.to_le_bytes());
            assert_eq!(
                decode_ipc_binary(&good),
                Err(WireError::CorruptData("invalid viewport scale_factor"))
            );
        }
    }

    #[test]
    fn test_rejects_deep_tree_root_parent_and_string_pool_oom() {
        // Depth 129 (> MAX_TREE_DEPTH=128) rejected on encode
        let mut deep = SceneNode::container(200, [0, 0, 10, 10]);
        for i in (0..129u32).rev() {
            let mut parent = SceneNode::container(i, [0, 0, 10, 10]);
            parent.children.push(deep);
            deep = parent;
        }
        let sg = SceneGraph::new(1, 1, Viewport::new(100, 100, 1.0), None, deep);
        assert_eq!(
            encode_ipc_binary(&IpcMessage::Snapshot(sg)),
            Err(WireError::LimitExceeded(
                "tree depth exceeds MAX_TREE_DEPTH"
            ))
        );

        // nodes[0].parent_idx != -1 rejected on decode
        let mut snap = encode_ipc_binary(&IpcMessage::Snapshot(SceneGraph::new(
            1,
            1,
            Viewport::new(100, 100, 1.0),
            None,
            SceneNode::container(0, [0, 0, 100, 100]),
        )))
        .unwrap();
        // Find root node parent_idx: 8(hdr) + 4+9("AI2PC/3.0") + 16(seq,ts) + 20(vp) + 1(opt_aw) + 4(str_cnt=0) + 4(node_cnt=1) + 4(id)
        let parent_idx_off = 8 + 13 + 16 + 20 + 1 + 4 + 4 + 4;
        snap[parent_idx_off..parent_idx_off + 4].copy_from_slice(&0i32.to_le_bytes());
        assert_eq!(
            decode_ipc_binary(&snap),
            Err(WireError::CorruptData("root node parent_idx must be -1"))
        );

        // String-pool OOM amplification bomb: 1 big string referenced 7 times across 200 nodes -> > 32 MiB
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&MAGIC);
        bomb.push(WIRE_VERSION);
        bomb.push(KIND_SNAPSHOT);
        bomb.extend_from_slice(&0u16.to_le_bytes());
        put_str(&mut bomb, PROTOCOL_VERSION).unwrap();
        put_u64(&mut bomb, 1);
        put_u64(&mut bomb, 1);
        put_viewport(&mut bomb, &Viewport::new(100, 100, 1.0)).unwrap();
        bomb.push(0); // active_window = None
        put_u32(&mut bomb, 1); // 1 string in pool
        let big = "A".repeat(64 * 1024); // 64 KiB
        put_str(&mut bomb, &big).unwrap();
        let n = 100u32; // 100 nodes * 7 fields * 64 KiB = 44.8 MiB > 32 MiB
        put_u32(&mut bomb, n);
        for i in 0..n {
            put_u32(&mut bomb, i);
            put_i32(&mut bomb, if i == 0 { -1 } else { 0 });
            bomb.push(0); // Container
            bomb.extend_from_slice(&0u16.to_le_bytes()); // state_bits
            for _ in 0..4 {
                put_i32(&mut bomb, 0);
            }
            bomb.extend_from_slice(&0i16.to_le_bytes());
            bomb.extend_from_slice(&0i16.to_le_bytes());
            bomb.push(0); // motion
            for _ in 0..7 {
                put_u32(&mut bomb, 0); // all 7 fields point to string 0
            }
        }
        assert!(bomb.len() < MAX_FRAME_BYTES);
        assert_eq!(
            decode_ipc_binary(&bomb),
            Err(WireError::LimitExceeded(
                "decoded bytes exceed MAX_DECODED_BYTES"
            ))
        );
    }
}
