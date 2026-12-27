use serde::{Deserialize, Serialize};

use crate::{diff::DiffFrame, SceneGraph, Taint, Viewport};

/// Capability tier negotiated during `Handshake`.
///
/// Ordered monotonically from least privileged (`Observe`) to most privileged (`Act`).
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CapabilityMode {
    /// Read-only perception stream. Rejects all `Action` and `Learn` commands.
    #[default]
    Observe,
    /// Dry-run validation: checks `expected_seq`/`expected_dhash` and returns `simulated: true`.
    Plan,
    /// Authenticated assistive tier: requires valid bearer token; gates `Learn` and risky targets.
    Assist,
    /// Full autonomous OS injection: requires daemon `--allow-control` AND valid bearer token.
    Act,
}

fn default_codec() -> String {
    "binary".to_string()
}

fn default_true() -> bool {
    true
}

/// Inline predicate polled between steps of an [`IpcMessage::ActionBatch`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WaitPredicate {
    #[default]
    None,
    NodeExists {
        target_id: u32,
    },
    NodeGone {
        target_id: u32,
    },
    LabelContains {
        target_id: u32,
        text: String,
    },
    ValueEquals {
        target_id: u32,
        text: String,
    },
    SeqChanged {
        min_seq: u64,
    },
    DhashChanged {
        target_id: u32,
        prev_dhash: u64,
    },
}

/// Single step inside an [`IpcMessage::ActionBatch`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionStep {
    pub action: String,
    pub target_id: u32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub delta_y: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub vk: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub action_result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expected_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expected_dhash: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub humanize: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub verify_ms: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub key_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub hid_usage: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub modifiers: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub to_target_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub wait_until: Option<WaitPredicate>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub wait_timeout_ms: Option<u16>,
}

/// Per-step outcome returned inside [`IpcMessage::ActionBatchResult`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchStepResult {
    pub index: u16,
    pub action: String,
    pub target_id: u32,
    pub route: String,
    pub ok: bool,
    #[serde(default)]
    pub simulated: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
}

/// Pixel encoding for [`IpcMessage::CropResult`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CropFormat {
    #[default]
    Bgra8,
    Rgba8,
}

/// Capability-gated OS/CLI channel operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChannelKind {
    ExecRead,
    ExecWrite,
    FsRead,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpcMessage {
    Handshake {
        protocol: String,
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default)]
        mode: CapabilityMode,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        token: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        codec: Option<String>,
    },
    HandshakeAck {
        viewport: Viewport,
        #[serde(default)]
        mode: CapabilityMode,
        #[serde(default = "default_codec")]
        codec: String,
        #[serde(default = "default_true")]
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        error: Option<String>,
    },
    Snapshot(SceneGraph),
    Diff(DiffFrame),
    Heartbeat {
        seq: u64,
        timestamp_us: u64,
    },
    Action {
        #[serde(default)]
        req_id: u64,
        action: String,
        target_id: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        delta_y: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        vk: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        action_result: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_seq: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_dhash: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        humanize: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        verify_ms: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        key_code: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        hid_usage: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        modifiers: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        to_target_id: Option<u32>,
    },
    ActionResult {
        #[serde(default)]
        req_id: u64,
        action: String,
        target_id: u32,
        route: String,
        ok: bool,
        #[serde(default)]
        simulated: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    ActionVerified {
        #[serde(default)]
        req_id: u64,
        action: String,
        target_id: u32,
        ok: bool,
        caused_deltas: u32,
        target_changed: bool,
        seq: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    ActionBatch {
        #[serde(default)]
        req_id: u64,
        #[serde(default = "default_true")]
        stop_on_error: bool,
        #[serde(default = "default_true")]
        stop_on_dhash_drift: bool,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        expected_seq: Option<u64>,
        steps: Vec<ActionStep>,
    },
    ActionBatchResult {
        #[serde(default)]
        req_id: u64,
        ok: bool,
        completed: u16,
        #[serde(default)]
        simulated: bool,
        results: Vec<BatchStepResult>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        error: Option<String>,
    },
    CropQuery {
        #[serde(default)]
        req_id: u64,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        target_id: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        rect: Option<[i32; 4]>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        target_dpi: Option<f32>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        expected_seq: Option<u64>,
        #[serde(default)]
        format: CropFormat,
    },
    CropResult {
        #[serde(default)]
        req_id: u64,
        ok: bool,
        seq: u64,
        rect: [i32; 4],
        width: u32,
        height: u32,
        #[serde(default)]
        format: CropFormat,
        #[serde(default)]
        zero_copy: bool,
        #[serde(default)]
        pixels: Vec<u8>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        error: Option<String>,
    },
    ChannelCmd {
        #[serde(default)]
        req_id: u64,
        kind: ChannelKind,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        program: Option<String>,
        #[serde(default)]
        args: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        max_bytes: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        timeout_ms: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        source_node_id: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        taint: Option<Taint>,
    },
    ChannelResult {
        #[serde(default)]
        req_id: u64,
        kind: ChannelKind,
        ok: bool,
        #[serde(default)]
        simulated: bool,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        exit_code: Option<i32>,
        #[serde(default)]
        stdout: Vec<u8>,
        #[serde(default)]
        stderr: Vec<u8>,
        #[serde(default)]
        truncated: bool,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        error: Option<String>,
    },
}
