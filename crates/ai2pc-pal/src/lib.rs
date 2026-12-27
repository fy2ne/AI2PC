//! Cross-platform Platform Abstraction Layer (`ai2pc-pal`) for AI2PC.
//!
//! Defines the seven core OS boundaries used by `ai2pcd`:
//! - [`ScreenCapture`]
//! - [`ComputeBackend`]
//! - [`TextRecognizer`]
//! - [`AccessibilityBridge`]
//! - [`InputInjector`]
//! - [`IpcTransport`]
//! - [`KillSwitch`]
//!
//! Backends live under `windows`, `linux`, and `macos` gated by `target_os`.
//! Shared pure-Rust helpers ([`cpu_compute`] and [`keys_x11`]) compile and test
//! on every host.

use std::fmt;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use ai2pc_core::{BoundingBox, GpuBoxDesc, TextRegion};
use ai2pc_protocol::{NodeType, SceneGraph};

pub mod cpu_compute;
pub mod keys_x11;
#[cfg(unix)]
pub mod unix_ipc;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
pub use crate::linux as platform;
#[cfg(target_os = "macos")]
pub use crate::macos as platform;
#[cfg(target_os = "windows")]
pub use crate::windows as platform;

/// Cross-platform error kind returned by PAL backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PalErrorKind {
    WaitTimeout,
    AccessLost,
    Unsupported,
    Io,
    Other,
}

/// Error returned by PAL operations.
#[derive(Clone, Debug)]
pub struct PalError {
    pub kind: PalErrorKind,
    pub message: String,
}

impl PalError {
    pub fn new(kind: PalErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn other(message: impl Into<String>) -> Self {
        Self::new(PalErrorKind::Other, message)
    }

    pub fn is_wait_timeout(&self) -> bool {
        self.kind == PalErrorKind::WaitTimeout
    }

    pub fn is_access_lost(&self) -> bool {
        self.kind == PalErrorKind::AccessLost
    }
}

impl fmt::Display for PalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PalError {}

impl From<std::io::Error> for PalError {
    fn from(err: std::io::Error) -> Self {
        Self::new(PalErrorKind::Io, err.to_string())
    }
}

impl From<String> for PalError {
    fn from(msg: String) -> Self {
        Self::other(msg)
    }
}

pub type PalResult<T> = Result<T, PalError>;

/// Captured desktop frame in tightly packed BGRA8 row-major layout.
#[derive(Clone, Debug)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
    pub capture_us: u64,
}

/// Timing metrics for the OCR stage.
#[derive(Copy, Clone, Debug, Default)]
pub struct OcrTimings {
    pub candidate_count: usize,
    pub recognized_count: usize,
    pub crop_us: u64,
    pub ocr_us: u64,
    pub total_us: u64,
}

/// Extracted OS accessibility / window metadata for a UI element.
#[derive(Clone, Debug, Default)]
pub struct OsElementInfo {
    pub name: Option<String>,
    pub control_type: Option<NodeType>,
    pub class_name: Option<String>,
    pub automation_id: Option<String>,
    pub source: &'static str,
    pub interactable: Option<bool>,
}

impl OsElementInfo {
    pub fn is_empty(&self) -> bool {
        self.name.is_none() && self.control_type.is_none() && self.class_name.is_none()
    }
}

/// Information about a top-level running desktop application window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInfo {
    pub process_name: String,
    pub app_name: String,
    pub window_title: String,
}

/// Platform routing mode for synthetic input injection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RouteMode {
    Direct,
    Ghost,
}

/// A bidirectional byte stream accepted or opened by an [`IpcTransport`].
pub trait IpcStream: Read + Write + Send + 'static {
    fn try_clone_pair(&self) -> PalResult<(Box<dyn Read + Send>, Box<dyn Write + Send>)>;
}

/// 1. Desktop screen capture and dirty-region crop interface.
pub trait ScreenCapture {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    fn origin(&self) -> [i32; 2];
    fn scale_factor(&self) -> f32;
    fn capture_bgra(&mut self) -> PalResult<CapturedFrame>;
    fn crop_region(
        &mut self,
        rect: [u32; 4],
        last_cpu: Option<&[u8]>,
    ) -> PalResult<(u32, u32, Vec<u8>, bool)>;
}

/// 2. Visual box segmentation / feature extraction backend (GPU shader or CPU fallback).
pub trait ComputeBackend {
    fn resize(&mut self, w: u32, h: u32) -> PalResult<()>;
    fn execute_frame(&mut self, bgra: &[u8]) -> PalResult<Vec<GpuBoxDesc>>;
}

/// 3. On-device OCR / text extraction backend.
pub trait TextRecognizer {
    fn language_tag(&self) -> &str;
    fn recognize_full_frame(
        &self,
        frame_bgra: &[u8],
        frame_w: u32,
        frame_h: u32,
        boxes: &[BoundingBox],
    ) -> PalResult<(Vec<TextRegion>, OcrTimings)>;
    fn extract_all(
        &self,
        frame_bgra: &[u8],
        frame_w: u32,
        frame_h: u32,
        boxes: &[BoundingBox],
        max_candidates: usize,
    ) -> (Vec<TextRegion>, OcrTimings);
}

/// 4. OS accessibility tree and window/taskbar metadata bridge.
pub trait AccessibilityBridge {
    fn inspect_point(&self, x: i32, y: i32) -> Option<OsElementInfo>;
    fn enrich_scene_graph(&self, graph: &mut SceneGraph);
    fn foreground_window(&self) -> (isize, Option<String>);
    fn running_apps(&self) -> Vec<AppInfo>;
    fn enrich_taskbar(&self, graph: &mut SceneGraph, apps: &[AppInfo]);
}

/// 5. Synthetic mouse/keyboard injection backend.
pub trait InputInjector: Send + Sync {
    fn detect_route_mode(&self) -> RouteMode;
    fn cursor_pos(&self) -> Option<(i32, i32)>;
    fn primary_mouse_down(&self) -> bool;
    fn move_to(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()>;
    fn click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()>;
    fn double_click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()>;
    fn right_click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()>;
    fn drag(
        &self,
        from: (i32, i32),
        to: (i32, i32),
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()>;
    fn type_text(&self, text: &str, stop: &AtomicBool) -> PalResult<()>;
    fn scroll(
        &self,
        x: i32,
        y: i32,
        delta_y: i32,
        vp: (i32, i32),
        stop: &AtomicBool,
    ) -> PalResult<()>;
    fn key_combo(
        &self,
        key_code: Option<&str>,
        hid_usage: Option<u16>,
        vk: Option<u16>,
        modifiers: u8,
        stop: &AtomicBool,
    ) -> PalResult<()>;
    fn release_all_modifiers(&self);
}

/// 6. Local secure IPC transport (owner-only Named Pipe on Windows, `0600` UDS on Unix).
pub trait IpcTransport: Send + Sync {
    fn default_endpoint(&self) -> String;
    fn generate_csprng_token(&self) -> String;
    fn write_user_token_file(&self, token: &str) -> std::io::Result<PathBuf>;
}

/// 7. Global hardware emergency stop / kill-switch monitor.
pub trait KillSwitch {
    fn start(
        running: Arc<AtomicBool>,
        on_trigger: Arc<dyn Fn() + Send + Sync>,
        on_reset: Arc<dyn Fn() + Send + Sync>,
    ) -> PalResult<()>;
}

/// Constant-time byte-slice equality (no early exit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= (ab ^ bb) as usize;
    }
    diff == 0
}

/// Format a 32-byte random buffer as lowercase hex.
pub(crate) fn hex_encode_32(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Shared CPU crop slice for BGRA8 buffers.
pub fn crop_bgra_slice(
    buf: &[u8],
    frame_w: u32,
    frame_h: u32,
    rect: [u32; 4],
) -> (u32, u32, Vec<u8>) {
    let [x1, y1, x2, y2] = rect;
    let cw = x2.saturating_sub(x1).min(frame_w.saturating_sub(x1));
    let ch = y2.saturating_sub(y1).min(frame_h.saturating_sub(y1));
    if cw == 0 || ch == 0 || buf.len() < (frame_w as usize * frame_h as usize * 4) {
        return (0, 0, Vec::new());
    }
    let row_bytes = cw as usize * 4;
    let stride = frame_w as usize * 4;
    let mut out = vec![0u8; row_bytes * ch as usize];
    for row in 0..ch as usize {
        let src_off = (y1 as usize + row) * stride + x1 as usize * 4;
        out[row * row_bytes..(row + 1) * row_bytes]
            .copy_from_slice(&buf[src_off..src_off + row_bytes]);
    }
    (cw, ch, out)
}
