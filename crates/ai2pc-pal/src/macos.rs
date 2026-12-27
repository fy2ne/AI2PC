//! macOS PAL backend (clean compilable CoreGraphics / ScreenCaptureKit /
//! AXUIElement / Vision / `CGEventPost` skeleton + real `0600` UDS and pure-Rust
//! CPU box/edge/CCL fallback).

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use ai2pc_core::{BoundingBox, TextRegion};
use ai2pc_protocol::SceneGraph;

use crate::cpu_compute::CpuComputeBackend;
use crate::unix_ipc;
use crate::{
    AccessibilityBridge, AppInfo, CapturedFrame, ComputeBackend, InputInjector, IpcTransport,
    KillSwitch, OcrTimings, OsElementInfo, PalResult, RouteMode, ScreenCapture, TextRecognizer,
};

pub use unix_ipc::{
    default_unix_socket_path, generate_csprng_token, open_unix_client, run_unix_accept_loop,
    write_user_token_file,
};

/// Default macOS IPC endpoint (`$XDG_RUNTIME_DIR/ai2pc.sock` or `/tmp/ai2pc-<uid>.sock`).
pub fn default_endpoint() -> String {
    unix_ipc::default_unix_socket_path()
}

/// ScreenCaptureKit / CoreGraphics-compatible capture backend.
pub struct MacCapture {
    width: u32,
    height: u32,
}

impl MacCapture {
    pub fn new() -> PalResult<Self> {
        log::info!("macOS capture backend initialized (ScreenCaptureKit/CoreGraphics stub)");
        Ok(Self {
            width: 1280,
            height: 720,
        })
    }
}

impl ScreenCapture for MacCapture {
    fn width(&self) -> u32 {
        self.width
    }

    fn height(&self) -> u32 {
        self.height
    }

    fn origin(&self) -> [i32; 2] {
        [0, 0]
    }

    fn scale_factor(&self) -> f32 {
        1.0
    }

    fn capture_bgra(&mut self) -> PalResult<CapturedFrame> {
        Err(unix_ipc::unsupported("ScreenCaptureKit capture"))
    }

    fn crop_region(
        &mut self,
        rect: [u32; 4],
        last_cpu: Option<&[u8]>,
    ) -> PalResult<(u32, u32, Vec<u8>, bool)> {
        if let Some(buf) = last_cpu {
            let (cw, ch, px) = crate::crop_bgra_slice(buf, self.width, self.height, rect);
            return Ok((cw, ch, px, false));
        }
        Err(unix_ipc::unsupported("ScreenCaptureKit crop_region"))
    }
}

pub type PlatformCapture = MacCapture;
pub type PlatformCompute = CpuComputeBackend;

/// Vision framework OCR hook.
#[derive(Default)]
pub struct MacOcr;

impl MacOcr {
    pub fn new() -> PalResult<Self> {
        Ok(Self)
    }
}

impl TextRecognizer for MacOcr {
    fn language_tag(&self) -> &str {
        "none"
    }

    fn recognize_full_frame(
        &self,
        _frame_bgra: &[u8],
        _frame_w: u32,
        _frame_h: u32,
        _boxes: &[BoundingBox],
    ) -> PalResult<(Vec<TextRegion>, OcrTimings)> {
        Ok((Vec::new(), OcrTimings::default()))
    }

    fn extract_all(
        &self,
        _frame_bgra: &[u8],
        _frame_w: u32,
        _frame_h: u32,
        _boxes: &[BoundingBox],
        _max_candidates: usize,
    ) -> (Vec<TextRegion>, OcrTimings) {
        (Vec::new(), OcrTimings::default())
    }
}

pub type PlatformOcr = MacOcr;

/// AXUIElement accessibility bridge hook.
#[derive(Default)]
pub struct MacAccessibility;

impl MacAccessibility {
    pub fn new() -> Self {
        Self
    }
}

impl AccessibilityBridge for MacAccessibility {
    fn inspect_point(&self, _x: i32, _y: i32) -> Option<OsElementInfo> {
        None
    }

    fn enrich_scene_graph(&self, _graph: &mut SceneGraph) {}

    fn foreground_window(&self) -> (isize, Option<String>) {
        (0, None)
    }

    fn running_apps(&self) -> Vec<AppInfo> {
        Vec::new()
    }

    fn enrich_taskbar(&self, _graph: &mut SceneGraph, _apps: &[AppInfo]) {}
}

pub type PlatformAccessibility = MacAccessibility;

/// `CGEventPost` input injection backend stub.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacInputInjector;

impl InputInjector for MacInputInjector {
    fn detect_route_mode(&self) -> RouteMode {
        RouteMode::Direct
    }

    fn cursor_pos(&self) -> Option<(i32, i32)> {
        None
    }

    fn primary_mouse_down(&self) -> bool {
        false
    }

    fn move_to(
        &self,
        _x: i32,
        _y: i32,
        _vp: (i32, i32),
        _humanize: bool,
        _stop: &AtomicBool,
    ) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost move_to"))
    }

    fn click(
        &self,
        _x: i32,
        _y: i32,
        _vp: (i32, i32),
        _humanize: bool,
        _stop: &AtomicBool,
    ) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost click"))
    }

    fn double_click(
        &self,
        _x: i32,
        _y: i32,
        _vp: (i32, i32),
        _humanize: bool,
        _stop: &AtomicBool,
    ) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost double_click"))
    }

    fn right_click(
        &self,
        _x: i32,
        _y: i32,
        _vp: (i32, i32),
        _humanize: bool,
        _stop: &AtomicBool,
    ) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost right_click"))
    }

    fn drag(
        &self,
        _from: (i32, i32),
        _to: (i32, i32),
        _vp: (i32, i32),
        _humanize: bool,
        _stop: &AtomicBool,
    ) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost drag"))
    }

    fn type_text(&self, _text: &str, _stop: &AtomicBool) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost type_text"))
    }

    fn scroll(
        &self,
        _x: i32,
        _y: i32,
        _delta_y: i32,
        _vp: (i32, i32),
        _stop: &AtomicBool,
    ) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost scroll"))
    }

    fn key_combo(
        &self,
        _key_code: Option<&str>,
        _hid_usage: Option<u16>,
        _vk: Option<u16>,
        _modifiers: u8,
        _stop: &AtomicBool,
    ) -> PalResult<()> {
        Err(unix_ipc::unsupported("CGEventPost key_combo"))
    }

    fn release_all_modifiers(&self) {}
}

pub type PlatformInputInjector = MacInputInjector;

/// macOS `0600` Unix Domain Socket transport.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnixIpcTransport;

impl IpcTransport for UnixIpcTransport {
    fn default_endpoint(&self) -> String {
        unix_ipc::default_unix_socket_path()
    }

    fn generate_csprng_token(&self) -> String {
        unix_ipc::generate_csprng_token()
    }

    fn write_user_token_file(&self, token: &str) -> std::io::Result<std::path::PathBuf> {
        unix_ipc::write_user_token_file(token)
    }
}

pub type PlatformIpcTransport = UnixIpcTransport;

/// macOS `Cmd+Shift+Esc` kill-switch stub.
pub struct MacKillSwitch;

impl KillSwitch for MacKillSwitch {
    fn start(
        _running: Arc<AtomicBool>,
        _on_trigger: Arc<dyn Fn() + Send + Sync>,
        _on_reset: Arc<dyn Fn() + Send + Sync>,
    ) -> PalResult<()> {
        log::info!("macOS Safety Monitor initialized (Cmd+Shift+Esc CGEventTap stub)");
        Ok(())
    }
}

pub type PlatformKillSwitch = MacKillSwitch;

pub fn new_input_injector() -> PlatformInputInjector {
    MacInputInjector
}

pub fn init_process_dpi() {}

pub fn foreground_window() -> (isize, Option<String>) {
    (0, None)
}

pub fn run_benchmark(_iters: u32, w: u32, h: u32) -> Result<(), Box<dyn std::error::Error>> {
    let mut cpu = CpuComputeBackend::new(w, h);
    let frame = vec![245u8; (w * h * 4) as usize];
    let t0 = std::time::Instant::now();
    let boxes = cpu.execute_frame(&frame)?;
    println!(
        "macos cpu fallback {w}x{h}: boxes={} elapsed={}us",
        boxes.len(),
        t0.elapsed().as_micros()
    );
    Ok(())
}
