//! Windows PAL backend wrapping DXGI/GDI, D3D11 CS 5.0, WinRT OCR, UIA,
//! Win32 `SendInput`/`PostMessageW`, owner-only Named Pipe, and `VK_F12`.

pub mod capture;
pub mod compute;
pub mod input;
pub mod ipc_pipe;
pub mod ocr;
pub mod os_metadata;
pub mod overlay;
pub mod safety;
pub mod taskbar;

use ai2pc_core::{BoundingBox, GpuBoxDesc, TextRegion};
use ai2pc_protocol::SceneGraph;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowTextW};

use crate::{
    AccessibilityBridge, AppInfo, CapturedFrame, ComputeBackend, OcrTimings, OsElementInfo,
    PalError, PalErrorKind, PalResult, ScreenCapture, TextRecognizer,
};

pub use input::WindowsInputInjector as PlatformInputInjector;
pub use ipc_pipe::{
    generate_csprng_token, write_user_token_file, WindowsIpcTransport as PlatformIpcTransport,
};
pub use safety::WindowsKillSwitch as PlatformKillSwitch;

pub fn new_input_injector() -> PlatformInputInjector {
    input::WindowsInputInjector
}

/// Enable per-monitor DPI awareness v2 on Windows.
pub fn init_process_dpi() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

/// Return `(hwnd_isize, title)` for the active foreground window.
pub fn foreground_window() -> (isize, Option<String>) {
    let hwnd: HWND = unsafe { GetForegroundWindow() };
    let key = hwnd.0 as isize;
    if hwnd.is_invalid() {
        return (key, None);
    }
    let mut buf = [0u16; 512];
    let n = unsafe { GetWindowTextW(hwnd, &mut buf) };
    let title = (n > 0).then(|| String::from_utf16_lossy(&buf[..n as usize]));
    (key, title)
}

fn map_win_err(e: windows::core::Error) -> PalError {
    if e.code() == capture::DXGI_ERROR_WAIT_TIMEOUT {
        PalError::new(PalErrorKind::WaitTimeout, e.to_string())
    } else if e.code() == capture::DXGI_ERROR_ACCESS_LOST {
        PalError::new(PalErrorKind::AccessLost, e.to_string())
    } else {
        PalError::other(e.to_string())
    }
}

impl ScreenCapture for capture::DesktopCapture {
    fn width(&self) -> u32 {
        capture::DesktopCapture::width(self)
    }

    fn height(&self) -> u32 {
        capture::DesktopCapture::height(self)
    }

    fn origin(&self) -> [i32; 2] {
        capture::DesktopCapture::origin(self)
    }

    fn scale_factor(&self) -> f32 {
        capture::DesktopCapture::scale_factor(self)
    }

    fn capture_bgra(&mut self) -> PalResult<CapturedFrame> {
        self.capture_frame()
            .map(|f| CapturedFrame {
                width: f.width,
                height: f.height,
                data: f.data,
                capture_us: f.capture_us,
            })
            .map_err(map_win_err)
    }

    fn crop_region(
        &mut self,
        rect: [u32; 4],
        last_cpu: Option<&[u8]>,
    ) -> PalResult<(u32, u32, Vec<u8>, bool)> {
        capture::DesktopCapture::crop_region(self, rect, last_cpu).map_err(map_win_err)
    }
}

impl ComputeBackend for compute::D3d11Pipeline {
    fn resize(&mut self, w: u32, h: u32) -> PalResult<()> {
        compute::D3d11Pipeline::resize(self, w, h).map_err(map_win_err)
    }

    fn execute_frame(&mut self, bgra: &[u8]) -> PalResult<Vec<GpuBoxDesc>> {
        compute::D3d11Pipeline::execute_frame(self, bgra).map_err(map_win_err)
    }
}

impl TextRecognizer for ocr::OcrEngine {
    fn language_tag(&self) -> &str {
        ocr::OcrEngine::language_tag(self)
    }

    fn recognize_full_frame(
        &self,
        frame_bgra: &[u8],
        frame_w: u32,
        frame_h: u32,
        boxes: &[BoundingBox],
    ) -> PalResult<(Vec<TextRegion>, OcrTimings)> {
        ocr::OcrEngine::recognize_full_frame(self, frame_bgra, frame_w, frame_h, boxes)
            .map(|(regs, t)| {
                (
                    regs,
                    OcrTimings {
                        candidate_count: t.candidate_count,
                        recognized_count: t.recognized_count,
                        crop_us: t.crop_us,
                        ocr_us: t.ocr_us,
                        total_us: t.total_us,
                    },
                )
            })
            .map_err(|e| PalError::other(e.to_string()))
    }

    fn extract_all(
        &self,
        frame_bgra: &[u8],
        frame_w: u32,
        frame_h: u32,
        boxes: &[BoundingBox],
        max_candidates: usize,
    ) -> (Vec<TextRegion>, OcrTimings) {
        let (regs, t) =
            ocr::OcrEngine::extract_all(self, frame_bgra, frame_w, frame_h, boxes, max_candidates);
        (
            regs,
            OcrTimings {
                candidate_count: t.candidate_count,
                recognized_count: t.recognized_count,
                crop_us: t.crop_us,
                ocr_us: t.ocr_us,
                total_us: t.total_us,
            },
        )
    }
}

impl AccessibilityBridge for os_metadata::OsMetadataProvider {
    fn inspect_point(&self, x: i32, y: i32) -> Option<OsElementInfo> {
        os_metadata::OsMetadataProvider::inspect_point(self, x, y).map(|i| OsElementInfo {
            name: i.name,
            control_type: i.control_type,
            class_name: i.class_name,
            automation_id: i.automation_id,
            source: i.source,
            interactable: i.interactable,
        })
    }

    fn enrich_scene_graph(&self, graph: &mut SceneGraph) {
        os_metadata::OsMetadataProvider::enrich_scene_graph(self, graph);
    }

    fn foreground_window(&self) -> (isize, Option<String>) {
        foreground_window()
    }

    fn running_apps(&self) -> Vec<AppInfo> {
        taskbar::get_running_apps()
            .into_iter()
            .map(|a| AppInfo {
                process_name: a.process_name,
                app_name: a.app_name,
                window_title: a.window_title,
            })
            .collect()
    }

    fn enrich_taskbar(&self, graph: &mut SceneGraph, apps: &[AppInfo]) {
        let win_apps: Vec<taskbar::AppInfo> = apps
            .iter()
            .map(|a| taskbar::AppInfo {
                process_name: a.process_name.clone(),
                app_name: a.app_name.clone(),
                window_title: a.window_title.clone(),
            })
            .collect();
        taskbar::enrich_scene_graph_with_apps(graph, &win_apps);
    }
}
