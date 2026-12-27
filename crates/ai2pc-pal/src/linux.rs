//! Linux PAL backend: X11 MIT-SHM / `GetImage` capture, `XTest` input injection,
//! `_NET_ACTIVE_WINDOW`/`_NET_WM_NAME` metadata (+ AT-SPI2 hook), pure-Rust CPU
//! box/edge/CCL fallback, Unix Domain Socket (`0600`), and `XGrabKey` kill-switch.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ai2pc_core::{BoundingBox, GpuBoxDesc, TextRegion};
use ai2pc_protocol::keys::{MOD_ALT, MOD_CTRL, MOD_META, MOD_SHIFT};
use ai2pc_protocol::SceneGraph;
use x11rb::connection::Connection;
use x11rb::protocol::shm::ConnectionExt as ShmExt;
use x11rb::protocol::xproto::{
    self, AtomEnum, ConnectionExt as _, EventMask, GrabMode, ImageFormat, Keycode, ModMask,
};
use x11rb::protocol::xtest::ConnectionExt as XtestExt;
use x11rb::protocol::Event;
use x11rb::rust_connection::RustConnection;

use crate::cpu_compute::CpuComputeBackend;
use crate::keys_x11::{char_to_keysym, resolve_x11_keysym};
use crate::unix_ipc;
use crate::{
    AccessibilityBridge, AppInfo, CapturedFrame, ComputeBackend, InputInjector, IpcTransport,
    KillSwitch, OcrTimings, OsElementInfo, PalError, PalErrorKind, PalResult, RouteMode,
    ScreenCapture, TextRecognizer,
};

pub use unix_ipc::{
    default_unix_socket_path, generate_csprng_token, open_unix_client, run_unix_accept_loop,
    write_user_token_file,
};

/// Default Linux IPC endpoint (`$XDG_RUNTIME_DIR/ai2pc.sock` or `/tmp/ai2pc-<uid>.sock`).
pub fn default_endpoint() -> String {
    unix_ipc::default_unix_socket_path()
}

/// Wayland compositor hint (PipeWire/xdg-desktop-portal capture lands in a follow-up).
pub fn is_wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
        && std::env::var("XDG_SESSION_TYPE").ok().as_deref() == Some("wayland")
}

// ── Screen Capture (X11 MIT-SHM with GetImage fallback) ──────────────────────

struct ShmSegment {
    seg_id: u32,
    shm_id: i32,
    ptr: *mut u8,
    len: usize,
}

// SAFETY: ShmSegment is exclusively owned inside X11Capture (&mut self access only).
unsafe impl Send for ShmSegment {}

impl ShmSegment {
    fn new(conn: &RustConnection, width: u32, height: u32) -> Option<Self> {
        let len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        if len == 0 {
            return None;
        }
        // Check MIT-SHM availability before allocating SysV shared memory.
        if conn.shm_query_version().ok()?.reply().is_err() {
            return None;
        }
        let shm_id = unsafe { libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600) };
        if shm_id < 0 {
            return None;
        }
        let ptr = unsafe { libc::shmat(shm_id, std::ptr::null(), 0) };
        if ptr == (-1isize as *mut libc::c_void) || ptr.is_null() {
            unsafe {
                libc::shmctl(shm_id, libc::IPC_RMID, std::ptr::null_mut());
            }
            return None;
        }
        // Mark for removal once detached so crashes never leak SysV segments.
        unsafe {
            libc::shmctl(shm_id, libc::IPC_RMID, std::ptr::null_mut());
        }
        let seg_id = conn.generate_id().ok()?;
        if conn.shm_attach(seg_id, shm_id as u32, false).is_err() || conn.flush().is_err() {
            unsafe {
                libc::shmdt(ptr);
            }
            return None;
        }
        Some(Self {
            seg_id,
            shm_id,
            ptr: ptr as *mut u8,
            len,
        })
    }

    fn detach(self, conn: &RustConnection) {
        let _ = conn.shm_detach(self.seg_id);
        let _ = conn.flush();
        unsafe {
            libc::shmdt(self.ptr as *const libc::c_void);
        }
    }

    fn slice(&self) -> &[u8] {
        let _ = self.shm_id;
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

pub struct X11Capture {
    conn: RustConnection,
    root: u32,
    width: u32,
    height: u32,
    depth: u8,
    shm: Option<ShmSegment>,
    last_frame: Option<Vec<u8>>,
}

impl X11Capture {
    pub fn new() -> PalResult<Self> {
        let (conn, screen_num) = RustConnection::connect(None)
            .map_err(|e| PalError::new(PalErrorKind::Io, format!("X11 connect failed: {e}")))?;
        let screen = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| PalError::other("X11 screen not found"))?;
        let root = screen.root;
        let width = screen.width_in_pixels as u32;
        let height = screen.height_in_pixels as u32;
        let depth = screen.root_depth;
        let shm = if depth >= 24 {
            ShmSegment::new(&conn, width, height)
        } else {
            None
        };
        if shm.is_some() {
            log::info!(
                "Linux X11 capture initialized via MIT-SHM ({width}x{height} depth={depth})"
            );
        } else {
            log::info!(
                "Linux X11 capture initialized via XGetImage ({width}x{height} depth={depth})"
            );
        }
        Ok(Self {
            conn,
            root,
            width,
            height,
            depth,
            shm,
            last_frame: None,
        })
    }

    fn capture_via_get_image(&self, x: i16, y: i16, w: u16, h: u16) -> PalResult<Vec<u8>> {
        let reply = self
            .conn
            .get_image(ImageFormat::Z_PIXMAP, self.root, x, y, w, h, u32::MAX)
            .map_err(|e| PalError::other(format!("XGetImage send failed: {e}")))?
            .reply()
            .map_err(|e| PalError::other(format!("XGetImage reply failed: {e}")))?;
        let mut data = reply.data;
        let expected = w as usize * h as usize * 4;
        if data.len() == expected {
            // Force opaque alpha on BGRX X11 pixmaps.
            for px in data.as_chunks_mut::<4>().0 {
                px[3] = 255;
            }
            Ok(data)
        } else {
            Err(PalError::new(
                PalErrorKind::Unsupported,
                format!(
                    "unsupported X11 pixel buffer size {} (expected {expected}, depth={})",
                    data.len(),
                    self.depth
                ),
            ))
        }
    }
}

impl Drop for X11Capture {
    fn drop(&mut self) {
        if let Some(seg) = self.shm.take() {
            seg.detach(&self.conn);
        }
    }
}

impl ScreenCapture for X11Capture {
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
        let t0 = Instant::now();
        let data = if let Some(ref seg) = self.shm {
            match self
                .conn
                .shm_get_image(
                    self.root,
                    0,
                    0,
                    self.width as u16,
                    self.height as u16,
                    u32::MAX,
                    ImageFormat::Z_PIXMAP.into(),
                    seg.seg_id,
                    0,
                )
                .ok()
                .and_then(|c| c.reply().ok())
            {
                Some(_) => {
                    let mut out = seg.slice().to_vec();
                    for px in out.as_chunks_mut::<4>().0 {
                        px[3] = 255;
                    }
                    out
                }
                _ => {
                    // Fall back cleanly if MIT-SHM fails (e.g. Xvfb without SHM).
                    if let Some(old) = self.shm.take() {
                        old.detach(&self.conn);
                    }
                    self.capture_via_get_image(0, 0, self.width as u16, self.height as u16)?
                }
            }
        } else {
            self.capture_via_get_image(0, 0, self.width as u16, self.height as u16)?
        };

        self.last_frame = Some(data.clone());
        Ok(CapturedFrame {
            width: self.width,
            height: self.height,
            data,
            capture_us: t0.elapsed().as_micros() as u64,
        })
    }

    fn crop_region(
        &mut self,
        rect: [u32; 4],
        last_cpu: Option<&[u8]>,
    ) -> PalResult<(u32, u32, Vec<u8>, bool)> {
        let [x1, y1, x2, y2] = rect;
        let cw = x2.saturating_sub(x1).min(self.width.saturating_sub(x1));
        let ch = y2.saturating_sub(y1).min(self.height.saturating_sub(y1));
        if cw == 0 || ch == 0 {
            return Ok((0, 0, Vec::new(), false));
        }
        // Prefer direct sub-rect XGetImage (never fetches the full desktop).
        if let Ok(pixels) = self.capture_via_get_image(x1 as i16, y1 as i16, cw as u16, ch as u16) {
            return Ok((cw, ch, pixels, true));
        }
        let src = last_cpu.or(self.last_frame.as_deref());
        let Some(buf) = src else {
            return Ok((0, 0, Vec::new(), false));
        };
        let (w, h, pixels) = crate::crop_bgra_slice(buf, self.width, self.height, rect);
        Ok((w, h, pixels, false))
    }
}

pub type PlatformCapture = X11Capture;
pub type PlatformCompute = CpuComputeBackend;

// ── OCR (stub hook for Phase 2 ONNX OCR) ─────────────────────────────────────

#[derive(Default)]
pub struct LinuxOcr;

impl LinuxOcr {
    pub fn new() -> PalResult<Self> {
        Ok(Self)
    }
}

impl TextRecognizer for LinuxOcr {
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

pub type PlatformOcr = LinuxOcr;

// ── Accessibility / X11 Window Metadata (+ AT-SPI2 hook) ─────────────────────

pub struct LinuxAccessibility {
    conn: Mutex<Option<RustConnection>>,
    root: u32,
}

impl Default for LinuxAccessibility {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxAccessibility {
    pub fn new() -> Self {
        match RustConnection::connect(None) {
            Ok((conn, screen_num)) => {
                let root = conn
                    .setup()
                    .roots
                    .get(screen_num)
                    .map(|s| s.root)
                    .unwrap_or(0);
                Self {
                    conn: Mutex::new(Some(conn)),
                    root,
                }
            }
            Err(_) => Self {
                conn: Mutex::new(None),
                root: 0,
            },
        }
    }

    fn intern(&self, conn: &RustConnection, name: &[u8]) -> Option<u32> {
        conn.intern_atom(false, name)
            .ok()?
            .reply()
            .ok()
            .map(|r| r.atom)
    }

    fn window_title(&self, conn: &RustConnection, win: u32) -> Option<String> {
        if win == 0 {
            return None;
        }
        if let Some(net_wm_name) = self.intern(conn, b"_NET_WM_NAME") {
            if let Ok(cookie) = conn.get_property(false, win, net_wm_name, AtomEnum::ANY, 0, 256) {
                if let Ok(reply) = cookie.reply() {
                    if !reply.value.is_empty() {
                        return Some(String::from_utf8_lossy(&reply.value).trim().to_string());
                    }
                }
            }
        }
        if let Ok(cookie) =
            conn.get_property(false, win, AtomEnum::WM_NAME, AtomEnum::STRING, 0, 256)
        {
            if let Ok(reply) = cookie.reply() {
                if !reply.value.is_empty() {
                    return Some(String::from_utf8_lossy(&reply.value).trim().to_string());
                }
            }
        }
        None
    }
}

impl AccessibilityBridge for LinuxAccessibility {
    fn inspect_point(&self, _x: i32, _y: i32) -> Option<OsElementInfo> {
        // AT-SPI2 D-Bus hook attaches here in a follow-up without changing this trait.
        None
    }

    fn enrich_scene_graph(&self, _graph: &mut SceneGraph) {}

    fn foreground_window(&self) -> (isize, Option<String>) {
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref conn) = *guard else {
            return (0, None);
        };
        let active_win = self
            .intern(conn, b"_NET_ACTIVE_WINDOW")
            .and_then(|atom| {
                conn.get_property(false, self.root, atom, AtomEnum::WINDOW, 0, 1)
                    .ok()?
                    .reply()
                    .ok()
            })
            .and_then(|r| {
                if r.value.len() >= 4 {
                    Some(u32::from_ne_bytes([
                        r.value[0], r.value[1], r.value[2], r.value[3],
                    ]))
                } else {
                    None
                }
            })
            .unwrap_or(0);
        if active_win != 0 {
            return (active_win as isize, self.window_title(conn, active_win));
        }
        // Fallback for minimal window managers / bare Xvfb: read input focus.
        if let Ok(reply) = conn
            .get_input_focus()
            .ok()
            .and_then(|c| c.reply().ok())
            .ok_or(())
        {
            if reply.focus != 0 && reply.focus != self.root {
                return (reply.focus as isize, self.window_title(conn, reply.focus));
            }
        }
        // Last fallback: pick the first mapped child of root so bare Xvfb captures window title.
        if let Ok(tree) = conn
            .query_tree(self.root)
            .ok()
            .and_then(|c| c.reply().ok())
            .ok_or(())
        {
            for &child in tree.children.iter().rev() {
                if let Some(title) = self.window_title(conn, child) {
                    if !title.is_empty() {
                        return (child as isize, Some(title));
                    }
                }
            }
        }
        (0, None)
    }

    fn running_apps(&self) -> Vec<AppInfo> {
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref conn) = *guard else {
            return Vec::new();
        };
        let Ok(tree) = conn
            .query_tree(self.root)
            .ok()
            .and_then(|c| c.reply().ok())
            .ok_or(())
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for win in tree.children {
            if let Some(title) = self.window_title(conn, win) {
                if !title.is_empty() {
                    out.push(AppInfo {
                        process_name: title.clone(),
                        app_name: title.clone(),
                        window_title: title,
                    });
                }
            }
        }
        out
    }

    fn enrich_taskbar(&self, _graph: &mut SceneGraph, _apps: &[AppInfo]) {}
}

pub type PlatformAccessibility = LinuxAccessibility;

// ── XTest Input Injector ─────────────────────────────────────────────────────

fn check_stop(stop: &AtomicBool) -> PalResult<()> {
    if stop.load(Ordering::SeqCst) {
        Err(PalError::other(
            "Global Emergency Stop (F12) is active. Synthetic I/O is locked.",
        ))
    } else {
        Ok(())
    }
}

pub struct XTestInjector {
    conn: Mutex<Option<(RustConnection, u32)>>,
}

impl Default for XTestInjector {
    fn default() -> Self {
        Self {
            conn: Mutex::new(None),
        }
    }
}

impl XTestInjector {
    fn with_conn<T, F>(&self, f: F) -> PalResult<T>
    where
        F: FnOnce(&RustConnection, u32) -> PalResult<T>,
    {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let (conn, screen_num) = RustConnection::connect(None)
                .map_err(|e| PalError::new(PalErrorKind::Io, format!("X11 connect failed: {e}")))?;
            let root = conn
                .setup()
                .roots
                .get(screen_num)
                .ok_or_else(|| PalError::other("X11 screen not found"))?
                .root;
            *guard = Some((conn, root));
        }
        let (conn, root) = guard.as_ref().unwrap();
        f(conn, *root)
    }

    fn keysym_to_keycode(conn: &RustConnection, keysym: u32) -> Option<(Keycode, bool)> {
        let setup = conn.setup();
        let min_kc = setup.min_keycode;
        let max_kc = setup.max_keycode;
        let count = max_kc.saturating_sub(min_kc).saturating_add(1);
        let reply = conn
            .get_keyboard_mapping(min_kc, count)
            .ok()?
            .reply()
            .ok()?;
        let per = reply.keysyms_per_keycode as usize;
        if per == 0 {
            return None;
        }
        for (i, chunk) in reply.keysyms.chunks(per).enumerate() {
            if chunk.first().copied() == Some(keysym) {
                return Some((min_kc.saturating_add(i as u8), false));
            }
            if chunk.get(1).copied() == Some(keysym) {
                return Some((min_kc.saturating_add(i as u8), true));
            }
        }
        None
    }

    fn fake_pointer(
        conn: &RustConnection,
        root: u32,
        ev_type: u8,
        detail: u8,
        x: i16,
        y: i16,
    ) -> PalResult<()> {
        conn.xtest_fake_input(ev_type, detail, 0, root, x, y, 0)
            .map_err(|e| PalError::other(format!("XTest failed: {e}")))?;
        conn.flush()
            .map_err(|e| PalError::other(format!("X11 flush failed: {e}")))
    }

    fn fake_key(conn: &RustConnection, root: u32, keycode: u8, press: bool) -> PalResult<()> {
        let ev_type = if press {
            xproto::KEY_PRESS_EVENT
        } else {
            xproto::KEY_RELEASE_EVENT
        };
        conn.xtest_fake_input(ev_type, keycode, 0, root, 0, 0, 0)
            .map_err(|e| PalError::other(format!("XTest key failed: {e}")))?;
        conn.flush()
            .map_err(|e| PalError::other(format!("X11 flush failed: {e}")))
    }
}

impl InputInjector for XTestInjector {
    fn detect_route_mode(&self) -> RouteMode {
        RouteMode::Direct
    }

    fn cursor_pos(&self) -> Option<(i32, i32)> {
        self.with_conn(|conn, root| {
            let reply = conn
                .query_pointer(root)
                .map_err(|e| PalError::other(e.to_string()))?
                .reply()
                .map_err(|e| PalError::other(e.to_string()))?;
            Ok((reply.root_x as i32, reply.root_y as i32))
        })
        .ok()
    }

    fn primary_mouse_down(&self) -> bool {
        self.with_conn(|conn, root| {
            let reply = conn
                .query_pointer(root)
                .map_err(|e| PalError::other(e.to_string()))?
                .reply()
                .map_err(|e| PalError::other(e.to_string()))?;
            Ok(reply.mask.contains(xproto::KeyButMask::BUTTON1))
        })
        .unwrap_or(false)
    }

    fn move_to(
        &self,
        x: i32,
        y: i32,
        _vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        check_stop(stop)?;
        let start = self.cursor_pos().unwrap_or((x, y));
        self.with_conn(|conn, root| {
            if humanize {
                let steps = 8usize;
                for i in 1..=steps {
                    check_stop(stop)?;
                    let t = i as f32 / steps as f32;
                    let ease = t * t * (3.0 - 2.0 * t);
                    let cx = (start.0 as f32 + (x - start.0) as f32 * ease).round() as i16;
                    let cy = (start.1 as f32 + (y - start.1) as f32 * ease).round() as i16;
                    Self::fake_pointer(conn, root, xproto::MOTION_NOTIFY_EVENT, 0, cx, cy)?;
                    thread::sleep(Duration::from_millis(6));
                }
                Ok(())
            } else {
                Self::fake_pointer(
                    conn,
                    root,
                    xproto::MOTION_NOTIFY_EVENT,
                    0,
                    x as i16,
                    y as i16,
                )
            }
        })
    }

    fn click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        self.move_to(x, y, vp, humanize, stop)?;
        check_stop(stop)?;
        self.with_conn(|conn, root| {
            Self::fake_pointer(
                conn,
                root,
                xproto::BUTTON_PRESS_EVENT,
                1,
                x as i16,
                y as i16,
            )?;
            thread::sleep(Duration::from_millis(12));
            Self::fake_pointer(
                conn,
                root,
                xproto::BUTTON_RELEASE_EVENT,
                1,
                x as i16,
                y as i16,
            )
        })
    }

    fn double_click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        self.click(x, y, vp, humanize, stop)?;
        thread::sleep(Duration::from_millis(50));
        self.click(x, y, vp, false, stop)
    }

    fn right_click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        self.move_to(x, y, vp, humanize, stop)?;
        check_stop(stop)?;
        self.with_conn(|conn, root| {
            Self::fake_pointer(
                conn,
                root,
                xproto::BUTTON_PRESS_EVENT,
                3,
                x as i16,
                y as i16,
            )?;
            thread::sleep(Duration::from_millis(12));
            Self::fake_pointer(
                conn,
                root,
                xproto::BUTTON_RELEASE_EVENT,
                3,
                x as i16,
                y as i16,
            )
        })
    }

    fn drag(
        &self,
        from: (i32, i32),
        to: (i32, i32),
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        self.move_to(from.0, from.1, vp, humanize, stop)?;
        check_stop(stop)?;
        self.with_conn(|conn, root| {
            Self::fake_pointer(
                conn,
                root,
                xproto::BUTTON_PRESS_EVENT,
                1,
                from.0 as i16,
                from.1 as i16,
            )?;
            let steps = if humanize { 10usize } else { 4usize };
            for i in 1..=steps {
                if let Err(e) = check_stop(stop) {
                    let _ = Self::fake_pointer(
                        conn,
                        root,
                        xproto::BUTTON_RELEASE_EVENT,
                        1,
                        from.0 as i16,
                        from.1 as i16,
                    );
                    return Err(e);
                }
                let t = i as f32 / steps as f32;
                let cx = (from.0 as f32 + (to.0 - from.0) as f32 * t).round() as i16;
                let cy = (from.1 as f32 + (to.1 - from.1) as f32 * t).round() as i16;
                Self::fake_pointer(conn, root, xproto::MOTION_NOTIFY_EVENT, 0, cx, cy)?;
                if humanize {
                    thread::sleep(Duration::from_millis(8));
                }
            }
            Self::fake_pointer(
                conn,
                root,
                xproto::BUTTON_RELEASE_EVENT,
                1,
                to.0 as i16,
                to.1 as i16,
            )
        })
    }

    fn type_text(&self, text: &str, stop: &AtomicBool) -> PalResult<()> {
        self.with_conn(|conn, root| {
            let shift_kc = Self::keysym_to_keycode(conn, 0xFFE1).map(|(kc, _)| kc);
            for ch in text.chars() {
                check_stop(stop)?;
                let ks = char_to_keysym(ch);
                let Some((kc, need_shift)) = Self::keysym_to_keycode(conn, ks) else {
                    continue;
                };
                if need_shift {
                    if let Some(s) = shift_kc {
                        let _ = Self::fake_key(conn, root, s, true);
                    }
                }
                Self::fake_key(conn, root, kc, true)?;
                Self::fake_key(conn, root, kc, false)?;
                if need_shift {
                    if let Some(s) = shift_kc {
                        let _ = Self::fake_key(conn, root, s, false);
                    }
                }
                thread::sleep(Duration::from_millis(4));
            }
            Ok(())
        })
    }

    fn scroll(
        &self,
        x: i32,
        y: i32,
        delta_y: i32,
        vp: (i32, i32),
        stop: &AtomicBool,
    ) -> PalResult<()> {
        self.move_to(x, y, vp, false, stop)?;
        check_stop(stop)?;
        let button = if delta_y < 0 { 5 } else { 4 };
        let ticks = (delta_y.unsigned_abs() / 120).clamp(1, 20);
        self.with_conn(|conn, root| {
            for _ in 0..ticks {
                check_stop(stop)?;
                Self::fake_pointer(
                    conn,
                    root,
                    xproto::BUTTON_PRESS_EVENT,
                    button,
                    x as i16,
                    y as i16,
                )?;
                Self::fake_pointer(
                    conn,
                    root,
                    xproto::BUTTON_RELEASE_EVENT,
                    button,
                    x as i16,
                    y as i16,
                )?;
            }
            Ok(())
        })
    }

    fn key_combo(
        &self,
        key_code: Option<&str>,
        hid_usage: Option<u16>,
        vk: Option<u16>,
        modifiers: u8,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        let keysym = resolve_x11_keysym(key_code, hid_usage, vk).map_err(PalError::other)?;
        check_stop(stop)?;
        self.with_conn(|conn, root| {
            let (kc, _) = Self::keysym_to_keycode(conn, keysym).ok_or_else(|| {
                PalError::other(format!("X11 keycode missing for keysym 0x{keysym:x}"))
            })?;
            let mut mods = Vec::with_capacity(4);
            if (modifiers & MOD_CTRL) != 0 {
                if let Some((m, _)) = Self::keysym_to_keycode(conn, 0xFFE3) {
                    mods.push(m);
                }
            }
            if (modifiers & MOD_ALT) != 0 {
                if let Some((m, _)) = Self::keysym_to_keycode(conn, 0xFFE9) {
                    mods.push(m);
                }
            }
            if (modifiers & MOD_SHIFT) != 0 {
                if let Some((m, _)) = Self::keysym_to_keycode(conn, 0xFFE1) {
                    mods.push(m);
                }
            }
            if (modifiers & MOD_META) != 0 {
                if let Some((m, _)) = Self::keysym_to_keycode(conn, 0xFFEB) {
                    mods.push(m);
                }
            }
            for &m in &mods {
                check_stop(stop)?;
                Self::fake_key(conn, root, m, true)?;
            }
            let res = (|| {
                check_stop(stop)?;
                Self::fake_key(conn, root, kc, true)?;
                thread::sleep(Duration::from_millis(12));
                Self::fake_key(conn, root, kc, false)
            })();
            for &m in mods.iter().rev() {
                let _ = Self::fake_key(conn, root, m, false);
            }
            res
        })
    }

    fn release_all_modifiers(&self) {
        let _ = self.with_conn(|conn, root| {
            for ks in [
                0xFFE1u32, 0xFFE2, 0xFFE3, 0xFFE4, 0xFFE9, 0xFFEA, 0xFFEB, 0xFFEC,
            ] {
                if let Some((kc, _)) = Self::keysym_to_keycode(conn, ks) {
                    let _ = Self::fake_key(conn, root, kc, false);
                }
            }
            Ok(())
        });
    }
}

pub type PlatformInputInjector = XTestInjector;

// ── IPC Transport (0600 UDS) ─────────────────────────────────────────────────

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

// ── Kill-Switch (XGrabKey F12 / Ctrl+F12) ────────────────────────────────────

pub struct LinuxKillSwitch;

impl KillSwitch for LinuxKillSwitch {
    fn start(
        running: Arc<AtomicBool>,
        on_trigger: Arc<dyn Fn() + Send + Sync>,
        on_reset: Arc<dyn Fn() + Send + Sync>,
    ) -> PalResult<()> {
        thread::Builder::new()
            .name("ai2pcd-safety-monitor".to_string())
            .spawn(move || {
                let Ok((conn, screen_num)) = RustConnection::connect(None) else {
                    log::debug!("X11 unavailable; kill-switch hotkey thread idle");
                    return;
                };
                let Some(root) = conn.setup().roots.get(screen_num).map(|s| s.root) else {
                    return;
                };
                let Some((f12_kc, _)) = XTestInjector::keysym_to_keycode(&conn, 0xFFC9) else {
                    log::debug!("XK_F12 keycode not found; kill-switch hotkey inactive");
                    return;
                };
                let _ = conn.grab_key(
                    false,
                    root,
                    ModMask::ANY,
                    f12_kc,
                    GrabMode::ASYNC,
                    GrabMode::ASYNC,
                );
                let _ = conn.change_window_attributes(
                    root,
                    &xproto::ChangeWindowAttributesAux::new().event_mask(EventMask::KEY_PRESS),
                );
                let _ = conn.flush();
                log::info!("Linux X11 Safety Monitor active ([F12] freeze, [Ctrl+F12] reset)");

                while running.load(Ordering::SeqCst) {
                    while let Ok(Some(ev)) = conn.poll_for_event() {
                        if let Event::KeyPress(kp) = ev {
                            if kp.detail == f12_kc {
                                if kp.state.contains(xproto::KeyButMask::CONTROL) {
                                    on_reset();
                                } else {
                                    on_trigger();
                                }
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(30));
                }
            })
            .map_err(|e| PalError::other(format!("failed to spawn safety monitor: {e}")))?;
        Ok(())
    }
}

pub type PlatformKillSwitch = LinuxKillSwitch;

pub fn new_input_injector() -> PlatformInputInjector {
    XTestInjector::default()
}

/// No-op on Linux.
pub fn init_process_dpi() {}

/// Query `(window_id, title)` of the active X11 window.
pub fn foreground_window() -> (isize, Option<String>) {
    LinuxAccessibility::new().foreground_window()
}

/// No-op benchmark helper on headless Linux.
pub fn run_benchmark(_iters: u32, w: u32, h: u32) -> Result<(), Box<dyn std::error::Error>> {
    let mut cpu = CpuComputeBackend::new(w, h);
    let frame = vec![245u8; (w * h * 4) as usize];
    let t0 = Instant::now();
    let boxes = cpu.execute_frame(&frame)?;
    println!(
        "linux cpu fallback {w}x{h}: boxes={} elapsed={}us",
        boxes.len(),
        t0.elapsed().as_micros()
    );
    Ok(())
}

/// Dummy `GpuBoxDesc` helper check so imports stay balanced.
#[allow(dead_code)]
fn _assert_box_size() {
    let _ = std::mem::size_of::<GpuBoxDesc>();
}
