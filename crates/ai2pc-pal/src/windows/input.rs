//! Windows Win32 `SendInput` / `PostMessageW` input injection backend.

use std::sync::atomic::{AtomicBool, Ordering};

use ai2pc_protocol::keys::{
    is_blocked_key, resolve_canonical_key, vk_from_code, MOD_ALT, MOD_CTRL, MOD_META, MOD_SHIFT,
};
use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::ScreenToClient;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE,
    KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
    MAPVK_VK_TO_VSC, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT,
    MOUSE_EVENT_FLAGS, VIRTUAL_KEY, VK_LBUTTON,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetCursorPos, GetForegroundWindow, GetSystemMetrics, PostMessageW, SM_CXSCREEN,
    SM_CYSCREEN, WM_CHAR, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP,
};

use crate::{InputInjector, PalError, PalResult, RouteMode};

pub const VK_F12: u16 = 0x7B;
const VK_LWIN: u16 = 0x5B;

const GHOST_CLASSES: &[&str] = &[
    "#32770",
    "Button",
    "Edit",
    "Static",
    "ListBox",
    "ComboBox",
    "ScrollBar",
    "msctls_trackbar32",
    "SysListView32",
    "SysTreeView32",
];

pub fn detect_route_mode() -> RouteMode {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_invalid() {
        return RouteMode::Direct;
    }

    let mut buf = [0u16; 256];
    let len = unsafe { GetClassNameW(hwnd, &mut buf) };
    if len <= 0 {
        return RouteMode::Direct;
    }

    let class = String::from_utf16_lossy(&buf[..len as usize]);
    if GHOST_CLASSES
        .iter()
        .any(|&c| c.eq_ignore_ascii_case(&class))
    {
        RouteMode::Ghost
    } else {
        RouteMode::Direct
    }
}

pub fn to_absolute(x: i32, y: i32, vw: i32, vh: i32) -> (i32, i32) {
    let sw = if vw > 0 {
        vw
    } else {
        unsafe { GetSystemMetrics(SM_CXSCREEN) }
    };
    let sh = if vh > 0 {
        vh
    } else {
        unsafe { GetSystemMetrics(SM_CYSCREEN) }
    };
    let nx = (x as i64 * 65535) / (sw as i64 - 1).max(1);
    let ny = (y as i64 * 65535) / (sh as i64 - 1).max(1);
    (nx.clamp(0, 65535) as i32, ny.clamp(0, 65535) as i32)
}

fn check_stop(stop: &AtomicBool) -> Result<(), String> {
    if stop.load(Ordering::SeqCst) {
        Err("Global Emergency Stop (F12) is active. Synthetic I/O is locked.".to_string())
    } else {
        Ok(())
    }
}

pub fn smooth_mouse_move_checked(
    target_x: i32,
    target_y: i32,
    vw: i32,
    vh: i32,
    stop: &AtomicBool,
) -> Result<(), String> {
    check_stop(stop)?;

    let mut cur = POINT::default();
    unsafe {
        let _ = GetCursorPos(&mut cur);
    }
    let start_x = cur.x as f32;
    let start_y = cur.y as f32;
    let end_x = target_x as f32;
    let end_y = target_y as f32;

    let dist = ((end_x - start_x).powi(2) + (end_y - start_y).powi(2)).sqrt();
    if dist < 4.0 {
        check_stop(stop)?;
        send_mouse_btn(target_x, target_y, vw, vh, MOUSEEVENTF_MOVE)?;
        return Ok(());
    }

    let steps = ((dist / 45.0).clamp(8.0, 20.0)) as usize;
    let step_delay = std::time::Duration::from_millis((120 / steps).clamp(4, 12) as u64);

    for i in 1..=steps {
        check_stop(stop)?;
        let t = i as f32 / steps as f32;
        let ease = t * t * (3.0 - 2.0 * t);
        let curr_x = (start_x + (end_x - start_x) * ease).round() as i32;
        let curr_y = (start_y + (end_y - start_y) * ease).round() as i32;
        let _ = send_mouse_btn(curr_x, curr_y, vw, vh, MOUSEEVENTF_MOVE);
        std::thread::sleep(step_delay);
        check_stop(stop)?;
    }
    Ok(())
}

fn mouse_input(ax: i32, ay: i32, data: u32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: data,
                dwFlags: flags | MOUSEEVENTF_ABSOLUTE,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn send_mouse_btn(
    x: i32,
    y: i32,
    vw: i32,
    vh: i32,
    flags: MOUSE_EVENT_FLAGS,
) -> Result<(), String> {
    let (ax, ay) = to_absolute(x, y, vw, vh);
    let ev = mouse_input(ax, ay, 0, flags);
    let sent = unsafe { SendInput(&[ev], std::mem::size_of::<INPUT>() as i32) };
    if sent != 1 {
        return Err(windows::core::Error::from_win32().to_string());
    }
    Ok(())
}

pub fn direct_click_checked(
    x: i32,
    y: i32,
    vw: i32,
    vh: i32,
    humanize: bool,
    stop: &AtomicBool,
) -> Result<(), String> {
    check_stop(stop)?;
    if humanize {
        smooth_mouse_move_checked(x, y, vw, vh, stop)?;
    }
    check_stop(stop)?;
    let (ax, ay) = to_absolute(x, y, vw, vh);
    let mut events = Vec::with_capacity(3);
    if !humanize {
        events.push(mouse_input(ax, ay, 0, MOUSEEVENTF_MOVE));
    }
    events.push(mouse_input(ax, ay, 0, MOUSEEVENTF_LEFTDOWN));
    events.push(mouse_input(ax, ay, 0, MOUSEEVENTF_LEFTUP));
    let sent = unsafe { SendInput(&events, std::mem::size_of::<INPUT>() as i32) };
    if sent != events.len() as u32 {
        return Err(windows::core::Error::from_win32().to_string());
    }
    Ok(())
}

pub fn direct_double_click_checked(
    x: i32,
    y: i32,
    vw: i32,
    vh: i32,
    humanize: bool,
    stop: &AtomicBool,
) -> Result<(), String> {
    direct_click_checked(x, y, vw, vh, humanize, stop)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    direct_click_checked(x, y, vw, vh, false, stop)
}

pub fn direct_right_click_checked(
    x: i32,
    y: i32,
    vw: i32,
    vh: i32,
    humanize: bool,
    stop: &AtomicBool,
) -> Result<(), String> {
    check_stop(stop)?;
    if humanize {
        smooth_mouse_move_checked(x, y, vw, vh, stop)?;
    }
    check_stop(stop)?;
    let (ax, ay) = to_absolute(x, y, vw, vh);
    let mut events = Vec::with_capacity(3);
    if !humanize {
        events.push(mouse_input(ax, ay, 0, MOUSEEVENTF_MOVE));
    }
    events.push(mouse_input(ax, ay, 0, MOUSEEVENTF_RIGHTDOWN));
    events.push(mouse_input(ax, ay, 0, MOUSEEVENTF_RIGHTUP));
    let sent = unsafe { SendInput(&events, std::mem::size_of::<INPUT>() as i32) };
    if sent != events.len() as u32 {
        return Err(windows::core::Error::from_win32().to_string());
    }
    Ok(())
}

pub fn direct_drag_checked(
    from: (i32, i32),
    to: (i32, i32),
    vp: (i32, i32),
    humanize: bool,
    stop: &AtomicBool,
) -> Result<(), String> {
    let (x1, y1) = from;
    let (x2, y2) = to;
    let (vw, vh) = vp;
    check_stop(stop)?;
    if humanize {
        smooth_mouse_move_checked(x1, y1, vw, vh, stop)?;
    } else {
        send_mouse_btn(x1, y1, vw, vh, MOUSEEVENTF_MOVE)?;
    }
    check_stop(stop)?;
    send_mouse_btn(x1, y1, vw, vh, MOUSEEVENTF_LEFTDOWN)?;
    let steps = if humanize { 12usize } else { 4usize };
    for i in 1..=steps {
        if let Err(e) = check_stop(stop) {
            let _ = send_mouse_btn(x1, y1, vw, vh, MOUSEEVENTF_LEFTUP);
            return Err(e);
        }
        let t = i as f32 / steps as f32;
        let cx = (x1 as f32 + (x2 - x1) as f32 * t).round() as i32;
        let cy = (y1 as f32 + (y2 - y1) as f32 * t).round() as i32;
        let _ = send_mouse_btn(cx, cy, vw, vh, MOUSEEVENTF_MOVE);
        if humanize {
            std::thread::sleep(std::time::Duration::from_millis(8));
        }
    }
    send_mouse_btn(x2, y2, vw, vh, MOUSEEVENTF_LEFTUP)
}

fn send_vk_event(vk: u16, key_up: bool) -> Result<(), String> {
    let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } as u16;
    let is_extended = matches!(
        vk,
        91 | 92 | 93 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 | 45 | 46 | 0xA3 | 0xA5
    );
    let mut flags = if is_extended {
        KEYEVENTF_EXTENDEDKEY
    } else {
        KEYBD_EVENT_FLAGS(0)
    };
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }
    let ev = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(vk),
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let sent = unsafe { SendInput(&[ev], std::mem::size_of::<INPUT>() as i32) };
    if sent != 1 {
        return Err(windows::core::Error::from_win32().to_string());
    }
    Ok(())
}

pub fn direct_key_combo_checked(
    key_code: Option<&str>,
    hid_usage: Option<u16>,
    vk: Option<u16>,
    modifiers: u8,
    stop: &AtomicBool,
) -> Result<(), String> {
    let resolved_code = resolve_canonical_key(key_code, hid_usage, vk);
    if let Some(code) = resolved_code {
        if is_blocked_key(code) {
            return Err("ERR_BLOCKED_KEY: synthetic F12 is prohibited".to_string());
        }
    }
    let target_vk = match resolved_code.and_then(vk_from_code).or(vk) {
        Some(VK_F12) => return Err("ERR_BLOCKED_KEY: synthetic VK_F12 is prohibited".to_string()),
        Some(v) => v,
        None => return Err("ERR_INVALID_KEY: unrecognized key_code/hid_usage/vk".to_string()),
    };
    check_stop(stop)?;

    let mut mods: Vec<u16> = Vec::with_capacity(4);
    if (modifiers & MOD_CTRL) != 0 {
        mods.push(0x11);
    }
    if (modifiers & MOD_ALT) != 0 {
        mods.push(0x12);
    }
    if (modifiers & MOD_SHIFT) != 0 {
        mods.push(0x10);
    }
    if (modifiers & MOD_META) != 0 {
        mods.push(VK_LWIN);
    }

    for &m in &mods {
        check_stop(stop)?;
        send_vk_event(m, false)?;
    }
    let press_res = (|| -> Result<(), String> {
        check_stop(stop)?;
        send_vk_event(target_vk, false)?;
        std::thread::sleep(std::time::Duration::from_millis(15));
        send_vk_event(target_vk, true)
    })();
    for &m in mods.iter().rev() {
        let _ = send_vk_event(m, true);
    }
    press_res
}

pub fn direct_type_checked(text: &str, stop: &AtomicBool) -> Result<(), String> {
    for ch in text.encode_utf16() {
        check_stop(stop)?;
        let down = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: ch,
                    dwFlags: KEYEVENTF_UNICODE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let up = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: ch,
                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let events = [down, up];
        let sent = unsafe { SendInput(&events, std::mem::size_of::<INPUT>() as i32) };
        if sent != events.len() as u32 {
            return Err(windows::core::Error::from_win32().to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(4));
    }
    Ok(())
}

pub fn direct_key_checked(vk: u16, stop: &AtomicBool) -> Result<(), String> {
    if vk == VK_F12 {
        return Err("ERR_BLOCKED_KEY: synthetic VK_F12 is prohibited".to_string());
    }
    check_stop(stop)?;
    send_vk_event(vk, false)?;
    std::thread::sleep(std::time::Duration::from_millis(15));
    send_vk_event(vk, true)
}

pub fn release_all_modifiers() {
    for &vk in &[0x5B, 0x5C, 0x11, 0x12, 0x10] {
        let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } as u16;
        let up = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(vk),
                    wScan: scan,
                    dwFlags: if vk == 0x5B || vk == 0x5C {
                        KEYEVENTF_KEYUP | KEYEVENTF_EXTENDEDKEY
                    } else {
                        KEYEVENTF_KEYUP
                    },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let _ = unsafe { SendInput(&[up], std::mem::size_of::<INPUT>() as i32) };
    }
}

pub fn direct_scroll_checked(
    x: i32,
    y: i32,
    delta_y: i32,
    vw: i32,
    vh: i32,
    stop: &AtomicBool,
) -> Result<(), String> {
    check_stop(stop)?;
    let (ax, ay) = to_absolute(x, y, vw, vh);
    let ev = mouse_input(
        ax,
        ay,
        delta_y.wrapping_neg() as u32,
        MOUSEEVENTF_WHEEL | MOUSEEVENTF_MOVE,
    );
    let sent = unsafe { SendInput(&[ev], std::mem::size_of::<INPUT>() as i32) };
    if sent != 1 {
        return Err(windows::core::Error::from_win32().to_string());
    }
    Ok(())
}

pub fn ghost_click_foreground(x: i32, y: i32) -> Result<(), String> {
    let hwnd = unsafe { GetForegroundWindow() };
    let mut pt = POINT { x, y };
    if unsafe { ScreenToClient(hwnd, &mut pt) }.as_bool() {
        ghost_click(hwnd, pt.x, pt.y).map_err(|e| e.to_string())
    } else {
        Err("ScreenToClient failed".to_string())
    }
}

pub fn ghost_click(hwnd: HWND, lx: i32, ly: i32) -> windows::core::Result<()> {
    let lparam = LPARAM((((ly as u32 as usize) << 16) | (lx as u32 as usize & 0xffff)) as isize);
    unsafe {
        PostMessageW(Some(hwnd), WM_LBUTTONDOWN, WPARAM(1), lparam)?;
        PostMessageW(Some(hwnd), WM_LBUTTONUP, WPARAM(0), lparam)?;
    }
    Ok(())
}

pub fn ghost_type(hwnd: HWND, text: &str) -> windows::core::Result<()> {
    for ch in text.chars() {
        let w = WPARAM(ch as usize);
        unsafe {
            PostMessageW(Some(hwnd), WM_CHAR, w, LPARAM(1))?;
        }
    }
    Ok(())
}

pub fn ghost_key(hwnd: HWND, vk: u16) -> Result<(), String> {
    if vk == VK_F12 {
        return Err("ERR_BLOCKED_KEY: synthetic VK_F12 is prohibited".to_string());
    }
    let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } as usize;
    let repeat_lparam = LPARAM(((scan << 16) | 1) as isize);
    let up_lparam = LPARAM(((1usize << 31) | (1usize << 30) | (scan << 16) | 1) as isize);
    unsafe {
        PostMessageW(Some(hwnd), WM_KEYDOWN, WPARAM(vk as usize), repeat_lparam)
            .map_err(|e| e.to_string())?;
        PostMessageW(Some(hwnd), WM_KEYUP, WPARAM(vk as usize), up_lparam)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Windows Win32 implementation of [`InputInjector`].
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsInputInjector;

impl InputInjector for WindowsInputInjector {
    fn detect_route_mode(&self) -> RouteMode {
        detect_route_mode()
    }

    fn cursor_pos(&self) -> Option<(i32, i32)> {
        let mut pt = POINT::default();
        unsafe { GetCursorPos(&mut pt) }.ok().map(|_| (pt.x, pt.y))
    }

    fn primary_mouse_down(&self) -> bool {
        unsafe { (GetAsyncKeyState(VK_LBUTTON.0 as i32) as u16 & 0x8000) != 0 }
    }

    fn move_to(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        if humanize {
            smooth_mouse_move_checked(x, y, vp.0, vp.1, stop).map_err(PalError::other)
        } else {
            check_stop(stop).map_err(PalError::other)?;
            send_mouse_btn(x, y, vp.0, vp.1, MOUSEEVENTF_MOVE).map_err(PalError::other)
        }
    }

    fn click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        direct_click_checked(x, y, vp.0, vp.1, humanize, stop).map_err(PalError::other)
    }

    fn double_click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        direct_double_click_checked(x, y, vp.0, vp.1, humanize, stop).map_err(PalError::other)
    }

    fn right_click(
        &self,
        x: i32,
        y: i32,
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        direct_right_click_checked(x, y, vp.0, vp.1, humanize, stop).map_err(PalError::other)
    }

    fn drag(
        &self,
        from: (i32, i32),
        to: (i32, i32),
        vp: (i32, i32),
        humanize: bool,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        direct_drag_checked(from, to, vp, humanize, stop).map_err(PalError::other)
    }

    fn type_text(&self, text: &str, stop: &AtomicBool) -> PalResult<()> {
        direct_type_checked(text, stop).map_err(PalError::other)
    }

    fn scroll(
        &self,
        x: i32,
        y: i32,
        delta_y: i32,
        vp: (i32, i32),
        stop: &AtomicBool,
    ) -> PalResult<()> {
        direct_scroll_checked(x, y, delta_y, vp.0, vp.1, stop).map_err(PalError::other)
    }

    fn key_combo(
        &self,
        key_code: Option<&str>,
        hid_usage: Option<u16>,
        vk: Option<u16>,
        modifiers: u8,
        stop: &AtomicBool,
    ) -> PalResult<()> {
        direct_key_combo_checked(key_code, hid_usage, vk, modifiers, stop).map_err(PalError::other)
    }

    fn release_all_modifiers(&self) {
        release_all_modifiers();
    }
}
