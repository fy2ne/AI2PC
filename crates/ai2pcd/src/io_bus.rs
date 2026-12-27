//! Hybrid I/O Bus (Direct + Ghost Mode) with atomic pre-commit verification and
//! micro-step F12 kill-switch enforcement.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ai2pc_protocol::ipc::WaitPredicate;
use ai2pc_protocol::keys::{
    is_blocked_key, is_risky_key, resolve_canonical_key, vk_from_code, MOD_ALT, MOD_CTRL, MOD_META,
    MOD_SHIFT,
};
use ai2pc_protocol::{ConfidentialityLevel, SceneGraph, SceneNode, Taint};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::ScreenToClient;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYBD_EVENT_FLAGS, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetCursorPos, GetForegroundWindow, GetSystemMetrics, PostMessageW, SM_CXSCREEN,
    SM_CYSCREEN, WM_CHAR, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP,
};

/// Virtual-key code for F12 (Global Emergency Kill-Switch — never injectable synthetically).
pub const VK_F12: u16 = 0x7B;

const VK_DELETE: u16 = 0x2E;
const VK_F4: u16 = 0x73;
const VK_LWIN: u16 = 0x5B;
const VK_RWIN: u16 = 0x5C;

/// The routing mode chosen for an action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RouteMode {
    /// Hardware injection via `SendInput` (works on all window types).
    Direct,
    /// Background Win32 message posting via `PostMessageW` (native controls only).
    Ghost,
}

/// A single agent action targeting a UI element by scene-graph node ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentAction {
    Click {
        target_id: u32,
    },
    DoubleClick {
        target_id: u32,
    },
    RightClick {
        target_id: u32,
    },
    Drag {
        target_id: u32,
        to_target_id: u32,
    },
    Type {
        target_id: u32,
        text: String,
    },
    Scroll {
        target_id: u32,
        delta_y: i32,
    },
    Key {
        target_id: u32,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        key_code: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        hid_usage: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        vk: Option<u16>,
        #[serde(default)]
        modifiers: u8,
        #[serde(default)]
        is_hotkey: bool,
    },
    Focus {
        target_id: u32,
    },
    Learn {
        target_id: u32,
        label: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        action_result: Option<String>,
    },
}

/// Execution guards and options for an [`AgentAction`].
#[derive(Clone, Debug)]
pub struct DispatchOptions {
    pub expected_seq: Option<u64>,
    pub expected_dhash: Option<u64>,
    pub humanize: bool,
    pub simulate_only: bool,
}

impl Default for DispatchOptions {
    fn default() -> Self {
        Self {
            expected_seq: None,
            expected_dhash: None,
            humanize: true,
            simulate_only: false,
        }
    }
}

/// Result of dispatching an action.
#[derive(Clone, Debug)]
pub struct ActionResult {
    pub action: String,
    pub route: RouteMode,
    pub target_id: u32,
    pub coords: Option<(i32, i32)>,
    pub ok: bool,
    pub simulated: bool,
    pub error: Option<String>,
}

/// Lightweight target fingerprint captured before an action for `ActionVerified`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetSnapshot {
    pub bounds: [i32; 4],
    pub label: Option<String>,
    pub value: Option<String>,
    pub phash: Option<String>,
    pub focused: Option<bool>,
    pub hovered: Option<bool>,
    pub pressed: Option<bool>,
    pub disabled: Option<bool>,
}

impl TargetSnapshot {
    fn from_node(n: &SceneNode) -> Self {
        Self {
            bounds: n.bounds,
            label: n.label.clone(),
            value: n.value.clone(),
            phash: n.phash.clone(),
            focused: n.focused,
            hovered: n.hovered,
            pressed: n.pressed,
            disabled: n.disabled,
        }
    }
}

// ── Coordinate Resolution & Preconditions ────────────────────────────────────

/// Resolve the screen centre of a node from the last known scene graph.
pub fn resolve_coords(graph: &SceneGraph, target_id: u32) -> Option<(i32, i32)> {
    if target_id == 0 {
        return None;
    }
    find_node(&graph.root, target_id).map(|n| {
        let cx = (n.bounds[0] + n.bounds[2]) / 2;
        let cy = (n.bounds[1] + n.bounds[3]) / 2;
        (cx, cy)
    })
}

fn find_node(node: &SceneNode, id: u32) -> Option<&SceneNode> {
    if node.id == id {
        return Some(node);
    }
    node.children.iter().find_map(|c| find_node(c, id))
}

fn find_node_mut(node: &mut SceneNode, target_id: u32) -> Option<&mut SceneNode> {
    if node.id == target_id {
        return Some(node);
    }
    for child in &mut node.children {
        if let Some(found) = find_node_mut(child, target_id) {
            return Some(found);
        }
    }
    None
}

fn parse_phash(phash: Option<&str>) -> Option<u64> {
    phash.and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
}

type PreconditionResult = (Option<(i32, i32)>, (i32, i32));

fn verify_scene_preconditions(
    scene_opt: Option<&SceneGraph>,
    target_id: u32,
    require_target: bool,
    expected_seq: Option<u64>,
    expected_dhash: Option<u64>,
) -> Result<PreconditionResult, String> {
    let Some(scene) = scene_opt else {
        if expected_seq.is_some() || expected_dhash.is_some() || require_target {
            return Err(format!(
                "Node {target_id} not found in scene graph (no active scene)"
            ));
        }
        return Ok((None, (0, 0)));
    };

    if let Some(exp_seq) = expected_seq {
        if scene.seq != exp_seq {
            return Err(format!(
                "ERR_STALE_SEQ: expected seq {exp_seq}, current seq {}",
                scene.seq
            ));
        }
    }

    let node = if target_id != 0 {
        find_node(&scene.root, target_id)
    } else {
        None
    };

    if require_target && node.is_none() {
        return Err(format!("Node {target_id} not found in scene graph"));
    }

    if let Some(exp_hash) = expected_dhash {
        let Some(target) = node else {
            return Err(format!(
                "ERR_DHASH_MISMATCH: target node {target_id} not found"
            ));
        };
        let actual = parse_phash(target.phash.as_deref());
        if actual != Some(exp_hash) {
            return Err(format!(
                "ERR_DHASH_MISMATCH: expected {exp_hash:016x}, actual {}",
                actual
                    .map(|h| format!("{h:016x}"))
                    .unwrap_or_else(|| "none".to_string())
            ));
        }
    }

    let coords = node.map(|n| {
        (
            (n.bounds[0] + n.bounds[2]) / 2,
            (n.bounds[1] + n.bounds[3]) / 2,
        )
    });
    let vp = (scene.viewport.width as i32, scene.viewport.height as i32);
    Ok((coords, vp))
}

// ── Auto-routing ─────────────────────────────────────────────────────────────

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

// ── Direct Mode — SendInput helpers ──────────────────────────────────────────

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

/// Smoothly glides the mouse cursor to `(target_x, target_y)`, checking `stop`
/// on every micro-step so F12 aborts mid-glide immediately.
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
        let (ax, ay) = to_absolute(target_x, target_y, vw, vh);
        let move_ev = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: ax,
                    dy: ay,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let _ = unsafe { SendInput(&[move_ev], std::mem::size_of::<INPUT>() as i32) };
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

        let (ax, ay) = to_absolute(curr_x, curr_y, vw, vh);
        let move_ev = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: ax,
                    dy: ay,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let _ = unsafe { SendInput(&[move_ev], std::mem::size_of::<INPUT>() as i32) };
        std::thread::sleep(step_delay);
        check_stop(stop)?;
    }
    Ok(())
}

fn send_click_commit(x: i32, y: i32, vw: i32, vh: i32, move_first: bool) -> Result<(), String> {
    let (ax, ay) = to_absolute(x, y, vw, vh);
    if move_first {
        let move_ev = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: ax,
                    dy: ay,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let _ = unsafe { SendInput(&[move_ev], std::mem::size_of::<INPUT>() as i32) };
    }

    let down_ev = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_ABSOLUTE,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let up_ev = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_LEFTUP | MOUSEEVENTF_ABSOLUTE,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };

    let events = [down_ev, up_ev];
    let sent = unsafe { SendInput(&events, std::mem::size_of::<INPUT>() as i32) };
    if sent != events.len() as u32 {
        return Err(windows::core::Error::from_win32().to_string());
    }
    Ok(())
}

fn send_right_click_commit(
    x: i32,
    y: i32,
    vw: i32,
    vh: i32,
    move_first: bool,
) -> Result<(), String> {
    let (ax, ay) = to_absolute(x, y, vw, vh);
    let mut events = Vec::with_capacity(3);
    if move_first {
        events.push(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: ax,
                    dy: ay,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    events.push(INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_RIGHTDOWN | MOUSEEVENTF_ABSOLUTE,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    });
    events.push(INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_RIGHTUP | MOUSEEVENTF_ABSOLUTE,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    });
    let sent = unsafe { SendInput(&events, std::mem::size_of::<INPUT>() as i32) };
    if sent != events.len() as u32 {
        return Err(windows::core::Error::from_win32().to_string());
    }
    Ok(())
}

fn send_mouse_btn(
    x: i32,
    y: i32,
    vw: i32,
    vh: i32,
    flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
) -> Result<(), String> {
    let (ax, ay) = to_absolute(x, y, vw, vh);
    let ev = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: 0,
                dwFlags: flags | MOUSEEVENTF_ABSOLUTE,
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

/// Drag from `from` to `to`, checking F12 on every micro-step and releasing on abort.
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

/// Send a canonical W3C/HID/legacy-VK key with optional modifier bitmask.
/// Synthetic `F12` (`0x7B` / HID `0x45`) is unconditionally blocked.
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

/// Type a UTF-16 string via `SendInput`, checking `stop` before every single code unit.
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

/// Send a virtual-key press via `SendInput`. Synthetic `VK_F12` is unconditionally blocked.
pub fn direct_key_checked(vk: u16, stop: &AtomicBool) -> Result<(), String> {
    if vk == VK_F12 {
        return Err("ERR_BLOCKED_KEY: synthetic VK_F12 is prohibited".to_string());
    }
    check_stop(stop)?;

    let vkey = VIRTUAL_KEY(vk);
    let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } as u16;

    let is_extended = matches!(
        vk,
        91 | 92 | 93 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 | 45 | 46
    );
    let base_flags = if is_extended {
        KEYEVENTF_EXTENDEDKEY
    } else {
        KEYBD_EVENT_FLAGS(0)
    };

    let down = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vkey,
                wScan: scan,
                dwFlags: base_flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let up = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vkey,
                wScan: scan,
                dwFlags: base_flags | KEYEVENTF_KEYUP,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };

    unsafe {
        let sent_down = SendInput(&[down], std::mem::size_of::<INPUT>() as i32);
        if sent_down != 1 {
            return Err(windows::core::Error::from_win32().to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
        let sent_up = SendInput(&[up], std::mem::size_of::<INPUT>() as i32);
        if sent_up != 1 {
            return Err(windows::core::Error::from_win32().to_string());
        }
    }
    Ok(())
}

/// Release all modifier keys to prevent stuck keys after chords or cancellations.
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
    let ev = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: delta_y.wrapping_neg() as u32,
                dwFlags: MOUSEEVENTF_WHEEL | MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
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

// ── I/O Bus ──────────────────────────────────────────────────────────────────

pub struct IoBus {
    scene: Arc<Mutex<Option<SceneGraph>>>,
    emergency_stopped: Arc<AtomicBool>,
    diff_deltas: AtomicU64,
    memory: Option<Arc<crate::memory::MemoryStore>>,
}

impl Default for IoBus {
    fn default() -> Self {
        Self::new()
    }
}

impl IoBus {
    pub fn new() -> Self {
        Self {
            scene: Arc::new(Mutex::new(None)),
            emergency_stopped: Arc::new(AtomicBool::new(false)),
            diff_deltas: AtomicU64::new(0),
            memory: None,
        }
    }

    pub fn with_memory(memory: Arc<crate::memory::MemoryStore>) -> Self {
        Self {
            scene: Arc::new(Mutex::new(None)),
            emergency_stopped: Arc::new(AtomicBool::new(false)),
            diff_deltas: AtomicU64::new(0),
            memory: Some(memory),
        }
    }

    pub fn emergency_stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.emergency_stopped)
    }

    pub fn trigger_emergency_stop(&self) {
        self.emergency_stopped.store(true, Ordering::SeqCst);
        release_all_modifiers();
    }

    pub fn reset_emergency_stop(&self) {
        self.emergency_stopped.store(false, Ordering::SeqCst);
    }

    pub fn is_emergency_stopped(&self) -> bool {
        self.emergency_stopped.load(Ordering::SeqCst)
    }

    pub fn update_scene(&self, graph: SceneGraph) {
        *self.scene.lock().unwrap_or_else(|e| e.into_inner()) = Some(graph);
    }

    pub fn record_diff_deltas(&self, count: u32) {
        self.diff_deltas.fetch_add(count as u64, Ordering::Relaxed);
    }

    pub fn diff_delta_count(&self) -> u64 {
        self.diff_deltas.load(Ordering::Relaxed)
    }

    pub fn node_taint(&self, target_id: u32) -> Option<Taint> {
        if target_id == 0 {
            return None;
        }
        let guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
        let scene = guard.as_ref()?;
        let node = find_node(&scene.root, target_id)?;
        Some(node.taint.unwrap_or_else(|| Taint::classify_node(node)))
    }

    /// Resolve a `CropQuery` against the live scene graph and check FIDES secret taint overlap.
    /// Returns `(seq, desktop_rect, local_rect_u32, has_secret_overlap)`.
    pub fn resolve_crop_rect(
        &self,
        target_id: Option<u32>,
        rect: Option<[i32; 4]>,
        expected_seq: Option<u64>,
    ) -> Result<(u64, [i32; 4], [u32; 4], bool), String> {
        let guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
        let scene = guard
            .as_ref()
            .ok_or_else(|| "ERR_NO_SCENE: no active scene graph".to_string())?;
        if let Some(exp) = expected_seq {
            if scene.seq != exp {
                return Err(format!(
                    "ERR_STALE_SEQ: expected seq {exp}, current seq {}",
                    scene.seq
                ));
            }
        }

        let raw_rect = if let Some(id) = target_id {
            let node = find_node(&scene.root, id)
                .ok_or_else(|| format!("Node {id} not found in scene graph"))?;
            node.bounds
        } else if let Some(rc) = rect {
            rc
        } else {
            return Err("ERR_INVALID_CROP: requires target_id or rect".to_string());
        };

        let ox = scene.viewport.origin_x;
        let oy = scene.viewport.origin_y;
        let vw = scene.viewport.width as i32;
        let vh = scene.viewport.height as i32;
        let lx1 = (raw_rect[0].saturating_sub(ox)).clamp(0, vw);
        let ly1 = (raw_rect[1].saturating_sub(oy)).clamp(0, vh);
        let lx2 = (raw_rect[2].saturating_sub(ox)).clamp(0, vw);
        let ly2 = (raw_rect[3].saturating_sub(oy)).clamp(0, vh);
        if lx2 <= lx1 || ly2 <= ly1 {
            return Err("ERR_INVALID_CROP: empty or out-of-viewport rect".to_string());
        }

        let desktop_rect = [ox + lx1, oy + ly1, ox + lx2, oy + ly2];
        let local_rect = [lx1 as u32, ly1 as u32, lx2 as u32, ly2 as u32];
        let has_secret = subtree_has_secret_overlap(&scene.root, desktop_rect);
        Ok((scene.seq, desktop_rect, local_rect, has_secret))
    }

    /// Poll a batch step `wait_until` predicate until satisfied, timed out, or F12 stops us.
    pub fn wait_for_predicate(&self, pred: &WaitPredicate, timeout_ms: u16) -> Result<(), String> {
        if matches!(pred, WaitPredicate::None) {
            return Ok(());
        }
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(u64::from(timeout_ms.min(10_000)));
        loop {
            check_stop(&self.emergency_stopped)?;
            let matched = {
                let guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .as_ref()
                    .is_some_and(|sg| eval_wait_predicate(sg, pred))
            };
            if matched {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err("ERR_WAIT_TIMEOUT: wait_until predicate not satisfied".to_string());
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }

    pub fn snapshot_target_state(&self, target_id: u32) -> (u64, Option<TargetSnapshot>) {
        let guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(g) => {
                let snap = if target_id != 0 {
                    find_node(&g.root, target_id).map(TargetSnapshot::from_node)
                } else {
                    None
                };
                (g.seq, snap)
            }
            None => (0, None),
        }
    }

    pub fn check_target_changed(
        &self,
        target_id: u32,
        before: &Option<TargetSnapshot>,
    ) -> (u64, bool) {
        let (seq, after) = self.snapshot_target_state(target_id);
        let changed = match (before, &after) {
            (Some(b), Some(a)) => b != a,
            (Some(_), None) => true,
            (None, Some(_)) => true,
            (None, None) => false,
        };
        (seq, changed)
    }

    /// Check whether an action targets a secret or destructive element gated in `Assist` mode.
    pub fn risky_target_reason(&self, action: &AgentAction) -> Option<&'static str> {
        if let AgentAction::Key {
            key_code,
            hid_usage,
            vk,
            modifiers,
            ..
        } = action
        {
            if let Some(code) = resolve_canonical_key(key_code.as_deref(), *hid_usage, *vk) {
                if is_risky_key(code, *modifiers) {
                    return Some(
                        "ERR_RISKY_TARGET_DENIED: system/destructive key requires ACT mode",
                    );
                }
            } else if vk
                .is_some_and(|v| matches!(v, VK_F12 | VK_DELETE | VK_F4 | VK_LWIN | VK_RWIN))
            {
                return Some("ERR_RISKY_TARGET_DENIED: system/destructive key requires ACT mode");
            }
        }
        let target_id = match action {
            AgentAction::Click { target_id }
            | AgentAction::DoubleClick { target_id }
            | AgentAction::RightClick { target_id }
            | AgentAction::Drag { target_id, .. }
            | AgentAction::Type { target_id, .. }
            | AgentAction::Scroll { target_id, .. }
            | AgentAction::Key { target_id, .. }
            | AgentAction::Focus { target_id }
            | AgentAction::Learn { target_id, .. } => *target_id,
        };
        if target_id == 0 {
            return None;
        }
        let guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
        let scene = guard.as_ref()?;
        let node = find_node(&scene.root, target_id)?;
        if let Some(t) = node.taint {
            if t.confidentiality == ConfidentialityLevel::Secret {
                return Some("ERR_RISKY_TARGET_DENIED: secret-tainted target requires ACT mode");
            }
        }
        let risky_text = |s: &str| {
            let l = s.to_ascii_lowercase();
            l.contains("password")
                || l.contains("secret")
                || l.contains("token")
                || l.contains("delete")
                || l.contains("format")
                || l.contains("shutdown")
                || l.contains("restart")
                || l.contains("uninstall")
                || l.contains("powershell")
                || l.contains("terminal")
                || l.contains("regedit")
                || l.contains("admin")
        };
        if node.label.as_deref().is_some_and(risky_text)
            || node.class_name.as_deref().is_some_and(risky_text)
        {
            return Some("ERR_RISKY_TARGET_DENIED: high-risk target requires ACT mode");
        }
        None
    }

    pub fn dispatch(&self, action: AgentAction) -> ActionResult {
        self.dispatch_with_options(action, DispatchOptions::default())
    }

    pub fn dispatch_with_options(
        &self,
        action: AgentAction,
        opts: DispatchOptions,
    ) -> ActionResult {
        crate::capture::attach_interactive_desktop();
        let (action_name, target_id) = match &action {
            AgentAction::Click { target_id } => ("CLICK", *target_id),
            AgentAction::DoubleClick { target_id } => ("DOUBLE_CLICK", *target_id),
            AgentAction::RightClick { target_id } => ("RIGHT_CLICK", *target_id),
            AgentAction::Drag { target_id, .. } => ("DRAG", *target_id),
            AgentAction::Type { target_id, .. } => ("TYPE", *target_id),
            AgentAction::Scroll { target_id, .. } => ("SCROLL", *target_id),
            AgentAction::Key {
                target_id,
                is_hotkey,
                ..
            } => (if *is_hotkey { "HOTKEY" } else { "KEY" }, *target_id),
            AgentAction::Focus { target_id } => ("FOCUS", *target_id),
            AgentAction::Learn { target_id, .. } => ("LEARN", *target_id),
        };

        if let AgentAction::Key {
            key_code,
            hid_usage,
            vk,
            ..
        } = &action
        {
            let blocked = resolve_canonical_key(key_code.as_deref(), *hid_usage, *vk)
                .is_some_and(is_blocked_key)
                || *vk == Some(VK_F12);
            if blocked {
                return ActionResult {
                    action: action_name.to_string(),
                    route: RouteMode::Direct,
                    target_id,
                    coords: None,
                    ok: false,
                    simulated: opts.simulate_only,
                    error: Some("ERR_BLOCKED_KEY: synthetic F12 is prohibited".to_string()),
                };
            }
        }

        if !opts.simulate_only && self.is_emergency_stopped() {
            log::warn!(
                "Action {} on node #{} BLOCKED — Global Emergency Stop (F12) is ACTIVE.",
                action_name,
                target_id
            );
            return ActionResult {
                action: action_name.to_string(),
                route: RouteMode::Direct,
                target_id,
                coords: None,
                ok: false,
                simulated: false,
                error: Some(
                    "Global Emergency Stop (F12) is active. Synthetic I/O is locked.".to_string(),
                ),
            };
        }

        let require_target = matches!(
            action,
            AgentAction::Click { .. }
                | AgentAction::DoubleClick { .. }
                | AgentAction::RightClick { .. }
                | AgentAction::Drag { .. }
                | AgentAction::Scroll { .. }
                | AgentAction::Focus { .. }
                | AgentAction::Learn { .. }
        );

        // Plan mode (dry-run simulation): verify preconditions without any OS or DB side effects.
        if opts.simulate_only {
            let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
            let route = detect_route_mode();
            return match verify_scene_preconditions(
                scene_guard.as_ref(),
                target_id,
                require_target,
                opts.expected_seq,
                opts.expected_dhash,
            ) {
                Ok((coords, _)) => ActionResult {
                    action: action_name.to_string(),
                    route,
                    target_id,
                    coords,
                    ok: true,
                    simulated: true,
                    error: None,
                },
                Err(err) => ActionResult {
                    action: action_name.to_string(),
                    route,
                    target_id,
                    coords: None,
                    ok: false,
                    simulated: true,
                    error: Some(err),
                },
            };
        }

        // LEARN updates memory store and local scene graph (guarded by seq/dhash).
        if let AgentAction::Learn {
            target_id,
            ref label,
            ref action_result,
        } = action
        {
            let (learned, phash_found, app_name, err_msg) = {
                let mut scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(err) = verify_scene_preconditions(
                    scene_guard.as_ref(),
                    target_id,
                    true,
                    opts.expected_seq,
                    opts.expected_dhash,
                ) {
                    (false, None, "*".to_string(), Some(err))
                } else {
                    let mut learned = false;
                    let mut phash_found = None;
                    let mut app_name = "*".to_string();
                    if let Some(ref mut scene) = *scene_guard {
                        if let Some(ref active) = scene.active_window {
                            app_name = active.clone();
                        }
                        if let Some(node) = find_node_mut(&mut scene.root, target_id) {
                            node.label = Some(label.clone());
                            node.source = Some("memory".to_string());
                            if let Some(ref ph) = node.phash {
                                phash_found = Some(ph.clone());
                            }
                            learned = true;
                        }
                    }
                    (learned, phash_found, app_name, None)
                }
            };

            if let (Some(phash), Some(ref mem)) = (phash_found, &self.memory) {
                let _ = mem.learn(&phash, &app_name, label, "BUTTON", action_result.as_deref());
            }

            return ActionResult {
                action: "LEARN".to_string(),
                route: RouteMode::Direct,
                target_id,
                coords: None,
                ok: learned,
                simulated: false,
                error: if learned {
                    None
                } else {
                    err_msg.or_else(|| {
                        Some(format!("Node #{target_id} not found in active scene graph"))
                    })
                },
            };
        }

        // Initial precondition check & coordinate snapshot (released before any smooth glide).
        let (coords, (vw, vh)) = {
            let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
            match verify_scene_preconditions(
                scene_guard.as_ref(),
                target_id,
                require_target,
                opts.expected_seq,
                opts.expected_dhash,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    return ActionResult {
                        action: action_name.to_string(),
                        route: detect_route_mode(),
                        target_id,
                        coords: None,
                        ok: false,
                        simulated: false,
                        error: Some(err),
                    };
                }
            }
        };

        let route = detect_route_mode();
        let hwnd = unsafe { GetForegroundWindow() };

        if let Some((x, y)) = coords {
            crate::overlay::DebugOverlay::register_click(
                x as u32,
                y as u32,
                action_name,
                target_id,
            );
        }

        let atomic_click =
            |x0: i32, y0: i32, vw0: i32, vh0: i32, use_ghost: bool| -> Result<(), String> {
                if !use_ghost && opts.humanize {
                    smooth_mouse_move_checked(x0, y0, vw0, vh0, &self.emergency_stopped)?;
                }
                // Atomic pre-commit re-verification while holding scene lock right before button-down.
                let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                check_stop(&self.emergency_stopped)?;
                let (fresh_coords, (fvw, fvh)) = verify_scene_preconditions(
                    scene_guard.as_ref(),
                    target_id,
                    true,
                    opts.expected_seq,
                    opts.expected_dhash,
                )?;
                let (fx, fy) = fresh_coords.ok_or_else(|| format!("Node {target_id} not found"))?;
                check_stop(&self.emergency_stopped)?;
                if use_ghost {
                    let mut pt = POINT { x: fx, y: fy };
                    if unsafe { ScreenToClient(hwnd, &mut pt) }.as_bool() {
                        ghost_click(hwnd, pt.x, pt.y).map_err(|e| e.to_string())
                    } else {
                        Err("ScreenToClient failed".to_string())
                    }
                } else {
                    send_click_commit(fx, fy, fvw, fvh, !opts.humanize || (fx, fy) != (x0, y0))
                }
            };

        let result = match action {
            AgentAction::Click { .. } => {
                if let Some((x, y)) = coords {
                    atomic_click(x, y, vw, vh, route == RouteMode::Ghost)
                } else {
                    Err(format!("Node {target_id} not found in scene graph"))
                }
            }
            AgentAction::DoubleClick { .. } => {
                if let Some((x, y)) = coords {
                    atomic_click(x, y, vw, vh, false).and_then(|()| {
                        std::thread::sleep(std::time::Duration::from_millis(45));
                        check_stop(&self.emergency_stopped)?;
                        send_click_commit(x, y, vw, vh, false)
                    })
                } else {
                    Err(format!("Node {target_id} not found in scene graph"))
                }
            }
            AgentAction::RightClick { .. } => {
                if let Some((x, y)) = coords {
                    if opts.humanize {
                        if let Err(e) =
                            smooth_mouse_move_checked(x, y, vw, vh, &self.emergency_stopped)
                        {
                            return ActionResult {
                                action: action_name.to_string(),
                                route,
                                target_id,
                                coords,
                                ok: false,
                                simulated: false,
                                error: Some(e),
                            };
                        }
                    }
                    let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                    check_stop(&self.emergency_stopped).and_then(|()| {
                        let (fresh_coords, (fvw, fvh)) = verify_scene_preconditions(
                            scene_guard.as_ref(),
                            target_id,
                            true,
                            opts.expected_seq,
                            opts.expected_dhash,
                        )?;
                        let (fx, fy) =
                            fresh_coords.ok_or_else(|| format!("Node {target_id} not found"))?;
                        send_right_click_commit(fx, fy, fvw, fvh, !opts.humanize)
                    })
                } else {
                    Err(format!("Node {target_id} not found in scene graph"))
                }
            }
            AgentAction::Drag { to_target_id, .. } => {
                let dest = {
                    let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                    scene_guard
                        .as_ref()
                        .and_then(|sg| resolve_coords(sg, to_target_id))
                };
                match (coords, dest) {
                    (Some((x1, y1)), Some((x2, y2))) => {
                        let pre = {
                            let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                            check_stop(&self.emergency_stopped).and_then(|()| {
                                verify_scene_preconditions(
                                    scene_guard.as_ref(),
                                    target_id,
                                    true,
                                    opts.expected_seq,
                                    opts.expected_dhash,
                                )
                                .map(|_| ())
                            })
                        };
                        pre.and_then(|()| {
                            direct_drag_checked(
                                (x1, y1),
                                (x2, y2),
                                (vw, vh),
                                opts.humanize,
                                &self.emergency_stopped,
                            )
                        })
                    }
                    (None, _) => Err(format!("Node {target_id} not found in scene graph")),
                    (_, None) => Err(format!(
                        "Drag destination node {to_target_id} not found in scene graph"
                    )),
                }
            }
            AgentAction::Focus { .. } => {
                if let Some((x, y)) = coords {
                    atomic_click(x, y, vw, vh, false)
                } else {
                    Err(format!("Node {target_id} not found in scene graph"))
                }
            }
            AgentAction::Type { text, .. } => {
                if let Some((x, y)) = coords {
                    if let Err(e) = atomic_click(x, y, vw, vh, false) {
                        return ActionResult {
                            action: action_name.to_string(),
                            route,
                            target_id,
                            coords,
                            ok: false,
                            simulated: false,
                            error: Some(e),
                        };
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                // Re-verify preconditions + kill-switch atomically right before keystrokes.
                {
                    let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                    if let Err(e) = check_stop(&self.emergency_stopped) {
                        return ActionResult {
                            action: action_name.to_string(),
                            route,
                            target_id,
                            coords,
                            ok: false,
                            simulated: false,
                            error: Some(e),
                        };
                    }
                    if let Err(e) = verify_scene_preconditions(
                        scene_guard.as_ref(),
                        target_id,
                        false,
                        opts.expected_seq,
                        opts.expected_dhash,
                    ) {
                        return ActionResult {
                            action: action_name.to_string(),
                            route,
                            target_id,
                            coords,
                            ok: false,
                            simulated: false,
                            error: Some(e),
                        };
                    }
                }
                direct_type_checked(&text, &self.emergency_stopped)
            }
            AgentAction::Scroll { delta_y, .. } => {
                let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                check_stop(&self.emergency_stopped).and_then(|()| {
                    let (fresh_coords, (fvw, fvh)) = verify_scene_preconditions(
                        scene_guard.as_ref(),
                        target_id,
                        true,
                        opts.expected_seq,
                        opts.expected_dhash,
                    )?;
                    let (fx, fy) =
                        fresh_coords.ok_or_else(|| format!("Node {target_id} not found"))?;
                    direct_scroll_checked(fx, fy, delta_y, fvw, fvh, &self.emergency_stopped)
                })
            }
            AgentAction::Key {
                key_code,
                hid_usage,
                vk,
                modifiers,
                ..
            } => {
                let pre = {
                    let scene_guard = self.scene.lock().unwrap_or_else(|e| e.into_inner());
                    check_stop(&self.emergency_stopped).and_then(|()| {
                        verify_scene_preconditions(
                            scene_guard.as_ref(),
                            target_id,
                            false,
                            opts.expected_seq,
                            opts.expected_dhash,
                        )
                        .map(|_| ())
                    })
                };
                pre.and_then(|()| {
                    direct_key_combo_checked(
                        key_code.as_deref(),
                        hid_usage,
                        vk,
                        modifiers,
                        &self.emergency_stopped,
                    )
                })
            }
            AgentAction::Learn { .. } => unreachable!(),
        };

        ActionResult {
            action: action_name.to_string(),
            route,
            target_id,
            coords,
            ok: result.is_ok(),
            simulated: false,
            error: result.err(),
        }
    }
}

fn rects_overlap(a: [i32; 4], b: [i32; 4]) -> bool {
    a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]
}

fn subtree_has_secret_overlap(node: &SceneNode, rect: [i32; 4]) -> bool {
    if node.id != 0 && rects_overlap(node.bounds, rect) {
        let taint = node.taint.unwrap_or_else(|| Taint::classify_node(node));
        if taint.confidentiality == ConfidentialityLevel::Secret {
            return true;
        }
    }
    node.children
        .iter()
        .any(|c| subtree_has_secret_overlap(c, rect))
}

fn eval_wait_predicate(sg: &SceneGraph, pred: &WaitPredicate) -> bool {
    match pred {
        WaitPredicate::None => true,
        WaitPredicate::NodeExists { target_id } => find_node(&sg.root, *target_id).is_some(),
        WaitPredicate::NodeGone { target_id } => find_node(&sg.root, *target_id).is_none(),
        WaitPredicate::LabelContains { target_id, text } => find_node(&sg.root, *target_id)
            .and_then(|n| n.label.as_deref())
            .is_some_and(|l| l.contains(text.as_str())),
        WaitPredicate::ValueEquals { target_id, text } => find_node(&sg.root, *target_id)
            .and_then(|n| n.value.as_deref())
            .is_some_and(|v| v == text.as_str()),
        WaitPredicate::SeqChanged { min_seq } => sg.seq >= *min_seq,
        WaitPredicate::DhashChanged {
            target_id,
            prev_dhash,
        } => find_node(&sg.root, *target_id)
            .and_then(|n| parse_phash(n.phash.as_deref()))
            .is_some_and(|h| h != *prev_dhash),
    }
}
