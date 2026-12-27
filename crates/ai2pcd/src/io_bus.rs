//! Hybrid I/O Bus (Direct + Ghost Mode) with atomic pre-commit verification and
//! micro-step F12 kill-switch enforcement.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ai2pc_pal::InputInjector;
use ai2pc_protocol::ipc::WaitPredicate;
use ai2pc_protocol::keys::{is_blocked_key, is_risky_key, resolve_canonical_key};
use ai2pc_protocol::{ConfidentialityLevel, SceneGraph, SceneNode, Taint};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "windows")]
pub use ai2pc_pal::windows::input::{
    direct_click_checked, direct_double_click_checked, direct_drag_checked, direct_key_checked,
    direct_key_combo_checked, direct_right_click_checked, direct_scroll_checked,
    direct_type_checked, ghost_click, ghost_click_foreground, ghost_key, ghost_type,
    release_all_modifiers, smooth_mouse_move_checked, to_absolute, VK_F12,
};

#[cfg(not(target_os = "windows"))]
pub const VK_F12: u16 = 0x7B;

#[cfg(not(target_os = "windows"))]
pub fn release_all_modifiers() {
    ai2pc_pal::platform::new_input_injector().release_all_modifiers();
}

const VK_DELETE: u16 = 0x2E;
const VK_F4: u16 = 0x73;
const VK_LWIN: u16 = 0x5B;
const VK_RWIN: u16 = 0x5C;

pub fn detect_route_mode() -> RouteMode {
    match ai2pc_pal::platform::new_input_injector().detect_route_mode() {
        ai2pc_pal::RouteMode::Direct => RouteMode::Direct,
        ai2pc_pal::RouteMode::Ghost => RouteMode::Ghost,
    }
}

fn check_stop(stop: &AtomicBool) -> Result<(), String> {
    if stop.load(Ordering::SeqCst) {
        Err("Global Emergency Stop (F12) is active. Synthetic I/O is locked.".to_string())
    } else {
        Ok(())
    }
}

fn platform_injector() -> ai2pc_pal::platform::PlatformInputInjector {
    ai2pc_pal::platform::new_input_injector()
}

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

// ── Platform Input Dispatch (delegated to ai2pc-pal) ─────────────────────────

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
        #[cfg(target_os = "windows")]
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
        let injector = platform_injector();

        #[cfg(target_os = "windows")]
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
                    injector
                        .move_to(x0, y0, (vw0, vh0), true, &self.emergency_stopped)
                        .map_err(|e| e.to_string())?;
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
                #[cfg(target_os = "windows")]
                if use_ghost {
                    return ghost_click_foreground(fx, fy);
                }
                let _ = use_ghost;
                let need_move = !opts.humanize || (fx, fy) != (x0, y0);
                injector
                    .click(fx, fy, (fvw, fvh), need_move, &self.emergency_stopped)
                    .map_err(|e| e.to_string())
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
                        injector
                            .click(x, y, (vw, vh), false, &self.emergency_stopped)
                            .map_err(|e| e.to_string())
                    })
                } else {
                    Err(format!("Node {target_id} not found in scene graph"))
                }
            }
            AgentAction::RightClick { .. } => {
                if let Some((x, y)) = coords {
                    if opts.humanize {
                        if let Err(e) =
                            injector.move_to(x, y, (vw, vh), true, &self.emergency_stopped)
                        {
                            return ActionResult {
                                action: action_name.to_string(),
                                route,
                                target_id,
                                coords,
                                ok: false,
                                simulated: false,
                                error: Some(e.to_string()),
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
                        injector
                            .right_click(
                                fx,
                                fy,
                                (fvw, fvh),
                                !opts.humanize,
                                &self.emergency_stopped,
                            )
                            .map_err(|e| e.to_string())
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
                            injector
                                .drag(
                                    (x1, y1),
                                    (x2, y2),
                                    (vw, vh),
                                    opts.humanize,
                                    &self.emergency_stopped,
                                )
                                .map_err(|e| e.to_string())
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
                injector
                    .type_text(&text, &self.emergency_stopped)
                    .map_err(|e| e.to_string())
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
                    injector
                        .scroll(fx, fy, delta_y, (fvw, fvh), &self.emergency_stopped)
                        .map_err(|e| e.to_string())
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
                    injector
                        .key_combo(
                            key_code.as_deref(),
                            hid_usage,
                            vk,
                            modifiers,
                            &self.emergency_stopped,
                        )
                        .map_err(|e| e.to_string())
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
