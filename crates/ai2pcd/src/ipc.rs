use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    mpsc, Arc, Mutex,
};
use std::thread;
use std::time::Duration;

use ai2pc_protocol::ipc::{
    ActionStep, BatchStepResult, CapabilityMode, CropFormat, IpcMessage, WaitPredicate,
};
use ai2pc_protocol::wire::{
    decode_ipc_binary, encode_ipc_binary, is_ai2pc_binary, MAX_BATCH_STEPS, MAX_CROP_BYTES,
    MAX_FRAME_BYTES,
};
use ai2pc_protocol::{ConfidentialityLevel, SceneGraph, Taint, Viewport, PROTOCOL_VERSION};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::channel::{execute_channel, ChannelCaps, ChannelRequest};
use crate::cli::{constant_time_eq, DEFAULT_PIPE_NAME, DEFAULT_TCP_ADDR};
use crate::io_bus::{AgentAction, DispatchOptions, IoBus, RouteMode};

const PIPE_ACCESS_DUPLEX: u32 = 3;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WireCodec {
    Binary,
    Json,
}

impl WireCodec {
    fn as_str(self) -> &'static str {
        match self {
            WireCodec::Binary => "binary",
            WireCodec::Json => "json",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SecurityConfig {
    pub allow_control: bool,
    pub auth_token: Option<String>,
}

type OutboundMsg = (WireCodec, IpcMessage);
type ClientEntry = (u64, WireCodec, mpsc::SyncSender<OutboundMsg>);

/// `(width, height, raw_pixels, zero_copy)` returned by the capture thread.
pub type CropPayload = (u32, u32, Vec<u8>, bool);

/// Zero-copy crop request sent from IPC client thread to the capture thread.
pub struct CropJob {
    pub local_rect: [u32; 4],
    pub format: CropFormat,
    pub reply: mpsc::SyncSender<Result<CropPayload, String>>,
}

pub struct IpcServer {
    pipe_name: String,
    tcp_addr: Option<String>,
    security: Arc<SecurityConfig>,
    /// Authenticated clients only — clients are NEVER registered here before a valid Handshake.
    clients: Arc<Mutex<Vec<ClientEntry>>>,
    next_client_id: Arc<AtomicU64>,
    latest_snapshot: Arc<Mutex<Option<SceneGraph>>>,
    crop_tx: Arc<Mutex<Option<mpsc::SyncSender<CropJob>>>>,
}

impl Default for IpcServer {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcServer {
    pub fn new() -> Self {
        Self::with_config(DEFAULT_PIPE_NAME, Some(DEFAULT_TCP_ADDR))
    }

    pub fn with_config(pipe_name: impl Into<String>, tcp_addr: Option<impl Into<String>>) -> Self {
        Self::with_security(pipe_name, tcp_addr, SecurityConfig::default())
    }

    pub fn with_security(
        pipe_name: impl Into<String>,
        tcp_addr: Option<impl Into<String>>,
        security: SecurityConfig,
    ) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            tcp_addr: tcp_addr.map(|a| a.into()),
            security: Arc::new(security),
            clients: Arc::new(Mutex::new(Vec::new())),
            next_client_id: Arc::new(AtomicU64::new(1)),
            latest_snapshot: Arc::new(Mutex::new(None)),
            crop_tx: Arc::new(Mutex::new(None)),
        }
    }

    /// Wire the capture thread's zero-copy VRAM crop channel.
    pub fn set_crop_sender(&self, tx: mpsc::SyncSender<CropJob>) {
        *self.crop_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    pub fn start(&self, io_bus: Arc<IoBus>) {
        let clients_tcp = Arc::clone(&self.clients);
        let next_id_tcp = Arc::clone(&self.next_client_id);
        let latest_snapshot_tcp = Arc::clone(&self.latest_snapshot);
        let security_tcp = Arc::clone(&self.security);
        let bus_tcp = Arc::clone(&io_bus);
        let crop_tcp = Arc::clone(&self.crop_tx);

        // 1. Loopback TCP server
        if let Some(addr) = self.tcp_addr.clone() {
            thread::spawn(move || {
                let listener = match std::net::TcpListener::bind(&addr) {
                    Ok(l) => {
                        log::info!("IPC Server listening on TCP {addr}");
                        l
                    }
                    Err(e) => {
                        log::warn!("Could not bind TCP IPC on {addr}: {e}");
                        return;
                    }
                };

                for stream_res in listener.incoming() {
                    match stream_res {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            let client_id = next_id_tcp.fetch_add(1, Ordering::Relaxed);
                            log::info!(
                                "Client #{client_id} connected to IPC via TCP (awaiting handshake)"
                            );
                            let (tx, rx) = mpsc::sync_channel::<OutboundMsg>(128);

                            let read_stream = match stream.try_clone() {
                                Ok(s) => s,
                                Err(_) => continue,
                            };
                            let write_stream = stream;

                            let clients = Arc::clone(&clients_tcp);
                            let client_snap = Arc::clone(&latest_snapshot_tcp);
                            let security = Arc::clone(&security_tcp);
                            let bus = Arc::clone(&bus_tcp);
                            let crop_tx = Arc::clone(&crop_tcp);

                            thread::spawn(move || {
                                handle_client(
                                    client_id,
                                    clients,
                                    read_stream,
                                    write_stream,
                                    rx,
                                    tx,
                                    client_snap,
                                    security,
                                    bus,
                                    crop_tx,
                                );
                            });
                        }
                        Err(e) => {
                            log::debug!("TCP accept error: {e}");
                        }
                    }
                }
            });
        }

        let clients = Arc::clone(&self.clients);
        let next_id = Arc::clone(&self.next_client_id);
        let latest_snapshot = Arc::clone(&self.latest_snapshot);
        let security = Arc::clone(&self.security);
        let crop_pipe = Arc::clone(&self.crop_tx);
        let pipe_name_str = self.pipe_name.clone();

        // 2. Windows Named Pipe server with owner-only DACL
        thread::spawn(move || {
            log::info!("IPC Server listening on {pipe_name_str}");
            loop {
                let pipe_name: Vec<u16> = std::ffi::OsStr::new(&pipe_name_str)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();

                let handle = create_owner_only_pipe(&pipe_name);
                if handle == INVALID_HANDLE_VALUE {
                    log::error!("Failed to create named pipe");
                    thread::sleep(Duration::from_secs(1));
                    continue;
                }

                let connected = unsafe {
                    let res = ConnectNamedPipe(handle, None);
                    res.is_ok() || GetLastError() == ERROR_PIPE_CONNECTED
                };

                if connected {
                    let client_id = next_id.fetch_add(1, Ordering::Relaxed);
                    log::info!("Client #{client_id} connected to IPC pipe (awaiting handshake)");
                    let (tx, rx) = mpsc::sync_channel::<OutboundMsg>(128);

                    let file = unsafe { File::from_raw_handle(handle.0 as _) };
                    let read_file = match file.try_clone() {
                        Ok(f) => f,
                        Err(_) => continue,
                    };
                    let write_file = file;

                    let clients_handle = Arc::clone(&clients);
                    let client_snap = Arc::clone(&latest_snapshot);
                    let sec = Arc::clone(&security);
                    let bus = Arc::clone(&io_bus);
                    let crop_tx = Arc::clone(&crop_pipe);

                    thread::spawn(move || {
                        handle_client(
                            client_id,
                            clients_handle,
                            read_file,
                            write_file,
                            rx,
                            tx,
                            client_snap,
                            sec,
                            bus,
                            crop_tx,
                        );
                    });
                } else {
                    unsafe {
                        let _ = DisconnectNamedPipe(handle);
                    }
                }
            }
        });
    }

    pub fn update_latest_snapshot(&self, snap: SceneGraph) {
        *self
            .latest_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(snap);
    }

    pub fn broadcast(&self, msg: IpcMessage) {
        if let IpcMessage::Snapshot(snap) = &msg {
            *self
                .latest_snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(snap.clone());
        }

        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        clients.retain(|(_, codec, tx)| match tx.try_send((*codec, msg.clone())) {
            Ok(_) => true,
            Err(mpsc::TrySendError::Full(_)) => {
                log::warn!("Client pipe buffer full, dropping client");
                false
            }
            Err(mpsc::TrySendError::Disconnected(_)) => false,
        });
    }
}

fn create_owner_only_pipe(pipe_name: &[u16]) -> windows::Win32::Foundation::HANDLE {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let sddl_ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:(A;;GA;;;OW)"),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_ok();

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        let handle = CreateNamedPipeW(
            PCWSTR(pipe_name.as_ptr()),
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX),
            windows::Win32::System::Pipes::NAMED_PIPE_MODE(
                PIPE_TYPE_BYTE.0
                    | PIPE_READMODE_BYTE.0
                    | PIPE_WAIT.0
                    | PIPE_REJECT_REMOTE_CLIENTS.0,
            ),
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            if sddl_ok { Some(&sa) } else { None },
        );

        if sddl_ok && !sd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }

        handle
    }
}

#[derive(Clone, Debug)]
struct SessionAuth {
    mode: CapabilityMode,
    codec: WireCodec,
    allow_memory_write: bool,
    channel_caps: ChannelCaps,
}

#[allow(clippy::too_many_arguments)]
fn build_agent_action(
    action: &str,
    target_id: u32,
    text: Option<String>,
    delta_y: Option<i32>,
    vk: Option<u16>,
    label: Option<String>,
    action_result: Option<String>,
    key_code: Option<String>,
    hid_usage: Option<u16>,
    modifiers: Option<u8>,
    to_target_id: Option<u32>,
) -> Option<AgentAction> {
    match action {
        "CLICK" => Some(AgentAction::Click { target_id }),
        "DOUBLE_CLICK" => Some(AgentAction::DoubleClick { target_id }),
        "RIGHT_CLICK" => Some(AgentAction::RightClick { target_id }),
        "DRAG" => to_target_id.map(|dest| AgentAction::Drag {
            target_id,
            to_target_id: dest,
        }),
        "TYPE" => text.map(|t| AgentAction::Type { target_id, text: t }),
        "SCROLL" => Some(AgentAction::Scroll {
            target_id,
            delta_y: delta_y.unwrap_or(-120),
        }),
        "KEY" | "HOTKEY" => {
            if key_code.is_none() && hid_usage.is_none() && vk.is_none() {
                None
            } else {
                Some(AgentAction::Key {
                    target_id,
                    key_code,
                    hid_usage,
                    vk,
                    modifiers: modifiers.unwrap_or(0),
                    is_hotkey: action == "HOTKEY",
                })
            }
        }
        "FOCUS" => Some(AgentAction::Focus { target_id }),
        "LEARN" => label.map(|lbl| AgentAction::Learn {
            target_id,
            label: lbl,
            action_result,
        }),
        other => {
            log::warn!("Unknown action type: {other}");
            None
        }
    }
}

fn authorize_handshake(
    protocol: &str,
    mode: CapabilityMode,
    token: Option<&str>,
    codec: Option<&str>,
    security: &SecurityConfig,
) -> Result<WireCodec, String> {
    if protocol != PROTOCOL_VERSION {
        return Err(format!(
            "ERR_UNSUPPORTED_PROTOCOL: expected {PROTOCOL_VERSION}, got {protocol}"
        ));
    }

    let negotiated_codec = match codec {
        None | Some("binary") => WireCodec::Binary,
        Some("json") => WireCodec::Json,
        Some(other) => {
            return Err(format!(
                "ERR_UNSUPPORTED_CODEC: expected 'binary' or 'json', got '{other}'"
            ))
        }
    };

    let token_valid = || -> bool {
        match (security.auth_token.as_deref(), token) {
            (Some(expected), Some(provided)) if !expected.is_empty() => {
                constant_time_eq(expected.as_bytes(), provided.as_bytes())
            }
            _ => false,
        }
    };

    match mode {
        CapabilityMode::Observe | CapabilityMode::Plan => Ok(negotiated_codec),
        CapabilityMode::Assist => {
            if !token_valid() {
                return Err(
                    "ERR_AUTH_FAILED: valid bearer token required for ASSIST mode".to_string(),
                );
            }
            Ok(negotiated_codec)
        }
        CapabilityMode::Act => {
            if !security.allow_control {
                return Err(
                    "ERR_CONTROL_DISABLED: daemon requires --allow-control for ACT mode"
                        .to_string(),
                );
            }
            if !token_valid() {
                return Err("ERR_AUTH_FAILED: valid bearer token required for ACT mode".to_string());
            }
            Ok(negotiated_codec)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_client<R, W>(
    client_id: u64,
    clients: Arc<Mutex<Vec<ClientEntry>>>,
    mut reader: R,
    mut writer: W,
    rx: mpsc::Receiver<OutboundMsg>,
    write_tx: mpsc::SyncSender<OutboundMsg>,
    client_snap: Arc<Mutex<Option<SceneGraph>>>,
    security: Arc<SecurityConfig>,
    bus: Arc<IoBus>,
    crop_tx: Arc<Mutex<Option<mpsc::SyncSender<CropJob>>>>,
) where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    thread::spawn(move || {
        while let Ok((codec, msg)) = rx.recv() {
            if let Err(e) = send_msg(&mut writer, codec, &msg) {
                log::debug!("Client #{client_id} write loop terminated: {e}");
                break;
            }
        }
    });

    crate::capture::attach_interactive_desktop();
    let mut session: Option<SessionAuth> = None;

    loop {
        let (in_codec, msg) = match recv_msg(&mut reader) {
            Ok(pair) => pair,
            Err(e) => {
                log::debug!("Client #{client_id} read loop terminated: {e}");
                break;
            }
        };

        match msg {
            IpcMessage::Handshake {
                protocol,
                capabilities,
                mode,
                token,
                codec,
            } => {
                let vp = client_snap
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|s| s.viewport.clone())
                    .unwrap_or_else(|| Viewport::new(1920, 1080, 1.0));

                // Forbid mid-session privilege escalation: reject any second Handshake.
                if let Some(ref active) = session {
                    let ack = IpcMessage::HandshakeAck {
                        viewport: vp,
                        mode: active.mode,
                        codec: active.codec.as_str().to_string(),
                        ok: false,
                        error: Some(
                            "ERR_ESCALATION_DENIED: mid-session re-handshake is forbidden"
                                .to_string(),
                        ),
                    };
                    let _ = write_tx.try_send((active.codec, ack));
                    continue;
                }

                match authorize_handshake(
                    &protocol,
                    mode,
                    token.as_deref(),
                    codec.as_deref(),
                    &security,
                ) {
                    Ok(negotiated_codec) => {
                        let allow_memory_write = capabilities.iter().any(|c| c == "memory.write");
                        let channel_caps = ChannelCaps::from_capabilities(&capabilities);
                        log::info!(
                            "Client #{client_id} authenticated: protocol={protocol} mode={mode:?} codec={} caps={capabilities:?}",
                            negotiated_codec.as_str()
                        );
                        session = Some(SessionAuth {
                            mode,
                            codec: negotiated_codec,
                            allow_memory_write,
                            channel_caps,
                        });

                        let ack = IpcMessage::HandshakeAck {
                            viewport: vp,
                            mode,
                            codec: negotiated_codec.as_str().to_string(),
                            ok: true,
                            error: None,
                        };
                        let _ = write_tx.send((negotiated_codec, ack));

                        // Deliver initial snapshot ONLY after valid handshake completes.
                        let snapshot = client_snap
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        if let Some(snap) = snapshot {
                            let _ =
                                write_tx.try_send((negotiated_codec, IpcMessage::Snapshot(snap)));
                        }

                        // Register client for subsequent broadcasts ONLY after valid handshake.
                        clients.lock().unwrap_or_else(|e| e.into_inner()).push((
                            client_id,
                            negotiated_codec,
                            write_tx.clone(),
                        ));
                    }
                    Err(err_msg) => {
                        log::warn!("Client #{client_id} handshake rejected: {err_msg}");
                        let ack = IpcMessage::HandshakeAck {
                            viewport: vp,
                            mode: CapabilityMode::Observe,
                            codec: in_codec.as_str().to_string(),
                            ok: false,
                            error: Some(err_msg),
                        };
                        let _ = write_tx.send((in_codec, ack));
                    }
                }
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
                let Some(ref active) = session else {
                    let reply = IpcMessage::ActionResult {
                        req_id,
                        action,
                        target_id,
                        route: "DIRECT".to_string(),
                        ok: false,
                        simulated: false,
                        error: Some(
                            "ERR_NOT_HANDSHAKEN: handshake required before actions".to_string(),
                        ),
                    };
                    let _ = write_tx.try_send((in_codec, reply));
                    continue;
                };

                let out_codec = active.codec;

                // Observe mode is strictly read-only: reject all Actions and Learn.
                if active.mode == CapabilityMode::Observe {
                    let reply = IpcMessage::ActionResult {
                        req_id,
                        action,
                        target_id,
                        route: "DIRECT".to_string(),
                        ok: false,
                        simulated: false,
                        error: Some("ERR_CAPABILITY_DENIED: OBSERVE mode is read-only".to_string()),
                    };
                    let _ = write_tx.try_send((out_codec, reply));
                    continue;
                }

                let agent_action = build_agent_action(
                    &action,
                    target_id,
                    text,
                    delta_y,
                    vk,
                    label,
                    action_result,
                    key_code,
                    hid_usage,
                    modifiers,
                    to_target_id,
                );

                let Some(act) = agent_action else {
                    let reply = IpcMessage::ActionResult {
                        req_id,
                        action,
                        target_id,
                        route: "DIRECT".to_string(),
                        ok: false,
                        simulated: active.mode == CapabilityMode::Plan,
                        error: Some(
                            "ERR_INVALID_ACTION: unknown action or missing required fields"
                                .to_string(),
                        ),
                    };
                    let _ = write_tx.try_send((out_codec, reply));
                    continue;
                };

                // Assist mode gates LEARN behind `memory.write` capability and blocks risky targets.
                if active.mode == CapabilityMode::Assist {
                    if matches!(act, AgentAction::Learn { .. }) && !active.allow_memory_write {
                        let reply = IpcMessage::ActionResult {
                            req_id,
                            action,
                            target_id,
                            route: "DIRECT".to_string(),
                            ok: false,
                            simulated: false,
                            error: Some(
                                "ERR_CAPABILITY_DENIED: memory.write capability required for LEARN in ASSIST mode"
                                    .to_string(),
                            ),
                        };
                        let _ = write_tx.try_send((out_codec, reply));
                        continue;
                    }
                    if let Some(reason) = bus.risky_target_reason(&act) {
                        let reply = IpcMessage::ActionResult {
                            req_id,
                            action,
                            target_id,
                            route: "DIRECT".to_string(),
                            ok: false,
                            simulated: false,
                            error: Some(reason.to_string()),
                        };
                        let _ = write_tx.try_send((out_codec, reply));
                        continue;
                    }
                }

                let simulate_only = active.mode == CapabilityMode::Plan;
                let deltas_before = bus.diff_delta_count();
                let (_, target_before) = if verify_ms.is_some() && !simulate_only {
                    bus.snapshot_target_state(target_id)
                } else {
                    (0, None)
                };

                let result = bus.dispatch_with_options(
                    act,
                    DispatchOptions {
                        expected_seq,
                        expected_dhash,
                        humanize: humanize.unwrap_or(true),
                        simulate_only,
                    },
                );

                log::info!(
                    "I/O Bus: {} node={} route={:?} ok={} sim={} {:?}",
                    result.action,
                    result.target_id,
                    result.route,
                    result.ok,
                    result.simulated,
                    result.error
                );

                let route = match result.route {
                    RouteMode::Direct => "DIRECT",
                    RouteMode::Ghost => "GHOST",
                };
                let act_name = result.action.clone();
                let res_ok = result.ok;
                let res_sim = result.simulated;

                let reply = IpcMessage::ActionResult {
                    req_id,
                    action: result.action,
                    target_id: result.target_id,
                    route: route.to_string(),
                    ok: result.ok,
                    simulated: result.simulated,
                    error: result.error,
                };
                let _ = write_tx.try_send((out_codec, reply));

                if res_ok && !res_sim {
                    if let Some(ms) = verify_ms {
                        let bus_v = Arc::clone(&bus);
                        let tx_v = write_tx.clone();
                        let wait_ms = u64::from(ms.min(5000));
                        thread::spawn(move || {
                            if wait_ms > 0 {
                                thread::sleep(Duration::from_millis(wait_ms));
                            }
                            let deltas_after = bus_v.diff_delta_count();
                            let caused_deltas = deltas_after.saturating_sub(deltas_before) as u32;
                            let (seq_after, target_changed) =
                                bus_v.check_target_changed(target_id, &target_before);
                            let verified = IpcMessage::ActionVerified {
                                req_id,
                                action: act_name,
                                target_id,
                                ok: caused_deltas > 0 || target_changed,
                                caused_deltas,
                                target_changed,
                                seq: seq_after,
                                error: None,
                            };
                            let _ = tx_v.try_send((out_codec, verified));
                        });
                    }
                }
            }
            IpcMessage::ActionBatch {
                req_id,
                stop_on_error,
                stop_on_dhash_drift,
                expected_seq,
                steps,
            } => {
                let Some(ref active) = session else {
                    let _ = write_tx.try_send((
                        in_codec,
                        IpcMessage::ActionBatchResult {
                            req_id,
                            ok: false,
                            completed: 0,
                            simulated: false,
                            results: Vec::new(),
                            error: Some(
                                "ERR_NOT_HANDSHAKEN: handshake required before action batches"
                                    .to_string(),
                            ),
                        },
                    ));
                    continue;
                };
                let out_codec = active.codec;
                if active.mode == CapabilityMode::Observe {
                    let _ = write_tx.try_send((
                        out_codec,
                        IpcMessage::ActionBatchResult {
                            req_id,
                            ok: false,
                            completed: 0,
                            simulated: false,
                            results: Vec::new(),
                            error: Some(
                                "ERR_CAPABILITY_DENIED: OBSERVE mode is read-only".to_string(),
                            ),
                        },
                    ));
                    continue;
                }
                if steps.is_empty() || steps.len() > MAX_BATCH_STEPS {
                    let _ = write_tx.try_send((
                        out_codec,
                        IpcMessage::ActionBatchResult {
                            req_id,
                            ok: false,
                            completed: 0,
                            simulated: active.mode == CapabilityMode::Plan,
                            results: Vec::new(),
                            error: Some(
                                "ERR_INVALID_BATCH: steps must be in 1..=MAX_BATCH_STEPS"
                                    .to_string(),
                            ),
                        },
                    ));
                    continue;
                }

                let reply = run_action_batch(
                    req_id,
                    stop_on_error,
                    stop_on_dhash_drift,
                    expected_seq,
                    steps,
                    active,
                    &bus,
                );
                let _ = write_tx.try_send((out_codec, reply));
            }
            IpcMessage::CropQuery {
                req_id,
                target_id,
                rect,
                target_dpi: _,
                expected_seq,
                format,
            } => {
                let Some(ref active) = session else {
                    let _ = write_tx.try_send((
                        in_codec,
                        IpcMessage::CropResult {
                            req_id,
                            ok: false,
                            seq: 0,
                            rect: [0; 4],
                            width: 0,
                            height: 0,
                            format,
                            zero_copy: false,
                            pixels: Vec::new(),
                            error: Some(
                                "ERR_NOT_HANDSHAKEN: handshake required before crop queries"
                                    .to_string(),
                            ),
                        },
                    ));
                    continue;
                };
                let out_codec = active.codec;
                let reply = handle_crop_query(
                    req_id,
                    target_id,
                    rect,
                    expected_seq,
                    format,
                    active.mode,
                    &bus,
                    &crop_tx,
                );
                let _ = write_tx.try_send((out_codec, reply));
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
                let Some(ref active) = session else {
                    let _ = write_tx.try_send((
                        in_codec,
                        IpcMessage::ChannelResult {
                            req_id,
                            kind,
                            ok: false,
                            simulated: false,
                            exit_code: None,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            truncated: false,
                            error: Some(
                                "ERR_NOT_HANDSHAKEN: handshake required before channel commands"
                                    .to_string(),
                            ),
                        },
                    ));
                    continue;
                };
                let out_codec = active.codec;
                let mut effective_taint = taint.unwrap_or(Taint::new(
                    ai2pc_protocol::IntegrityLevel::Trusted,
                    ConfidentialityLevel::Public,
                ));
                if let Some(node_id) = source_node_id {
                    if let Some(nt) = bus.node_taint(node_id) {
                        effective_taint = effective_taint.join(nt);
                    }
                }
                let stop_flag = bus.emergency_stop_flag();
                let outcome = execute_channel(
                    active.mode,
                    security.allow_control,
                    &active.channel_caps,
                    ChannelRequest {
                        kind,
                        program: program.as_deref(),
                        args: &args,
                        path: path.as_deref(),
                        max_bytes,
                        timeout_ms,
                        effective_taint,
                    },
                    &stop_flag,
                );
                let _ = write_tx.try_send((
                    out_codec,
                    IpcMessage::ChannelResult {
                        req_id,
                        kind,
                        ok: outcome.ok,
                        simulated: outcome.simulated,
                        exit_code: outcome.exit_code,
                        stdout: outcome.stdout,
                        stderr: outcome.stderr,
                        truncated: outcome.truncated,
                        error: outcome.error,
                    },
                ));
            }
            _ => {}
        }
    }

    clients
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(id, _, _)| *id != client_id);
    log::debug!("Client #{client_id} disconnected");
}

fn run_action_batch(
    req_id: u64,
    stop_on_error: bool,
    stop_on_dhash_drift: bool,
    batch_expected_seq: Option<u64>,
    steps: Vec<ActionStep>,
    active: &SessionAuth,
    bus: &IoBus,
) -> IpcMessage {
    let simulate_only = active.mode == CapabilityMode::Plan;
    let mut results = Vec::with_capacity(steps.len());
    let mut completed: u16 = 0;
    let mut batch_err: Option<String> = None;

    for (idx, step) in steps.into_iter().enumerate() {
        if !simulate_only && bus.is_emergency_stopped() {
            batch_err = Some("Global Emergency Stop (F12) aborted action batch".to_string());
            break;
        }
        let step_seq = step
            .expected_seq
            .or(if idx == 0 { batch_expected_seq } else { None });
        let Some(act) = build_agent_action(
            &step.action,
            step.target_id,
            step.text,
            step.delta_y,
            step.vk,
            step.label,
            step.action_result,
            step.key_code,
            step.hid_usage,
            step.modifiers,
            step.to_target_id,
        ) else {
            let err = "ERR_INVALID_ACTION: unknown action or missing required fields".to_string();
            results.push(BatchStepResult {
                index: idx as u16,
                action: step.action,
                target_id: step.target_id,
                route: "DIRECT".to_string(),
                ok: false,
                simulated: simulate_only,
                error: Some(err.clone()),
            });
            batch_err = Some(err);
            if stop_on_error {
                break;
            }
            continue;
        };

        if active.mode == CapabilityMode::Assist {
            if matches!(act, AgentAction::Learn { .. }) && !active.allow_memory_write {
                let err = "ERR_CAPABILITY_DENIED: memory.write capability required for LEARN in ASSIST mode".to_string();
                results.push(BatchStepResult {
                    index: idx as u16,
                    action: step.action,
                    target_id: step.target_id,
                    route: "DIRECT".to_string(),
                    ok: false,
                    simulated: false,
                    error: Some(err.clone()),
                });
                batch_err = Some(err);
                if stop_on_error {
                    break;
                }
                continue;
            }
            if let Some(reason) = bus.risky_target_reason(&act) {
                let err = reason.to_string();
                results.push(BatchStepResult {
                    index: idx as u16,
                    action: step.action,
                    target_id: step.target_id,
                    route: "DIRECT".to_string(),
                    ok: false,
                    simulated: false,
                    error: Some(err.clone()),
                });
                batch_err = Some(err);
                if stop_on_error {
                    break;
                }
                continue;
            }
        }

        let res = bus.dispatch_with_options(
            act,
            DispatchOptions {
                expected_seq: step_seq,
                expected_dhash: step.expected_dhash,
                humanize: step.humanize.unwrap_or(true),
                simulate_only,
            },
        );
        let route = match res.route {
            RouteMode::Direct => "DIRECT",
            RouteMode::Ghost => "GHOST",
        }
        .to_string();
        let is_drift = res
            .error
            .as_deref()
            .is_some_and(|e| e.contains("ERR_DHASH_MISMATCH") || e.contains("ERR_STALE_SEQ"));

        let mut step_ok = res.ok;
        let mut step_err = res.error;
        if step_ok && !simulate_only {
            if let Some(ref pred) = step.wait_until {
                if !matches!(pred, WaitPredicate::None) {
                    if let Err(e) =
                        bus.wait_for_predicate(pred, step.wait_timeout_ms.unwrap_or(1000))
                    {
                        step_ok = false;
                        step_err = Some(e);
                    }
                }
            }
        }

        if step_ok {
            completed = completed.saturating_add(1);
        }
        results.push(BatchStepResult {
            index: idx as u16,
            action: res.action,
            target_id: res.target_id,
            route,
            ok: step_ok,
            simulated: res.simulated,
            error: step_err.clone(),
        });

        if !step_ok {
            batch_err = step_err;
            if stop_on_error || (stop_on_dhash_drift && is_drift) {
                break;
            }
        }
    }

    IpcMessage::ActionBatchResult {
        req_id,
        ok: batch_err.is_none(),
        completed,
        simulated: simulate_only,
        results,
        error: batch_err,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_crop_query(
    req_id: u64,
    target_id: Option<u32>,
    rect: Option<[i32; 4]>,
    expected_seq: Option<u64>,
    format: CropFormat,
    mode: CapabilityMode,
    bus: &IoBus,
    crop_tx: &Arc<Mutex<Option<mpsc::SyncSender<CropJob>>>>,
) -> IpcMessage {
    let fail = |seq: u64, rc: [i32; 4], msg: String| IpcMessage::CropResult {
        req_id,
        ok: false,
        seq,
        rect: rc,
        width: 0,
        height: 0,
        format,
        zero_copy: false,
        pixels: Vec::new(),
        error: Some(msg),
    };

    let (seq, desktop_rect, local_rect, has_secret) =
        match bus.resolve_crop_rect(target_id, rect, expected_seq) {
            Ok(v) => v,
            Err(e) => return fail(0, [0; 4], e),
        };

    if has_secret && mode != CapabilityMode::Act {
        return fail(
            seq,
            desktop_rect,
            "ERR_TAINT_DENIED: secret-tainted crop region requires ACT mode".to_string(),
        );
    }

    let cw = local_rect[2].saturating_sub(local_rect[0]);
    let ch = local_rect[3].saturating_sub(local_rect[1]);
    let byte_est = u64::from(cw)
        .saturating_mul(u64::from(ch))
        .saturating_mul(4);
    if byte_est > MAX_CROP_BYTES as u64 {
        return fail(
            seq,
            desktop_rect,
            "ERR_CROP_TOO_LARGE: requested crop exceeds MAX_CROP_BYTES (4 MiB)".to_string(),
        );
    }

    let tx_opt = crop_tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(tx) = tx_opt else {
        return fail(
            seq,
            desktop_rect,
            "ERR_CROP_UNAVAILABLE: capture crop channel not initialized".to_string(),
        );
    };

    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    let job = CropJob {
        local_rect,
        format,
        reply: reply_tx,
    };
    if tx.try_send(job).is_err() {
        return fail(
            seq,
            desktop_rect,
            "ERR_CROP_BUSY: capture crop queue is full".to_string(),
        );
    }

    match reply_rx.recv_timeout(Duration::from_millis(500)) {
        Ok(Ok((w, h, pixels, zero_copy))) => IpcMessage::CropResult {
            req_id,
            ok: true,
            seq,
            rect: desktop_rect,
            width: w,
            height: h,
            format,
            zero_copy,
            pixels,
            error: None,
        },
        Ok(Err(e)) => fail(seq, desktop_rect, e),
        Err(_) => fail(
            seq,
            desktop_rect,
            "ERR_CROP_TIMEOUT: capture thread did not serve crop in time".to_string(),
        ),
    }
}

fn send_msg<W: Write>(writer: &mut W, codec: WireCodec, msg: &IpcMessage) -> std::io::Result<()> {
    let bytes = match codec {
        WireCodec::Binary => encode_ipc_binary(msg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?,
        WireCodec::Json => serde_json::to_vec(msg)?,
    };
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Encoded message exceeds MAX_FRAME_BYTES",
        ));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "Frame length overflow")
    })?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

fn recv_msg<R: Read>(reader: &mut R) -> std::io::Result<(WireCodec, IpcMessage)> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid frame length",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    if is_ai2pc_binary(&payload) {
        let msg = decode_ipc_binary(&payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok((WireCodec::Binary, msg))
    } else {
        let msg = serde_json::from_slice(&payload)?;
        Ok((WireCodec::Json, msg))
    }
}
