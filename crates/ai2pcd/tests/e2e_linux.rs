#![cfg(target_os = "linux")]
//! Deterministic Linux Xvfb end-to-end test for `ai2pcd` + `ai2pc-pal`.
//!
//! Creates a real X11 window with a contrasting button rectangle, spawns
//! `ai2pcd` over a `0600` Unix Domain Socket, and verifies:
//! 1. Socket permissions are owner-only (`0600`).
//! 2. `OBSERVE` receives a live `Snapshot` and rejects `ACTION` with `ERR_CAPABILITY_DENIED`.
//! 3. `ACT` (with valid bearer token) completes `CropQuery` and `CLICK` -> `ActionVerified`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ai2pc_pal::ScreenCapture;
use ai2pc_protocol::ipc::{CapabilityMode, CropFormat, IpcMessage};
use ai2pc_protocol::wire::{decode_ipc_binary, encode_ipc_binary, MAX_FRAME_BYTES};
use ai2pc_protocol::PROTOCOL_VERSION;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    ConnectionExt as _, CreateGCAux, CreateWindowAux, EventMask, Rectangle, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::COPY_DEPTH_FROM_PARENT;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_tcp_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().to_string()
}

fn send_frame<W: Write>(w: &mut W, msg: &IpcMessage) {
    let bytes = encode_ipc_binary(msg).expect("encode binary ipc");
    let len = u32::try_from(bytes.len()).expect("frame len fits u32");
    w.write_all(&len.to_le_bytes()).unwrap();
    w.write_all(&bytes).unwrap();
    w.flush().unwrap();
}

fn recv_frame<R: Read>(r: &mut R) -> IpcMessage {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).expect("read frame len");
    let len = u32::from_le_bytes(len_buf) as usize;
    assert!(len > 0 && len <= MAX_FRAME_BYTES, "invalid frame len {len}");
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).expect("read frame payload");
    decode_ipc_binary(&buf).expect("decode binary ipc")
}

fn spawn_test_window() -> (RustConnection, u32) {
    let (conn, screen_num) = RustConnection::connect(None).expect("connect to Xvfb DISPLAY");
    let screen = &conn.setup().roots[screen_num];
    let win = conn.generate_id().unwrap();
    let gc = conn.generate_id().unwrap();
    let white = screen.white_pixel;
    let black = screen.black_pixel;

    conn.create_window(
        COPY_DEPTH_FROM_PARENT,
        win,
        screen.root,
        80,
        80,
        480,
        320,
        0,
        WindowClass::INPUT_OUTPUT,
        0,
        &CreateWindowAux::new()
            .background_pixel(white)
            .event_mask(EventMask::EXPOSURE),
    )
    .unwrap();
    conn.create_gc(
        gc,
        win,
        &CreateGCAux::new().foreground(0x1E50C8).background(black),
    )
    .unwrap();
    conn.map_window(win).unwrap();
    conn.flush().unwrap();
    std::thread::sleep(Duration::from_millis(120));
    conn.poly_fill_rectangle(
        win,
        gc,
        &[Rectangle {
            x: 120,
            y: 100,
            width: 220,
            height: 80,
        }],
    )
    .unwrap();
    conn.flush().unwrap();
    std::thread::sleep(Duration::from_millis(120));
    (conn, win)
}

#[test]
fn e2e_linux_xvfb_snapshot_crop_observe_and_act() {
    if std::env::var_os("DISPLAY").is_none() {
        if std::env::var("AI2PC_REQUIRE_X11").as_deref() == Ok("1") {
            panic!("AI2PC_REQUIRE_X11=1 but DISPLAY is unset");
        }
        eprintln!("Skipping e2e_linux: DISPLAY not set (run under xvfb-run)");
        return;
    }

    let (_xconn, _win) = spawn_test_window();

    // Also verify PAL capture directly sees non-empty desktop pixels.
    let mut cap = ai2pc_pal::linux::X11Capture::new().expect("X11Capture::new");
    let frame = cap.capture_bgra().expect("X11Capture::capture_bgra");
    assert!(frame.width >= 480 && frame.height >= 320);
    assert_eq!(frame.data.len(), (frame.width * frame.height * 4) as usize);

    let sock = PathBuf::from(format!("/tmp/ai2pc-e2e-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let tcp_addr = free_tcp_addr();
    let token = "e2e_linux_token_0123456789abcdef";

    let child = Command::new(env!("CARGO_BIN_EXE_ai2pcd"))
        .args([
            "start",
            "--socket",
            sock.to_str().unwrap(),
            "--tcp",
            &tcp_addr,
            "--allow-control",
            "--token",
            token,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ai2pcd");
    let _guard = ChildGuard(child);

    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(Instant::now() < deadline, "ai2pcd socket did not appear");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "UDS socket must be owner-only 0600, got {mode:o}"
    );

    // 1. OBSERVE client: receives Snapshot and gets ERR_CAPABILITY_DENIED on Action.
    let mut obs = UnixStream::connect(&sock).expect("connect OBSERVE uds");
    obs.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    send_frame(
        &mut obs,
        &IpcMessage::Handshake {
            protocol: PROTOCOL_VERSION.to_string(),
            capabilities: vec!["SNAPSHOT".into(), "ACTION".into()],
            mode: CapabilityMode::Observe,
            token: None,
            codec: Some("binary".into()),
        },
    );
    match recv_frame(&mut obs) {
        IpcMessage::HandshakeAck { ok, mode, .. } => {
            assert!(ok, "OBSERVE handshake should succeed");
            assert_eq!(mode, CapabilityMode::Observe);
        }
        other => panic!("expected HandshakeAck, got {other:?}"),
    }

    let snap = loop {
        match recv_frame(&mut obs) {
            IpcMessage::Snapshot(g) => break g,
            IpcMessage::Heartbeat { .. } | IpcMessage::Diff(_) => continue,
            other => panic!("expected Snapshot, got {other:?}"),
        }
    };
    assert!(snap.viewport.width >= 480 && snap.viewport.height >= 320);
    let target_id = snap
        .root
        .children
        .first()
        .map(|n| n.id)
        .unwrap_or(snap.root.id);

    send_frame(
        &mut obs,
        &IpcMessage::Action {
            req_id: 1,
            action: "CLICK".into(),
            target_id,
            text: None,
            delta_y: None,
            vk: None,
            label: None,
            action_result: None,
            expected_seq: None,
            expected_dhash: None,
            humanize: Some(false),
            verify_ms: None,
            key_code: None,
            hid_usage: None,
            modifiers: None,
            to_target_id: None,
        },
    );
    loop {
        match recv_frame(&mut obs) {
            IpcMessage::ActionResult { ok, error, .. } => {
                assert!(!ok, "OBSERVE must reject CLICK");
                assert!(
                    error.unwrap_or_default().contains("ERR_CAPABILITY_DENIED"),
                    "expected ERR_CAPABILITY_DENIED"
                );
                break;
            }
            IpcMessage::Heartbeat { .. } | IpcMessage::Snapshot(_) | IpcMessage::Diff(_) => {
                continue
            }
            other => panic!("expected ActionResult, got {other:?}"),
        }
    }

    // 2. ACT client: CropQuery succeeds and CLICK emits ActionVerified.
    let mut act = UnixStream::connect(&sock).expect("connect ACT uds");
    act.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    send_frame(
        &mut act,
        &IpcMessage::Handshake {
            protocol: PROTOCOL_VERSION.to_string(),
            capabilities: vec!["SNAPSHOT".into(), "ACTION".into()],
            mode: CapabilityMode::Act,
            token: Some(token.into()),
            codec: Some("binary".into()),
        },
    );
    match recv_frame(&mut act) {
        IpcMessage::HandshakeAck { ok, mode, .. } => {
            assert!(ok, "ACT handshake should succeed");
            assert_eq!(mode, CapabilityMode::Act);
        }
        other => panic!("expected ACT HandshakeAck, got {other:?}"),
    }

    send_frame(
        &mut act,
        &IpcMessage::CropQuery {
            req_id: 2,
            target_id: None,
            rect: Some([200, 180, 420, 260]),
            target_dpi: None,
            expected_seq: None,
            format: CropFormat::Bgra8,
        },
    );
    loop {
        match recv_frame(&mut act) {
            IpcMessage::CropResult {
                req_id: 2,
                ok,
                width,
                height,
                pixels,
                error,
                ..
            } => {
                assert!(ok, "CropQuery failed: {error:?}");
                assert_eq!((width, height), (220, 80));
                assert_eq!(pixels.len(), (220 * 80 * 4) as usize);
                break;
            }
            IpcMessage::Heartbeat { .. } | IpcMessage::Snapshot(_) | IpcMessage::Diff(_) => {
                continue
            }
            other => panic!("unexpected msg waiting for CropResult: {other:?}"),
        }
    }

    send_frame(
        &mut act,
        &IpcMessage::Action {
            req_id: 3,
            action: "CLICK".into(),
            target_id,
            text: None,
            delta_y: None,
            vk: None,
            label: None,
            action_result: None,
            expected_seq: None,
            expected_dhash: None,
            humanize: Some(false),
            verify_ms: Some(150),
            key_code: None,
            hid_usage: None,
            modifiers: None,
            to_target_id: None,
        },
    );
    let mut got_result = false;
    let mut got_verified = false;
    while !(got_result && got_verified) {
        match recv_frame(&mut act) {
            IpcMessage::ActionResult {
                req_id: 3,
                ok,
                error,
                ..
            } => {
                assert!(ok, "ACT CLICK failed: {error:?}");
                got_result = true;
            }
            IpcMessage::ActionVerified { req_id: 3, .. } => {
                got_verified = true;
            }
            IpcMessage::Heartbeat { .. } | IpcMessage::Snapshot(_) | IpcMessage::Diff(_) => {
                continue
            }
            other => panic!("unexpected msg waiting for ActionVerified: {other:?}"),
        }
    }

    let _ = std::fs::remove_file(&sock);
}
