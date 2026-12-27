use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ai2pc_protocol::ipc::{CapabilityMode, IpcMessage};
use ai2pc_protocol::wire::{decode_ipc_binary, encode_ipc_binary, is_ai2pc_binary};
use ai2pc_protocol::{
    ConfidentialityLevel, IntegrityLevel, NodeType, SceneGraph, SceneNode, Taint, Viewport,
    PROTOCOL_VERSION,
};
use ai2pcd::io_bus::IoBus;
use ai2pcd::ipc::{IpcServer, SecurityConfig};
use ai2pcd::memory::MemoryStore;

fn send_json<W: Write>(writer: &mut W, msg: &IpcMessage) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    let len = bytes.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn send_bin<W: Write>(writer: &mut W, msg: &IpcMessage) -> std::io::Result<()> {
    let bytes = encode_ipc_binary(msg).unwrap();
    let len = bytes.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn recv_raw<R: Read>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

fn recv_any<R: Read>(reader: &mut R) -> std::io::Result<(bool, IpcMessage)> {
    let payload = recv_raw(reader)?;
    if is_ai2pc_binary(&payload) {
        let msg = decode_ipc_binary(&payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok((true, msg))
    } else {
        let msg = serde_json::from_slice(&payload)?;
        Ok((false, msg))
    }
}

fn sample_scene(seq: u64) -> SceneGraph {
    let mut root = SceneNode::container(0, [0, 0, 1920, 1080]);

    let mut safe_btn = SceneNode::container(10, [100, 100, 220, 140]);
    safe_btn.node_type = NodeType::Button;
    safe_btn.label = Some("Save".into());
    safe_btn.phash = Some("0123456789abcdef".into());
    safe_btn.taint = Some(Taint::new(
        IntegrityLevel::Untrusted,
        ConfidentialityLevel::Internal,
    ));

    let mut secret_inp = SceneNode::container(20, [100, 200, 400, 240]);
    secret_inp.node_type = NodeType::InputField;
    secret_inp.label = Some("Password".into());
    secret_inp.phash = Some("fedcba9876543210".into());
    secret_inp.taint = Some(Taint::new(
        IntegrityLevel::Untrusted,
        ConfidentialityLevel::Secret,
    ));

    root.children.push(safe_btn);
    root.children.push(secret_inp);

    SceneGraph::new(
        seq,
        123_456,
        Viewport::new(1920, 1080, 1.0),
        Some("TestWindow".into()),
        root,
    )
}

#[test]
fn test_ipc_pre_handshake_isolation_and_binary_default() {
    let port = "127.0.0.1:4311";
    let pipe = if cfg!(windows) {
        r"\\.\pipe\AI2PC_TEST_PIPE_BINARY_DEF".to_string()
    } else {
        format!("/tmp/ai2pc-test-bin-{}.sock", std::process::id())
    };

    let bus = Arc::new(IoBus::new());
    let server = IpcServer::with_security(
        pipe,
        Some(port),
        SecurityConfig {
            allow_control: false,
            auth_token: Some("secret-token-xyz".into()),
        },
    );
    server.update_latest_snapshot(sample_scene(1));
    server.start(Arc::clone(&bus));
    thread::sleep(Duration::from_millis(120));

    let mut client = TcpStream::connect(port).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Server broadcasts BEFORE handshake -> unauthenticated client must receive ZERO frames.
    server.broadcast(IpcMessage::Heartbeat {
        seq: 2,
        timestamp_us: 200_000,
    });
    let mut peek_buf = [0u8; 4];
    let pre_res = client.read(&mut peek_buf);
    assert!(
        pre_res.is_err(),
        "pre-handshake client must not receive any snapshot or broadcast"
    );

    // Pre-handshake Action must be rejected with ERR_NOT_HANDSHAKEN.
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    send_bin(
        &mut client,
        &IpcMessage::Action {
            req_id: 1,
            action: "CLICK".into(),
            target_id: 10,
            text: None,
            delta_y: None,
            vk: None,
            label: None,
            action_result: None,
            expected_seq: None,
            expected_dhash: None,
            humanize: None,
            verify_ms: None,
            key_code: None,
            hid_usage: None,
            modifiers: None,
            to_target_id: None,
        },
    )
    .unwrap();
    let (is_bin, pre_act) = recv_any(&mut client).unwrap();
    assert!(is_bin);
    match pre_act {
        IpcMessage::ActionResult { ok, error, .. } => {
            assert!(!ok);
            assert!(error.unwrap_or_default().contains("ERR_NOT_HANDSHAKEN"));
        }
        other => panic!("expected ActionResult, got {other:?}"),
    }

    // Complete default OBSERVE handshake (codec: None -> defaults to binary).
    send_bin(
        &mut client,
        &IpcMessage::Handshake {
            protocol: PROTOCOL_VERSION.into(),
            capabilities: vec!["deltas".into()],
            mode: CapabilityMode::Observe,
            token: None,
            codec: None,
        },
    )
    .unwrap();

    let (is_bin, ack) = recv_any(&mut client).unwrap();
    assert!(is_bin, "default negotiated codec must be binary");
    match ack {
        IpcMessage::HandshakeAck {
            viewport,
            mode,
            codec,
            ok,
            error,
        } => {
            assert!(ok);
            assert!(error.is_none());
            assert_eq!(mode, CapabilityMode::Observe);
            assert_eq!(codec, "binary");
            assert_eq!(viewport.width, 1920);
        }
        other => panic!("expected HandshakeAck, got {other:?}"),
    }

    // Initial snapshot arrives ONLY after valid handshake.
    let (is_bin, snap_msg) = recv_any(&mut client).unwrap();
    assert!(is_bin);
    assert!(matches!(snap_msg, IpcMessage::Snapshot(s) if s.seq == 1));

    // OBSERVE mode must reject Actions with ERR_CAPABILITY_DENIED.
    send_bin(
        &mut client,
        &IpcMessage::Action {
            req_id: 2,
            action: "CLICK".into(),
            target_id: 10,
            text: None,
            delta_y: None,
            vk: None,
            label: None,
            action_result: None,
            expected_seq: None,
            expected_dhash: None,
            humanize: None,
            verify_ms: None,
            key_code: None,
            hid_usage: None,
            modifiers: None,
            to_target_id: None,
        },
    )
    .unwrap();
    let (is_bin, res) = recv_any(&mut client).unwrap();
    assert!(is_bin);
    match res {
        IpcMessage::ActionResult {
            ok,
            simulated,
            error,
            ..
        } => {
            assert!(!ok);
            assert!(!simulated);
            assert!(error.unwrap_or_default().contains("ERR_CAPABILITY_DENIED"));
        }
        other => panic!("expected ActionResult, got {other:?}"),
    }

    // Mid-session re-handshake attempting privilege escalation MUST be rejected.
    send_bin(
        &mut client,
        &IpcMessage::Handshake {
            protocol: PROTOCOL_VERSION.into(),
            capabilities: vec![],
            mode: CapabilityMode::Assist,
            token: Some("secret-token-xyz".into()),
            codec: Some("binary".into()),
        },
    )
    .unwrap();
    let (_, esc_ack) = recv_any(&mut client).unwrap();
    match esc_ack {
        IpcMessage::HandshakeAck {
            ok, mode, error, ..
        } => {
            assert!(!ok);
            assert_eq!(mode, CapabilityMode::Observe);
            assert!(error.unwrap_or_default().contains("ERR_ESCALATION_DENIED"));
        }
        other => panic!("expected HandshakeAck rejection, got {other:?}"),
    }
}

#[test]
fn test_ipc_plan_mode_json_codec_and_seq_dhash_checks() {
    let port = "127.0.0.1:4312";
    let pipe = if cfg!(windows) {
        r"\\.\pipe\AI2PC_TEST_PIPE_PLAN".to_string()
    } else {
        format!("/tmp/ai2pc-test-plan-{}.sock", std::process::id())
    };

    let bus = Arc::new(IoBus::new());
    bus.update_scene(sample_scene(10));
    let server = IpcServer::with_security(pipe, Some(port), SecurityConfig::default());
    server.start(Arc::clone(&bus));
    thread::sleep(Duration::from_millis(120));

    let mut client = TcpStream::connect(port).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Opt-in to JSON codec in PLAN mode.
    send_json(
        &mut client,
        &IpcMessage::Handshake {
            protocol: PROTOCOL_VERSION.into(),
            capabilities: vec![],
            mode: CapabilityMode::Plan,
            token: None,
            codec: Some("json".into()),
        },
    )
    .unwrap();
    let (is_bin, ack) = recv_any(&mut client).unwrap();
    assert!(!is_bin, "opt-in JSON codec must send JSON frames");
    assert!(matches!(
        ack,
        IpcMessage::HandshakeAck {
            ok: true,
            mode: CapabilityMode::Plan,
            ref codec,
            ..
        } if codec == "json"
    ));

    // Valid seq + dhash -> simulated: true, ok: true
    send_json(
        &mut client,
        &IpcMessage::Action {
            req_id: 11,
            action: "CLICK".into(),
            target_id: 10,
            text: None,
            delta_y: None,
            vk: None,
            label: None,
            action_result: None,
            expected_seq: Some(10),
            expected_dhash: Some(0x0123_4567_89ab_cdef),
            humanize: Some(false),
            verify_ms: None,
            key_code: None,
            hid_usage: None,
            modifiers: None,
            to_target_id: None,
        },
    )
    .unwrap();
    let (is_bin, res) = recv_any(&mut client).unwrap();
    assert!(!is_bin);
    match res {
        IpcMessage::ActionResult {
            ok,
            simulated,
            error,
            ..
        } => {
            assert!(ok, "valid PLAN check should succeed: {error:?}");
            assert!(simulated, "PLAN mode must return simulated=true");
        }
        other => panic!("expected ActionResult, got {other:?}"),
    }

    // Stale seq -> simulated: true, ok: false, ERR_STALE_SEQ
    send_json(
        &mut client,
        &IpcMessage::Action {
            req_id: 12,
            action: "CLICK".into(),
            target_id: 10,
            text: None,
            delta_y: None,
            vk: None,
            label: None,
            action_result: None,
            expected_seq: Some(9),
            expected_dhash: Some(0x0123_4567_89ab_cdef),
            humanize: None,
            verify_ms: None,
            key_code: None,
            hid_usage: None,
            modifiers: None,
            to_target_id: None,
        },
    )
    .unwrap();
    let (_, stale) = recv_any(&mut client).unwrap();
    match stale {
        IpcMessage::ActionResult {
            ok,
            simulated,
            error,
            ..
        } => {
            assert!(!ok);
            assert!(simulated);
            assert!(error.unwrap_or_default().contains("ERR_STALE_SEQ"));
        }
        other => panic!("expected ActionResult, got {other:?}"),
    }
}

#[test]
fn test_ipc_auth_assist_act_gating_and_action_verified() {
    let port = "127.0.0.1:4313";
    let pipe = if cfg!(windows) {
        r"\\.\pipe\AI2PC_TEST_PIPE_AUTH".to_string()
    } else {
        format!("/tmp/ai2pc-test-auth-{}.sock", std::process::id())
    };

    let mem = Arc::new(MemoryStore::open_in_memory().unwrap());
    let bus = Arc::new(IoBus::with_memory(Arc::clone(&mem)));
    bus.update_scene(sample_scene(5));

    let server = IpcServer::with_security(
        pipe,
        Some(port),
        SecurityConfig {
            allow_control: false,
            auth_token: Some("tok-0123456789abcdef".into()),
        },
    );
    server.start(Arc::clone(&bus));
    thread::sleep(Duration::from_millis(120));

    // 1. ACT rejected when --allow-control is false, even with valid token.
    {
        let mut c = TcpStream::connect(port).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_bin(
            &mut c,
            &IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec![],
                mode: CapabilityMode::Act,
                token: Some("tok-0123456789abcdef".into()),
                codec: Some("binary".into()),
            },
        )
        .unwrap();
        let (_, ack) = recv_any(&mut c).unwrap();
        match ack {
            IpcMessage::HandshakeAck { ok, error, .. } => {
                assert!(!ok);
                assert!(error.unwrap_or_default().contains("ERR_CONTROL_DISABLED"));
            }
            other => panic!("expected rejected HandshakeAck, got {other:?}"),
        }
    }

    // 2. ASSIST rejected with wrong token.
    {
        let mut c = TcpStream::connect(port).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_bin(
            &mut c,
            &IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec![],
                mode: CapabilityMode::Assist,
                token: Some("wrong-token".into()),
                codec: Some("binary".into()),
            },
        )
        .unwrap();
        let (_, ack) = recv_any(&mut c).unwrap();
        match ack {
            IpcMessage::HandshakeAck { ok, error, .. } => {
                assert!(!ok);
                assert!(error.unwrap_or_default().contains("ERR_AUTH_FAILED"));
            }
            other => panic!("expected rejected HandshakeAck, got {other:?}"),
        }
    }

    // 3. ASSIST without `memory.write` rejects LEARN and blocks Secret-tainted target.
    {
        let mut c = TcpStream::connect(port).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_bin(
            &mut c,
            &IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec![],
                mode: CapabilityMode::Assist,
                token: Some("tok-0123456789abcdef".into()),
                codec: Some("binary".into()),
            },
        )
        .unwrap();
        let (_, ack) = recv_any(&mut c).unwrap();
        assert!(matches!(ack, IpcMessage::HandshakeAck { ok: true, .. }));

        // LEARN blocked without memory.write
        send_bin(
            &mut c,
            &IpcMessage::Action {
                req_id: 20,
                action: "LEARN".into(),
                target_id: 10,
                text: None,
                delta_y: None,
                vk: None,
                label: Some("Submit".into()),
                action_result: None,
                expected_seq: None,
                expected_dhash: None,
                humanize: None,
                verify_ms: None,
                key_code: None,
                hid_usage: None,
                modifiers: None,
                to_target_id: None,
            },
        )
        .unwrap();
        let (_, res) = recv_any(&mut c).unwrap();
        match res {
            IpcMessage::ActionResult { ok, error, .. } => {
                assert!(!ok);
                assert!(error.unwrap_or_default().contains("ERR_CAPABILITY_DENIED"));
            }
            other => panic!("expected ActionResult, got {other:?}"),
        }

        // Risky Secret-tainted node #20 blocked in ASSIST
        send_bin(
            &mut c,
            &IpcMessage::Action {
                req_id: 21,
                action: "CLICK".into(),
                target_id: 20,
                text: None,
                delta_y: None,
                vk: None,
                label: None,
                action_result: None,
                expected_seq: None,
                expected_dhash: None,
                humanize: None,
                verify_ms: None,
                key_code: None,
                hid_usage: None,
                modifiers: None,
                to_target_id: None,
            },
        )
        .unwrap();
        let (_, res) = recv_any(&mut c).unwrap();
        match res {
            IpcMessage::ActionResult { ok, error, .. } => {
                assert!(!ok);
                assert!(error
                    .unwrap_or_default()
                    .contains("ERR_RISKY_TARGET_DENIED"));
            }
            other => panic!("expected ActionResult, got {other:?}"),
        }
    }

    // 4. ASSIST WITH `memory.write` permits LEARN and emits real ActionVerified after verify_ms.
    {
        let mut c = TcpStream::connect(port).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_bin(
            &mut c,
            &IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec!["memory.write".into()],
                mode: CapabilityMode::Assist,
                token: Some("tok-0123456789abcdef".into()),
                codec: Some("binary".into()),
            },
        )
        .unwrap();
        let (_, ack) = recv_any(&mut c).unwrap();
        assert!(matches!(ack, IpcMessage::HandshakeAck { ok: true, .. }));

        send_bin(
            &mut c,
            &IpcMessage::Action {
                req_id: 30,
                action: "LEARN".into(),
                target_id: 10,
                text: None,
                delta_y: None,
                vk: None,
                label: Some("Save Changes".into()),
                action_result: Some("saved".into()),
                expected_seq: Some(5),
                expected_dhash: Some(0x0123_4567_89ab_cdef),
                humanize: None,
                verify_ms: Some(40),
                key_code: None,
                hid_usage: None,
                modifiers: None,
                to_target_id: None,
            },
        )
        .unwrap();

        let (_, res) = recv_any(&mut c).unwrap();
        assert!(matches!(
            res,
            IpcMessage::ActionResult {
                req_id: 30,
                ok: true,
                simulated: false,
                ..
            }
        ));

        // Simulate a scene diff occurring during the verify_ms window.
        bus.record_diff_deltas(2);

        let (_, verified) = recv_any(&mut c).unwrap();
        match verified {
            IpcMessage::ActionVerified {
                req_id,
                action,
                target_id,
                ok,
                caused_deltas,
                target_changed,
                seq,
                error,
            } => {
                assert_eq!(req_id, 30);
                assert_eq!(action, "LEARN");
                assert_eq!(target_id, 10);
                assert!(ok);
                assert_eq!(caused_deltas, 2);
                assert!(target_changed, "LEARN mutated the node's label");
                assert_eq!(seq, 5);
                assert!(error.is_none());
            }
            other => panic!("expected ActionVerified, got {other:?}"),
        }
    }
}

#[test]
fn test_ipc_phase1b_batch_crop_taint_and_channels() {
    let port = "127.0.0.1:4314";
    let pipe = if cfg!(windows) {
        r"\\.\pipe\AI2PC_TEST_PIPE_P1B".to_string()
    } else {
        format!("/tmp/ai2pc-test-p1b-{}.sock", std::process::id())
    };

    let bus = Arc::new(IoBus::new());
    bus.update_scene(sample_scene(10));

    let server = IpcServer::with_security(
        pipe,
        Some(port),
        SecurityConfig {
            allow_control: false,
            auth_token: Some("tok-p1b-0123456789".into()),
        },
    );
    server.start(Arc::clone(&bus));
    thread::sleep(Duration::from_millis(120));

    // 1. PLAN mode: ActionBatch simulates cleanly, stops on dhash drift, ChannelCmd simulates.
    {
        let mut c = TcpStream::connect(port).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_bin(
            &mut c,
            &IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec!["exec.read".into(), "fs.read".into()],
                mode: CapabilityMode::Plan,
                token: None,
                codec: Some("binary".into()),
            },
        )
        .unwrap();
        let _ = recv_any(&mut c).unwrap();

        // Batch stops at step 1 on dhash mismatch
        send_bin(
            &mut c,
            &IpcMessage::ActionBatch {
                req_id: 50,
                stop_on_error: false,
                stop_on_dhash_drift: true,
                expected_seq: Some(10),
                steps: vec![
                    ai2pc_protocol::ipc::ActionStep {
                        action: "CLICK".into(),
                        target_id: 10,
                        text: None,
                        delta_y: None,
                        vk: None,
                        label: None,
                        action_result: None,
                        expected_seq: Some(10),
                        expected_dhash: Some(0x0123_4567_89ab_cdef),
                        humanize: Some(false),
                        verify_ms: None,
                        key_code: None,
                        hid_usage: None,
                        modifiers: None,
                        to_target_id: None,
                        wait_until: None,
                        wait_timeout_ms: None,
                    },
                    ai2pc_protocol::ipc::ActionStep {
                        action: "CLICK".into(),
                        target_id: 10,
                        text: None,
                        delta_y: None,
                        vk: None,
                        label: None,
                        action_result: None,
                        expected_seq: Some(10),
                        expected_dhash: Some(0xffff_ffff_ffff_ffff),
                        humanize: Some(false),
                        verify_ms: None,
                        key_code: None,
                        hid_usage: None,
                        modifiers: None,
                        to_target_id: None,
                        wait_until: None,
                        wait_timeout_ms: None,
                    },
                    ai2pc_protocol::ipc::ActionStep {
                        action: "CLICK".into(),
                        target_id: 10,
                        text: None,
                        delta_y: None,
                        vk: None,
                        label: None,
                        action_result: None,
                        expected_seq: None,
                        expected_dhash: None,
                        humanize: None,
                        verify_ms: None,
                        key_code: None,
                        hid_usage: None,
                        modifiers: None,
                        to_target_id: None,
                        wait_until: None,
                        wait_timeout_ms: None,
                    },
                ],
            },
        )
        .unwrap();
        let (_, batch_res) = recv_any(&mut c).unwrap();
        match batch_res {
            IpcMessage::ActionBatchResult {
                req_id,
                ok,
                completed,
                simulated,
                results,
                error,
            } => {
                assert_eq!(req_id, 50);
                assert!(!ok);
                assert_eq!(completed, 1);
                assert!(simulated);
                assert_eq!(results.len(), 2, "must stop immediately on dhash drift");
                assert!(error.unwrap_or_default().contains("ERR_DHASH_MISMATCH"));
            }
            other => panic!("expected ActionBatchResult, got {other:?}"),
        }

        // CropQuery on Secret-tainted node #20 is rejected outside ACT
        send_bin(
            &mut c,
            &IpcMessage::CropQuery {
                req_id: 51,
                target_id: Some(20),
                rect: None,
                target_dpi: None,
                expected_seq: Some(10),
                format: ai2pc_protocol::ipc::CropFormat::Bgra8,
            },
        )
        .unwrap();
        let (_, crop_res) = recv_any(&mut c).unwrap();
        match crop_res {
            IpcMessage::CropResult {
                req_id, ok, error, ..
            } => {
                assert_eq!(req_id, 51);
                assert!(!ok);
                assert!(error.unwrap_or_default().contains("ERR_TAINT_DENIED"));
            }
            other => panic!("expected CropResult, got {other:?}"),
        }

        // ChannelCmd exec.read in PLAN returns simulated=true
        send_bin(
            &mut c,
            &IpcMessage::ChannelCmd {
                req_id: 52,
                kind: ai2pc_protocol::ipc::ChannelKind::ExecRead,
                program: Some("git".into()),
                args: vec!["status".into()],
                path: None,
                max_bytes: None,
                timeout_ms: None,
                source_node_id: Some(10),
                taint: None,
            },
        )
        .unwrap();
        let (_, ch_res) = recv_any(&mut c).unwrap();
        match ch_res {
            IpcMessage::ChannelResult {
                req_id,
                ok,
                simulated,
                ..
            } => {
                assert_eq!(req_id, 52);
                assert!(ok);
                assert!(simulated);
            }
            other => panic!("expected ChannelResult, got {other:?}"),
        }
    }

    // 2. OBSERVE mode rejects ActionBatch and ChannelCmd.
    {
        let mut c = TcpStream::connect(port).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_bin(
            &mut c,
            &IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec!["exec.read".into(), "fs.read".into()],
                mode: CapabilityMode::Observe,
                token: None,
                codec: Some("binary".into()),
            },
        )
        .unwrap();
        let _ = recv_any(&mut c).unwrap();

        send_bin(
            &mut c,
            &IpcMessage::ChannelCmd {
                req_id: 60,
                kind: ai2pc_protocol::ipc::ChannelKind::FsRead,
                program: None,
                args: vec![],
                path: Some("README.md".into()),
                max_bytes: None,
                timeout_ms: None,
                source_node_id: None,
                taint: None,
            },
        )
        .unwrap();
        let (_, ch_res) = recv_any(&mut c).unwrap();
        match ch_res {
            IpcMessage::ChannelResult { ok, error, .. } => {
                assert!(!ok);
                assert!(error.unwrap_or_default().contains("ERR_CAPABILITY_DENIED"));
            }
            other => panic!("expected ChannelResult, got {other:?}"),
        }
    }
}
