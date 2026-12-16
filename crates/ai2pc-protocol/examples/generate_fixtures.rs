use std::fs;
use std::path::Path;

use ai2pc_protocol::diff::{DiffFrame, Mutation, NodePatch};
use ai2pc_protocol::ipc::{CapabilityMode, IpcMessage};
use ai2pc_protocol::wire::{decode_ipc_binary, encode_ipc_binary};
use ai2pc_protocol::{
    ConfidentialityLevel, IntegrityLevel, NodeType, SceneGraph, SceneNode, Taint, Viewport,
    PROTOCOL_VERSION,
};

fn build_fixtures() -> Vec<(&'static str, IpcMessage)> {
    let mut save_btn = SceneNode::container(16_777_217, [100, 120, 220, 156]);
    save_btn.node_type = NodeType::Button;
    save_btn.label = Some("Save".into());
    save_btn.focused = Some(true);
    save_btn.interactable = Some(true);
    save_btn.hovered = Some(true);
    save_btn.pressed = Some(false);
    save_btn.animating = Some(false);
    save_btn.velocity = Some([-2, 4]);
    save_btn.motion = Some(18);
    save_btn.taint = Some(Taint::new(
        IntegrityLevel::Untrusted,
        ConfidentialityLevel::Internal,
    ));
    save_btn.source = Some("ocr".into());
    save_btn.class_name = Some("Button".into());
    save_btn.phash = Some("0123456789abcdef".into());
    save_btn.color = Some("blue".into());
    save_btn.color_hex = Some("#2563EB".into());

    let mut pwd_input = SceneNode::container(16_777_218, [100, 180, 420, 214]);
    pwd_input.node_type = NodeType::InputField;
    pwd_input.label = Some("Password".into());
    pwd_input.interactable = Some(true);
    pwd_input.taint = Some(Taint::new(
        IntegrityLevel::Untrusted,
        ConfidentialityLevel::Secret,
    ));
    pwd_input.source = Some("ocr".into());

    let mut root = SceneNode::container(0, [-1920, 0, 0, 1080]);
    root.taint = Some(Taint::new(
        IntegrityLevel::Trusted,
        ConfidentialityLevel::Public,
    ));
    root.children.push(save_btn.clone());
    root.children.push(pwd_input);

    let snapshot = SceneGraph::new(
        42,
        1_700_000_000_000,
        Viewport::with_origin(-1920, 0, 1920, 1080, 1.5),
        Some("Editor".into()),
        root,
    );

    let mut inserted = SceneNode::container(16_777_219, [300, 300, 600, 460]);
    inserted.node_type = NodeType::Container;
    inserted.label = Some("Dialog".into());
    inserted.taint = Some(Taint::new(
        IntegrityLevel::Trusted,
        ConfidentialityLevel::Internal,
    ));

    let diff = DiffFrame::with_meta(
        43,
        42,
        Some(Viewport::with_origin(0, 0, 1920, 1080, 1.25)),
        Some("Editor — Saved".into()),
        vec![
            Mutation::Insert {
                parent_id: 0,
                node: inserted,
            },
            Mutation::Reparent {
                id: 16_777_217,
                new_parent_id: 16_777_219,
                index: 0,
            },
            Mutation::Remove { id: 16_777_218 },
            Mutation::MoveBatch {
                dx: 0,
                dy: -48,
                ids: vec![16_777_217, 16_777_219],
            },
            Mutation::Update {
                id: 16_777_217,
                patch: NodePatch {
                    dirty_mask: NodePatch::DIRTY_LABEL
                        | NodePatch::DIRTY_FOCUSED
                        | NodePatch::DIRTY_TAINT,
                    label: Some("Saved".into()),
                    focused: None,
                    taint: Some(Taint::new(
                        IntegrityLevel::Trusted,
                        ConfidentialityLevel::Public,
                    )),
                    ..Default::default()
                },
            },
        ],
    );

    vec![
        (
            "handshake",
            IpcMessage::Handshake {
                protocol: PROTOCOL_VERSION.into(),
                capabilities: vec!["binary".into(), "deltas".into(), "verify".into()],
                mode: CapabilityMode::Assist,
                token: Some("fixture-token-0001".into()),
                codec: Some("binary".into()),
            },
        ),
        (
            "handshake_ack",
            IpcMessage::HandshakeAck {
                viewport: Viewport::with_origin(-1920, 0, 1920, 1080, 1.5),
                mode: CapabilityMode::Assist,
                codec: "binary".into(),
                ok: true,
                error: None,
            },
        ),
        ("snapshot", IpcMessage::Snapshot(snapshot)),
        ("diff", IpcMessage::Diff(diff)),
        (
            "action",
            IpcMessage::Action {
                req_id: 7,
                action: "CLICK".into(),
                target_id: 16_777_217,
                text: None,
                delta_y: None,
                vk: None,
                label: Some("Save".into()),
                action_result: None,
                expected_seq: Some(43),
                expected_dhash: Some(0x0123_4567_89ab_cdef),
                humanize: Some(true),
                verify_ms: Some(120),
            },
        ),
        (
            "action_result",
            IpcMessage::ActionResult {
                req_id: 7,
                action: "CLICK".into(),
                target_id: 16_777_217,
                route: "DIRECT".into(),
                ok: true,
                simulated: true,
                error: None,
            },
        ),
        (
            "action_verified",
            IpcMessage::ActionVerified {
                req_id: 7,
                action: "CLICK".into(),
                target_id: 16_777_217,
                ok: true,
                caused_deltas: 3,
                target_changed: true,
                seq: 44,
                error: None,
            },
        ),
        (
            "heartbeat",
            IpcMessage::Heartbeat {
                seq: 45,
                timestamp_us: 1_700_000_050_000,
            },
        ),
    ]
}

fn main() {
    let dir = Path::new("benchmarks/fixtures");
    fs::create_dir_all(dir).expect("create benchmarks/fixtures");

    for (name, msg) in build_fixtures() {
        let bin = encode_ipc_binary(&msg).expect("encode binary");
        let decoded = decode_ipc_binary(&bin).expect("roundtrip decode");
        assert_eq!(decoded, msg, "binary roundtrip mismatch for {name}");

        let json = serde_json::to_string_pretty(&msg).expect("encode json");
        let json_decoded: IpcMessage = serde_json::from_str(&json).expect("decode json");
        assert_eq!(json_decoded, msg, "json roundtrip mismatch for {name}");

        fs::write(dir.join(format!("{name}.bin")), &bin).expect("write bin");
        fs::write(dir.join(format!("{name}.json")), format!("{json}\n")).expect("write json");
        println!(
            "wrote {name}.bin ({} bytes) + {name}.json ({} bytes)",
            bin.len(),
            json.len()
        );
    }
}
