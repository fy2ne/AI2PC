//! Hybrid I/O Bus integration tests.

#[cfg(target_os = "windows")]
use std::sync::atomic::AtomicBool;

use ai2pc_protocol::ipc::IpcMessage;
use ai2pc_protocol::{NodeType, SceneGraph, SceneNode, Viewport};
#[cfg(target_os = "windows")]
use ai2pcd::io_bus::{
    direct_key_checked, direct_type_checked, smooth_mouse_move_checked, to_absolute,
};
use ai2pcd::io_bus::{resolve_coords, AgentAction, DispatchOptions, IoBus, RouteMode, VK_F12};

fn make_graph() -> SceneGraph {
    let mut root = SceneNode::container(0, [0, 0, 1920, 1080]);

    let mut button = SceneNode::container(42, [100, 200, 300, 240]);
    button.node_type = NodeType::Button;
    button.label = Some("Send".into());
    button.phash = Some("0123456789abcdef".into());
    button.interactable = Some(true);

    let mut input = SceneNode::container(99, [400, 900, 1200, 950]);
    input.node_type = NodeType::InputField;
    input.value = Some(String::new());
    input.interactable = Some(true);

    root.children.push(button);
    root.children.push(input);

    SceneGraph::new(
        1,
        999_000,
        Viewport::new(1920, 1080, 1.0),
        Some("TestApp".into()),
        root,
    )
}

#[test]
fn test_resolve_coords_hit() {
    let graph = make_graph();
    assert_eq!(resolve_coords(&graph, 42), Some((200, 220)));
}

#[test]
fn test_resolve_coords_miss() {
    let graph = make_graph();
    assert_eq!(resolve_coords(&graph, 9999), None);
}

#[test]
fn test_resolve_coords_zero() {
    let graph = make_graph();
    assert_eq!(resolve_coords(&graph, 0), None);
}

#[test]
fn test_dispatch_click_missing_node() {
    let bus = IoBus::new();
    bus.update_scene(make_graph());

    let result = bus.dispatch(AgentAction::Click { target_id: 9999 });
    assert!(!result.ok, "Dispatch on missing node should fail");
    assert!(result.error.unwrap().contains("9999"));
}

#[test]
fn test_dispatch_no_scene() {
    let bus = IoBus::new();
    let result = bus.dispatch(AgentAction::Click { target_id: 42 });
    assert!(!result.ok);
}

#[test]
fn test_vk_f12_synthetic_blocked() {
    #[cfg(target_os = "windows")]
    {
        let stop = AtomicBool::new(false);
        let err = direct_key_checked(VK_F12, &stop).expect_err("VK_F12 must be blocked");
        assert!(err.contains("ERR_BLOCKED_KEY"));
    }

    let bus = IoBus::new();
    let res = bus.dispatch(AgentAction::Key {
        target_id: 0,
        key_code: Some("F12".into()),
        hid_usage: None,
        vk: Some(VK_F12),
        modifiers: 0,
        is_hotkey: false,
    });
    assert!(!res.ok);
    assert!(res.error.unwrap_or_default().contains("ERR_BLOCKED_KEY"));

    let res_hid = bus.dispatch(AgentAction::Key {
        target_id: 0,
        key_code: None,
        hid_usage: Some(0x45),
        vk: None,
        modifiers: 0,
        is_hotkey: false,
    });
    assert!(!res_hid.ok);
    assert!(res_hid
        .error
        .unwrap_or_default()
        .contains("ERR_BLOCKED_KEY"));
}

#[cfg(target_os = "windows")]
#[test]
fn test_f12_stop_aborts_glide_and_typing_immediately() {
    let stop = AtomicBool::new(true);
    let move_err = smooth_mouse_move_checked(500, 500, 1920, 1080, &stop)
        .expect_err("glide must abort immediately when F12 stop flag is set");
    assert!(move_err.contains("Emergency Stop"));

    let type_err = direct_type_checked("hello", &stop)
        .expect_err("typing must abort immediately when F12 stop flag is set");
    assert!(type_err.contains("Emergency Stop"));
}

#[test]
fn test_plan_simulation_and_precondition_guards() {
    let bus = IoBus::new();
    bus.update_scene(make_graph());

    // Valid expected_seq + expected_dhash in simulate_only mode succeeds without OS injection.
    let ok_sim = bus.dispatch_with_options(
        AgentAction::Click { target_id: 42 },
        DispatchOptions {
            expected_seq: Some(1),
            expected_dhash: Some(0x0123_4567_89ab_cdef),
            humanize: false,
            simulate_only: true,
        },
    );
    assert!(ok_sim.ok);
    assert!(ok_sim.simulated);
    assert_eq!(ok_sim.coords, Some((200, 220)));

    // Stale expected_seq rejected before any OS call.
    let bad_seq = bus.dispatch_with_options(
        AgentAction::Click { target_id: 42 },
        DispatchOptions {
            expected_seq: Some(99),
            expected_dhash: None,
            humanize: false,
            simulate_only: false,
        },
    );
    assert!(!bad_seq.ok);
    assert!(bad_seq.error.unwrap_or_default().contains("ERR_STALE_SEQ"));

    // Mismatched expected_dhash rejected before any OS call.
    let bad_hash = bus.dispatch_with_options(
        AgentAction::Click { target_id: 42 },
        DispatchOptions {
            expected_seq: Some(1),
            expected_dhash: Some(0xffff_ffff_ffff_ffff),
            humanize: false,
            simulate_only: false,
        },
    );
    assert!(!bad_hash.ok);
    assert!(bad_hash
        .error
        .unwrap_or_default()
        .contains("ERR_DHASH_MISMATCH"));
}

#[test]
fn test_agent_action_json_serialization() {
    let click = serde_json::to_string(&AgentAction::Click { target_id: 42 }).unwrap();
    assert!(click.contains("\"CLICK\"") && click.contains("42"));

    let ty = serde_json::to_string(&AgentAction::Type {
        target_id: 99,
        text: "hello".into(),
    })
    .unwrap();
    assert!(ty.contains("\"TYPE\"") && ty.contains("hello"));

    let scroll = serde_json::to_string(&AgentAction::Scroll {
        target_id: 1,
        delta_y: -3,
    })
    .unwrap();
    assert!(scroll.contains("\"SCROLL\"") && scroll.contains("-3"));

    let key = serde_json::to_string(&AgentAction::Key {
        target_id: 1,
        key_code: Some("Enter".into()),
        hid_usage: Some(0x28),
        vk: Some(0x0D),
        modifiers: 0,
        is_hotkey: false,
    })
    .unwrap();
    assert!(key.contains("\"KEY\"") && key.contains("Enter"));
}

#[test]
fn test_ipc_action_and_result_roundtrip() {
    let msg = IpcMessage::Action {
        req_id: 5,
        action: "TYPE".into(),
        target_id: 99,
        text: Some("hello world".into()),
        delta_y: None,
        vk: None,
        label: None,
        action_result: None,
        expected_seq: Some(1),
        expected_dhash: Some(42),
        humanize: Some(false),
        verify_ms: Some(100),
        key_code: None,
        hid_usage: None,
        modifiers: None,
        to_target_id: None,
    };
    let json = serde_json::to_string(&msg).unwrap();
    let decoded: IpcMessage = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, msg);

    let res = IpcMessage::ActionResult {
        req_id: 5,
        action: "CLICK".into(),
        target_id: 42,
        route: "DIRECT".into(),
        ok: true,
        simulated: true,
        error: None,
    };
    let json = serde_json::to_string(&res).unwrap();
    let decoded: IpcMessage = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, res);
}

#[test]
fn test_route_mode_serialization() {
    assert_eq!(
        serde_json::to_string(&RouteMode::Direct).unwrap(),
        "\"DIRECT\""
    );
    assert_eq!(
        serde_json::to_string(&RouteMode::Ghost).unwrap(),
        "\"GHOST\""
    );
}

#[cfg(target_os = "windows")]
#[test]
fn test_to_absolute_viewport_normalization() {
    assert_eq!(to_absolute(0, 0, 1920, 1080), (0, 0));
    assert_eq!(to_absolute(1920, 1080, 1920, 1080), (65535, 65535));
    let (nx, ny) = to_absolute(960, 540, 1920, 1080);
    assert!((nx as i64 - 960 * 65535 / 1919).abs() <= 1);
    assert!((ny as i64 - 540 * 65535 / 1079).abs() <= 1);
}

#[test]
fn test_learn_action_dispatch() {
    let memory = std::sync::Arc::new(ai2pcd::memory::MemoryStore::open_in_memory().unwrap());
    let bus = IoBus::with_memory(std::sync::Arc::clone(&memory));

    let mut node = SceneNode::container(77, [100, 100, 150, 150]);
    node.node_type = NodeType::Icon;
    node.phash = Some("1122334455667788".to_string());
    let graph = SceneGraph {
        protocol: ai2pc_protocol::PROTOCOL_VERSION.to_string(),
        seq: 1,
        timestamp_us: 1000,
        viewport: Viewport::new(1920, 1080, 1.0),
        active_window: Some("test_app.exe".to_string()),
        root: node,
    };
    bus.update_scene(graph);

    let res = bus.dispatch(AgentAction::Learn {
        target_id: 77,
        label: "Settings Gear".to_string(),
        action_result: Some("opened_settings".to_string()),
    });

    assert!(res.ok);
    assert_eq!(res.action, "LEARN");

    let entry = memory
        .lookup("1122334455667788", "test_app.exe")
        .expect("lookup failed");
    assert_eq!(entry.label, "Settings Gear");
    assert_eq!(entry.action_result.as_deref(), Some("opened_settings"));
}
