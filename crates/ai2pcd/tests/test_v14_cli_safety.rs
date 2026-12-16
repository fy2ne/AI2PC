//! Unit & Integration Tests for CLI, Token Security & Safety Controls (`ai2pcd`).

use ai2pcd::cli::{
    constant_time_eq, generate_csprng_token, parse_args, Command, DEFAULT_PIPE_NAME,
    DEFAULT_TCP_ADDR,
};
use ai2pcd::io_bus::{AgentAction, IoBus};

#[test]
fn test_cli_parse_default_start() {
    let args = vec!["ai2pcd".to_string()];
    let cmd = parse_args(&args);
    assert_eq!(
        cmd,
        Command::Start {
            overlay: false,
            json_log: false,
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            tcp_addr: DEFAULT_TCP_ADDR.to_string(),
            allow_control: false,
            token: None,
        }
    );
}

#[test]
fn test_cli_parse_start_with_security_flags() {
    let args = vec![
        "ai2pcd".to_string(),
        "start".to_string(),
        "--overlay".to_string(),
        "--json-log".to_string(),
        "--allow-control".to_string(),
        "--token".to_string(),
        "deadbeef01".to_string(),
        "--tcp".to_string(),
        "127.0.0.1:4299".to_string(),
    ];
    let cmd = parse_args(&args);
    assert_eq!(
        cmd,
        Command::Start {
            overlay: true,
            json_log: true,
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            tcp_addr: "127.0.0.1:4299".to_string(),
            allow_control: true,
            token: Some("deadbeef01".to_string()),
        }
    );
}

#[test]
fn test_cli_parse_once_mode() {
    let args = vec!["ai2pcd".to_string(), "once".to_string()];
    assert_eq!(parse_args(&args), Command::Once { overlay: false });

    let args_alias = vec![
        "ai2pcd".to_string(),
        "capture-tree".to_string(),
        "--overlay".to_string(),
    ];
    assert_eq!(parse_args(&args_alias), Command::Once { overlay: true });
}

#[test]
fn test_cli_parse_status() {
    let args = vec![
        "ai2pcd".to_string(),
        "status".to_string(),
        "--pipe".to_string(),
        r"\\.\pipe\custom".to_string(),
    ];
    assert_eq!(
        parse_args(&args),
        Command::Status {
            pipe_name: r"\\.\pipe\custom".to_string(),
        }
    );
}

#[test]
fn test_cli_parse_bench() {
    let args = vec![
        "ai2pcd".to_string(),
        "bench".to_string(),
        "-i".to_string(),
        "250".to_string(),
        "--no-readback".to_string(),
    ];
    assert_eq!(
        parse_args(&args),
        Command::Bench {
            iterations: 250,
            test_readback: false,
        }
    );
}

#[test]
fn test_cli_parse_unknown_subcommand_errors() {
    let args = vec!["ai2pcd".to_string(), "stauts".to_string()];
    match parse_args(&args) {
        Command::Error(msg) => assert!(msg.contains("stauts"), "error must name the typo"),
        other => panic!("expected Command::Error, got {other:?}"),
    }
}

#[test]
fn test_cli_parse_bare_flags_still_start() {
    let args = vec!["ai2pcd".to_string(), "--overlay".to_string()];
    match parse_args(&args) {
        Command::Start {
            overlay,
            allow_control,
            ..
        } => {
            assert!(overlay);
            assert!(!allow_control);
        }
        other => panic!("expected Command::Start, got {other:?}"),
    }
}

#[test]
fn test_csprng_token_and_constant_time_eq() {
    let t1 = generate_csprng_token();
    let t2 = generate_csprng_token();
    assert_eq!(t1.len(), 64);
    assert_eq!(t2.len(), 64);
    assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(t1, t2);

    assert!(constant_time_eq(t1.as_bytes(), t1.as_bytes()));
    assert!(!constant_time_eq(t1.as_bytes(), t2.as_bytes()));
    assert!(!constant_time_eq(b"short", b"longer"));
}

#[test]
fn test_io_bus_emergency_stop_blocks_actions() {
    let io_bus = IoBus::new();
    assert!(!io_bus.is_emergency_stopped());

    io_bus.trigger_emergency_stop();
    assert!(io_bus.is_emergency_stopped());

    let res = io_bus.dispatch(AgentAction::Click { target_id: 1 });
    assert!(!res.ok);
    assert!(res.error.unwrap().contains("Emergency Stop"));

    io_bus.reset_emergency_stop();
    assert!(!io_bus.is_emergency_stopped());
}
