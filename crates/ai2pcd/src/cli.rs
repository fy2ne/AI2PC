//! CLI Subcommands, Token Security & Diagnostics (`ai2pcd`).

use std::{
    fs,
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::PathBuf,
    time::Instant,
};

use ai2pc_protocol::ipc::{CapabilityMode, IpcMessage};
use ai2pc_protocol::wire::{decode_ipc_binary, encode_ipc_binary, MAX_FRAME_BYTES};
use ai2pc_protocol::PROTOCOL_VERSION;
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\AI2PC";
pub const DEFAULT_TCP_ADDR: &str = "127.0.0.1:4242";

/// Subcommands supported by the `ai2pcd` binary.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Start the continuous perception daemon, Named Pipe / TCP server, and I/O bus.
    Start {
        overlay: bool,
        json_log: bool,
        pipe_name: String,
        tcp_addr: String,
        allow_control: bool,
        token: Option<String>,
    },
    /// Capture a single frame, output AST JSON & debug PNGs, then exit.
    Once { overlay: bool },
    /// Query the status of an already-running `ai2pcd` daemon via Named Pipe probe.
    Status { pipe_name: String },
    /// Run the GPU compute and OCR latency benchmark suite.
    Bench {
        iterations: usize,
        test_readback: bool,
    },
    /// Display help information.
    Help,
    /// Unknown subcommand — main prints help and exits non-zero.
    Error(String),
}

fn parse_start_flags(args: &[String]) -> Command {
    let overlay = args.iter().any(|a| {
        a == "--overlay" || a == "--f3" || a == "--hud" || a == "--scientific" || a == "--hitboxes"
    });
    let json_log = args.iter().any(|a| a == "--json-log" || a == "--json");
    let allow_control = args.iter().any(|a| a == "--allow-control");
    let pipe_name = args
        .iter()
        .position(|a| a == "--pipe")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());
    let tcp_addr = args
        .iter()
        .position(|a| a == "--tcp")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| DEFAULT_TCP_ADDR.to_string());
    let token = args
        .iter()
        .position(|a| a == "--token")
        .and_then(|i| args.get(i + 1))
        .cloned();

    Command::Start {
        overlay,
        json_log,
        pipe_name,
        tcp_addr,
        allow_control,
        token,
    }
}

/// Parse command-line arguments into a typed [`Command`].
pub fn parse_args(args: &[String]) -> Command {
    if args.len() <= 1 {
        return Command::Start {
            overlay: false,
            json_log: false,
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
            tcp_addr: DEFAULT_TCP_ADDR.to_string(),
            allow_control: false,
            token: None,
        };
    }

    let subcmd = args[1].as_str();

    match subcmd {
        "start" => parse_start_flags(args),
        "once" | "capture-tree" | "--once" => {
            let overlay = args.iter().any(|a| {
                a == "--overlay"
                    || a == "--f3"
                    || a == "--hud"
                    || a == "--scientific"
                    || a == "--hitboxes"
            });
            Command::Once { overlay }
        }
        "status" => {
            let pipe_name = args
                .iter()
                .position(|a| a == "--pipe")
                .and_then(|i| args.get(i + 1))
                .cloned()
                .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());

            Command::Status { pipe_name }
        }
        "bench" | "benchmark" | "--benchmark" => {
            let iterations = args
                .iter()
                .position(|a| a == "--iterations" || a == "-i")
                .and_then(|i| args.get(i + 1))
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);

            let test_readback = !args.iter().any(|a| a == "--no-readback");
            Command::Bench {
                iterations,
                test_readback,
            }
        }
        "help" | "--help" | "-h" => Command::Help,
        _ => {
            if !subcmd.starts_with('-') {
                return Command::Error(format!(
                    "Unknown subcommand '{subcmd}'. Expected one of: start, once, status, bench, help."
                ));
            }
            parse_start_flags(args)
        }
    }
}

/// Generate a 256-bit cryptographically random hex token via Win32 `BCryptGenRandom`.
pub fn generate_csprng_token() -> String {
    let mut bytes = [0u8; 32];
    let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    assert!(
        status.is_ok(),
        "OS CSPRNG BCryptGenRandom failed: {status:?}"
    );
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Constant-time byte-slice equality (no early exit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= (ab ^ bb) as usize;
    }
    diff == 0
}

/// Write the session bearer token to `%LOCALAPPDATA%\ai2pc\session.token`.
pub fn write_user_token_file(token: &str) -> std::io::Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "LOCALAPPDATA not set"))?;
    let dir = base.join("ai2pc");
    fs::create_dir_all(&dir)?;
    let path = dir.join("session.token");
    fs::write(&path, format!("{token}\n"))?;
    Ok(path)
}

/// Print CLI banner and usage information.
pub fn print_help() {
    println!(
        r#"
AI2PC Daemon (`ai2pcd`) — AI-to-PC Perception & Control Kernel (formerly VACT)

USAGE:
    ai2pcd [COMMAND] [OPTIONS]

COMMANDS:
    start           Start the continuous daemon with Named Pipe & TCP server (Default)
    once            Capture 1 frame, extract scene graph, export debug artifacts & exit
    status          Probe the running ai2pcd daemon and check IPC latency & viewport
    bench           Run the hardware GPU compute & OCR latency benchmark suite
    help            Print this help menu

OPTIONS:
    --overlay             Enable native Win32 hitbox & telemetry overlay
    --hitboxes            Alias for --overlay
    --json-log            Enable structured JSON logging
    --pipe <NAME>         Custom Named Pipe path (Default: \\.\pipe\AI2PC)
    --tcp <ADDR>          Loopback TCP listen address (Default: 127.0.0.1:4242)
    --allow-control       Allow clients with valid bearer token to negotiate ACT mode
    --token <HEX>         Explicit bearer token for ASSIST/ACT modes (auto-generated if omitted)
    -i, --iterations <N>  Number of iterations for benchmark suite (Default: 100)

CAPABILITY MODES:
    OBSERVE         Read-only scene stream (Default; rejects Action & Learn)
    PLAN            Dry-run validation (checks seq/dhash, returns simulated=true)
    ASSIST          Authenticated safe actions & memory.write-gated Learn (requires token)
    ACT             Full OS input injection (requires --allow-control AND token)

SAFETY CONTROLS:
    [F12]           Global Emergency Stop (Immediately freezes synthetic agent input)
    [Ctrl + F12]    Reset Emergency Stop (Resumes synthetic agent input)
"#
    );
}

/// Probe a running `ai2pcd` daemon via Named Pipe IPC and print diagnostic status.
pub fn probe_status(pipe_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("Probing AI2PC daemon at pipe \"{pipe_name}\"...");
    let start_t = Instant::now();

    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(0)
        .open(pipe_name)
    {
        Ok(f) => f,
        Err(e) => {
            println!("\nStatus: OFFLINE");
            println!("  Could not connect to Named Pipe: {e}");
            println!("  Run \"ai2pcd start\" in another terminal to boot the daemon.\n");
            return Ok(());
        }
    };

    let connect_us = start_t.elapsed().as_micros();

    let handshake = IpcMessage::Handshake {
        protocol: PROTOCOL_VERSION.to_string(),
        capabilities: vec!["STATUS_PROBE".to_string()],
        mode: CapabilityMode::Observe,
        token: None,
        codec: Some("binary".to_string()),
    };
    let payload = encode_ipc_binary(&handshake)?;
    let len = u32::try_from(payload.len())?;

    file.write_all(&len.to_le_bytes())?;
    file.write_all(&payload)?;
    file.flush()?;

    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf)?;
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_FRAME_BYTES {
        return Err("invalid HandshakeAck frame length".into());
    }

    let mut resp_buf = vec![0u8; resp_len];
    file.read_exact(&mut resp_buf)?;

    let roundtrip_us = start_t.elapsed().as_micros();
    let ack_msg = decode_ipc_binary(&resp_buf)?;

    println!("\nStatus: ONLINE & HEALTHY");
    println!("  Pipe Path:          {pipe_name}");
    println!("  IPC Connect Time:   {connect_us}us");
    println!("  Handshake RTT:      {roundtrip_us}us");

    if let IpcMessage::HandshakeAck {
        viewport,
        mode,
        codec,
        ok,
        ..
    } = ack_msg
    {
        println!(
            "  Display Viewport:   {}x{} (origin {},{}, scale {:.2}x)",
            viewport.width,
            viewport.height,
            viewport.origin_x,
            viewport.origin_y,
            viewport.scale_factor
        );
        println!("  Negotiated Session: mode={mode:?} codec={codec} ok={ok}");
    }
    println!("  Safety Kill-Switch: ARMED (Press F12 anytime to freeze I/O)\n");

    Ok(())
}
