//! CLI Subcommands, Token Security & Diagnostics (`ai2pcd`).

use std::{
    io::{Read, Write},
    path::PathBuf,
    time::Instant,
};

use ai2pc_protocol::ipc::{CapabilityMode, IpcMessage};
use ai2pc_protocol::wire::{decode_ipc_binary, encode_ipc_binary, MAX_FRAME_BYTES};
use ai2pc_protocol::PROTOCOL_VERSION;

pub use ai2pc_pal::constant_time_eq;

#[cfg(target_os = "windows")]
pub const DEFAULT_PIPE_NAME: &str = ai2pc_pal::windows::ipc_pipe::DEFAULT_PIPE_NAME;
#[cfg(not(target_os = "windows"))]
pub const DEFAULT_PIPE_NAME: &str = "/tmp/ai2pc.sock";

pub const DEFAULT_TCP_ADDR: &str = "127.0.0.1:4242";

/// Return the platform's default IPC endpoint (Named Pipe on Windows, per-user UDS on Unix).
pub fn default_ipc_endpoint() -> String {
    #[cfg(target_os = "windows")]
    {
        DEFAULT_PIPE_NAME.to_string()
    }
    #[cfg(unix)]
    {
        ai2pc_pal::unix_ipc::default_unix_socket_path()
    }
}

/// Subcommands supported by the `ai2pcd` binary.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Start the continuous perception daemon, Named Pipe / UDS / TCP server, and I/O bus.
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
    /// Query the status of an already-running `ai2pcd` daemon via local IPC probe.
    Status { pipe_name: String },
    /// Run the compute and latency benchmark suite.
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
        .position(|a| a == "--pipe" || a == "--socket")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(default_ipc_endpoint);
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
            pipe_name: default_ipc_endpoint(),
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
                .position(|a| a == "--pipe" || a == "--socket")
                .and_then(|i| args.get(i + 1))
                .cloned()
                .unwrap_or_else(default_ipc_endpoint);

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

/// Generate a 256-bit cryptographically random hex token via OS CSPRNG.
pub fn generate_csprng_token() -> String {
    ai2pc_pal::platform::generate_csprng_token()
}

/// Write the session bearer token to the per-user token file.
pub fn write_user_token_file(token: &str) -> std::io::Result<PathBuf> {
    ai2pc_pal::platform::write_user_token_file(token)
}

/// Print CLI banner and usage information.
pub fn print_help() {
    println!(
        r#"
AI2PC Daemon (`ai2pcd`) — Cross-Platform AI-to-PC Perception & Control Kernel

USAGE:
    ai2pcd [COMMAND] [OPTIONS]

COMMANDS:
    start           Start the continuous daemon with local IPC & TCP server (Default)
    once            Capture 1 frame, extract scene graph, export debug artifacts & exit
    status          Probe the running ai2pcd daemon and check IPC latency & viewport
    bench           Run the compute latency benchmark suite
    help            Print this help menu

OPTIONS:
    --overlay             Enable native hitbox & telemetry overlay (Windows)
    --hitboxes            Alias for --overlay
    --json-log            Enable structured JSON logging
    --pipe, --socket <P>  Custom Named Pipe (Windows) or Unix Socket path (Linux/macOS)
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

fn open_probe_stream(endpoint: &str) -> std::io::Result<Box<dyn ReadWrite>> {
    #[cfg(target_os = "windows")]
    {
        ai2pc_pal::windows::ipc_pipe::open_pipe_client(endpoint)
            .map(|f| Box::new(f) as Box<dyn ReadWrite>)
    }
    #[cfg(unix)]
    {
        ai2pc_pal::unix_ipc::open_unix_client(endpoint).map(|s| Box::new(s) as Box<dyn ReadWrite>)
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Probe a running `ai2pcd` daemon via local IPC and print diagnostic status.
pub fn probe_status(pipe_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("Probing AI2PC daemon at \"{pipe_name}\"...");
    let start_t = Instant::now();

    let mut file = match open_probe_stream(pipe_name) {
        Ok(f) => f,
        Err(e) => {
            println!("\nStatus: OFFLINE");
            println!("  Could not connect to IPC endpoint: {e}");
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
    println!("  Endpoint:           {pipe_name}");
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
