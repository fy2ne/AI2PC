//! Capability-gated OS/CLI channel (`exec.read`, `exec.write`, `fs.read`).
//!
//! Enforces monotonic session capability modes, explicit per-capability grants,
//! FIDES taint propagation, binary allowlisting (zero shell wrappers), sensitive
//! path blocking, bounded output sizes, and F12 emergency stop cancellation.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ai2pc_protocol::ipc::{CapabilityMode, ChannelKind};
use ai2pc_protocol::wire::MAX_CHANNEL_OUTPUT_BYTES;
use ai2pc_protocol::{ConfidentialityLevel, IntegrityLevel, Taint};

const MAX_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_TIMEOUT_MS: u64 = 3_000;

/// Allowlisted read-only executables for `exec.read` (no shell interpreters).
const EXEC_READ_ALLOWLIST: &[&str] = &[
    "whoami", "hostname", "pwd", "ls", "dir", "cat", "head", "tail", "uname", "echo", "date",
    "git", "rg", "findstr",
];

/// Git subcommands permitted under `exec.read`.
const GIT_READ_SUBCMDS: &[&str] = &["status", "log", "diff", "show", "rev-parse", "branch"];

/// Shell interpreters unconditionally rejected by `exec.read`.
const SHELL_BINARIES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "wsl",
    "wsl.exe",
];

/// Sensitive filename patterns blocked from `fs.read` outside trusted `ACT` mode.
const SENSITIVE_PATH_TOKENS: &[&str] = &[
    ".env",
    "session.token",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
    ".pfx",
    ".p12",
    "credentials",
    "secrets",
    "shadow",
    "sam",
];

#[derive(Clone, Debug, Default)]
pub struct ChannelCaps {
    pub exec_read: bool,
    pub exec_write: bool,
    pub fs_read: bool,
}

impl ChannelCaps {
    pub fn from_capabilities(caps: &[String]) -> Self {
        Self {
            exec_read: caps.iter().any(|c| c == "exec.read"),
            exec_write: caps.iter().any(|c| c == "exec.write"),
            fs_read: caps.iter().any(|c| c == "fs.read"),
        }
    }

    pub fn permits(&self, kind: ChannelKind) -> bool {
        match kind {
            ChannelKind::ExecRead => self.exec_read,
            ChannelKind::ExecWrite => self.exec_write,
            ChannelKind::FsRead => self.fs_read,
        }
    }
}

pub struct ChannelRequest<'a> {
    pub kind: ChannelKind,
    pub program: Option<&'a str>,
    pub args: &'a [String],
    pub path: Option<&'a str>,
    pub max_bytes: Option<u32>,
    pub timeout_ms: Option<u16>,
    pub effective_taint: Taint,
}

pub struct ChannelOutcome {
    pub ok: bool,
    pub simulated: bool,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub error: Option<String>,
}

impl ChannelOutcome {
    fn err(msg: impl Into<String>, simulated: bool) -> Self {
        Self {
            ok: false,
            simulated,
            exit_code: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: false,
            error: Some(msg.into()),
        }
    }
}

fn has_shell_meta(s: &str) -> bool {
    s.contains('\0')
        || s.contains('\n')
        || s.contains('\r')
        || s.contains('&')
        || s.contains('|')
        || s.contains(';')
        || s.contains('`')
        || s.contains("$(")
}

fn normalized_program_name(program: &str) -> String {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase()
}

fn is_sensitive_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    SENSITIVE_PATH_TOKENS.iter().any(|tok| lower.contains(tok))
}

/// Validate a channel command against capability mode, granted caps, and FIDES taint.
pub fn authorize_channel(
    mode: CapabilityMode,
    allow_control: bool,
    caps: &ChannelCaps,
    req: &ChannelRequest<'_>,
) -> Result<(), &'static str> {
    if mode == CapabilityMode::Observe {
        return Err("ERR_CAPABILITY_DENIED: OBSERVE mode denies all channel commands");
    }
    if !caps.permits(req.kind) {
        return Err("ERR_CAPABILITY_DENIED: required channel capability not granted in handshake");
    }
    if req.effective_taint.confidentiality == ConfidentialityLevel::Secret {
        return Err("ERR_TAINT_DENIED: secret-tainted data cannot enter channel commands");
    }

    match req.kind {
        ChannelKind::ExecRead => {
            let Some(prog) = req.program else {
                return Err("ERR_INVALID_CHANNEL_CMD: exec.read requires program");
            };
            if prog.trim().is_empty() || prog.contains('\0') {
                return Err("ERR_INVALID_CHANNEL_CMD: invalid program name");
            }
            let base = normalized_program_name(prog);
            let stem = base.strip_suffix(".exe").unwrap_or(&base);
            if SHELL_BINARIES.contains(&base.as_str()) || SHELL_BINARIES.contains(&stem) {
                return Err("ERR_BLOCKED_PROGRAM: shell interpreters are forbidden in exec.read");
            }
            if !EXEC_READ_ALLOWLIST.contains(&stem) {
                return Err("ERR_BLOCKED_PROGRAM: program not in exec.read allowlist");
            }
            if stem == "git" {
                let sub = req.args.first().map(|s| s.as_str()).unwrap_or("");
                if !GIT_READ_SUBCMDS.contains(&sub) {
                    return Err("ERR_BLOCKED_PROGRAM: only read-only git subcommands allowed");
                }
            }
            if req.effective_taint.integrity == IntegrityLevel::Untrusted
                && (has_shell_meta(prog) || req.args.iter().any(|a| has_shell_meta(a)))
            {
                return Err("ERR_TAINT_DENIED: untrusted input contains shell metacharacters");
            }
            Ok(())
        }
        ChannelKind::ExecWrite => {
            if mode == CapabilityMode::Plan {
                // Plan mode validates dry-run policy without execution.
                let Some(prog) = req.program else {
                    return Err("ERR_INVALID_CHANNEL_CMD: exec.write requires program");
                };
                if prog.trim().is_empty() || prog.contains('\0') {
                    return Err("ERR_INVALID_CHANNEL_CMD: invalid program name");
                }
                if req.effective_taint.integrity == IntegrityLevel::Untrusted {
                    return Err("ERR_TAINT_DENIED: untrusted taint cannot trigger exec.write");
                }
                return Ok(());
            }
            if mode != CapabilityMode::Act || !allow_control {
                return Err(
                    "ERR_CAPABILITY_DENIED: exec.write requires ACT mode with --allow-control",
                );
            }
            if req.effective_taint.integrity == IntegrityLevel::Untrusted {
                return Err("ERR_TAINT_DENIED: untrusted taint cannot trigger exec.write");
            }
            let Some(prog) = req.program else {
                return Err("ERR_INVALID_CHANNEL_CMD: exec.write requires program");
            };
            if prog.trim().is_empty() || prog.contains('\0') {
                return Err("ERR_INVALID_CHANNEL_CMD: invalid program name");
            }
            Ok(())
        }
        ChannelKind::FsRead => {
            let Some(path) = req.path else {
                return Err("ERR_INVALID_CHANNEL_CMD: fs.read requires path");
            };
            if path.trim().is_empty() || path.contains('\0') {
                return Err("ERR_INVALID_CHANNEL_CMD: invalid path");
            }
            if is_sensitive_path(path) {
                return Err("ERR_TAINT_DENIED: sensitive credential path blocked");
            }
            Ok(())
        }
    }
}

/// Execute a validated channel command, respecting `PLAN` dry-run and `F12` stop flag.
pub fn execute_channel(
    mode: CapabilityMode,
    allow_control: bool,
    caps: &ChannelCaps,
    req: ChannelRequest<'_>,
    stop: &Arc<AtomicBool>,
) -> ChannelOutcome {
    if let Err(reason) = authorize_channel(mode, allow_control, caps, &req) {
        return ChannelOutcome::err(reason, mode == CapabilityMode::Plan);
    }

    if mode == CapabilityMode::Plan {
        return ChannelOutcome {
            ok: true,
            simulated: true,
            exit_code: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: false,
            error: None,
        };
    }

    if stop.load(Ordering::SeqCst) {
        return ChannelOutcome::err(
            "Global Emergency Stop (F12) is active. Channel execution blocked.",
            false,
        );
    }

    let max_bytes = req
        .max_bytes
        .map(|m| (m as usize).min(MAX_CHANNEL_OUTPUT_BYTES))
        .unwrap_or(64 * 1024);

    match req.kind {
        ChannelKind::FsRead => execute_fs_read(req.path.unwrap_or(""), max_bytes),
        ChannelKind::ExecRead | ChannelKind::ExecWrite => {
            let timeout = Duration::from_millis(
                req.timeout_ms
                    .map(|t| (u64::from(t)).min(MAX_TIMEOUT_MS))
                    .unwrap_or(DEFAULT_TIMEOUT_MS),
            );
            execute_process(
                req.program.unwrap_or(""),
                req.args,
                req.path,
                max_bytes,
                timeout,
                stop,
            )
        }
    }
}

fn execute_fs_read(raw_path: &str, max_bytes: usize) -> ChannelOutcome {
    let canonical = match std::fs::canonicalize(raw_path) {
        Ok(p) => p,
        Err(e) => return ChannelOutcome::err(format!("ERR_FS_READ: {e}"), false),
    };
    if is_sensitive_path(&canonical.to_string_lossy()) {
        return ChannelOutcome::err("ERR_TAINT_DENIED: sensitive credential path blocked", false);
    }
    let mut file = match File::open(&canonical) {
        Ok(f) => f,
        Err(e) => return ChannelOutcome::err(format!("ERR_FS_READ: {e}"), false),
    };
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    let mut reader = (&mut file).take(max_bytes as u64 + 1);
    if let Err(e) = reader.read_to_end(&mut buf) {
        return ChannelOutcome::err(format!("ERR_FS_READ: {e}"), false);
    }
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    ChannelOutcome {
        ok: true,
        simulated: false,
        exit_code: Some(0),
        stdout: buf,
        stderr: Vec::new(),
        truncated,
        error: None,
    }
}

fn read_capped<R: Read + Send + 'static>(
    mut stream: R,
    cap: usize,
) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut out = Vec::with_capacity(cap.min(16 * 1024));
        let _ = (&mut stream).take(cap as u64 + 1).read_to_end(&mut out);
        let trunc = out.len() > cap;
        if trunc {
            out.truncate(cap);
        }
        (out, trunc)
    })
}

fn execute_process(
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    max_bytes: usize,
    timeout: Duration,
    stop: &Arc<AtomicBool>,
) -> ChannelOutcome {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        if !dir.trim().is_empty() {
            cmd.current_dir(dir);
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ChannelOutcome::err(format!("ERR_EXEC_SPAWN: {e}"), false),
    };

    let out_handle = child.stdout.take().map(|s| read_capped(s, max_bytes));
    let err_handle = child.stderr.take().map(|s| read_capped(s, max_bytes));

    let start = Instant::now();
    let mut killed_reason: Option<&'static str> = None;

    let status = loop {
        if stop.load(Ordering::SeqCst) {
            let _ = child.kill();
            killed_reason = Some("Global Emergency Stop (F12) killed running command");
            break child.wait().ok();
        }
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    killed_reason = Some("ERR_EXEC_TIMEOUT: command exceeded timeout_ms");
                    break child.wait().ok();
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break None,
        }
    };

    let (stdout, out_trunc) = out_handle.and_then(|h| h.join().ok()).unwrap_or_default();
    let (stderr, err_trunc) = err_handle.and_then(|h| h.join().ok()).unwrap_or_default();

    let exit_code = status.and_then(|s| s.code());
    let ok = killed_reason.is_none() && status.is_some_and(|s| s.success());
    ChannelOutcome {
        ok,
        simulated: false,
        exit_code,
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
        error: killed_reason.map(ToString::to_string),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_mode_capability_and_taint_matrix() {
        let none = ChannelCaps::default();
        let all = ChannelCaps::from_capabilities(&[
            "exec.read".into(),
            "exec.write".into(),
            "fs.read".into(),
        ]);
        let trusted = Taint::new(IntegrityLevel::Trusted, ConfidentialityLevel::Public);
        let untrusted = Taint::new(IntegrityLevel::Untrusted, ConfidentialityLevel::Internal);
        let secret = Taint::new(IntegrityLevel::Trusted, ConfidentialityLevel::Secret);

        let args = vec!["status".to_string()];
        let git_read = ChannelRequest {
            kind: ChannelKind::ExecRead,
            program: Some("git"),
            args: &args,
            path: None,
            max_bytes: None,
            timeout_ms: None,
            effective_taint: trusted,
        };
        assert!(authorize_channel(CapabilityMode::Observe, true, &all, &git_read).is_err());
        assert!(authorize_channel(CapabilityMode::Assist, false, &none, &git_read).is_err());
        assert!(authorize_channel(CapabilityMode::Assist, false, &all, &git_read).is_ok());

        // Shell wrapper rejected even with exec.read
        let shell_req = ChannelRequest {
            kind: ChannelKind::ExecRead,
            program: Some("powershell.exe"),
            args: &[],
            path: None,
            max_bytes: None,
            timeout_ms: None,
            effective_taint: trusted,
        };
        assert!(authorize_channel(CapabilityMode::Act, true, &all, &shell_req).is_err());

        // exec.write requires ACT + --allow-control + TRUSTED taint
        let write_req = ChannelRequest {
            kind: ChannelKind::ExecWrite,
            program: Some("echo"),
            args: &[],
            path: None,
            max_bytes: None,
            timeout_ms: None,
            effective_taint: trusted,
        };
        assert!(authorize_channel(CapabilityMode::Assist, true, &all, &write_req).is_err());
        assert!(authorize_channel(CapabilityMode::Act, false, &all, &write_req).is_err());
        assert!(authorize_channel(CapabilityMode::Act, true, &all, &write_req).is_ok());
        let untrusted_write = ChannelRequest {
            effective_taint: untrusted,
            ..write_req
        };
        assert!(authorize_channel(CapabilityMode::Act, true, &all, &untrusted_write).is_err());

        // Secret taint denied everywhere
        let secret_fs = ChannelRequest {
            kind: ChannelKind::FsRead,
            program: None,
            args: &[],
            path: Some("README.md"),
            max_bytes: None,
            timeout_ms: None,
            effective_taint: secret,
        };
        assert!(authorize_channel(CapabilityMode::Act, true, &all, &secret_fs).is_err());

        // Sensitive filename denied
        let env_fs = ChannelRequest {
            kind: ChannelKind::FsRead,
            program: None,
            args: &[],
            path: Some(".env"),
            max_bytes: None,
            timeout_ms: None,
            effective_taint: trusted,
        };
        assert!(authorize_channel(CapabilityMode::Act, true, &all, &env_fs).is_err());
    }
}
