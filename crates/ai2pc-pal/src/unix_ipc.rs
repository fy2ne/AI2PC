//! Shared Unix Domain Socket (`0600`) and `/dev/urandom` CSPRNG helpers
//! used by both the Linux and macOS PAL backends.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::{hex_encode_32, PalError, PalResult};

/// Resolve the default per-user Unix socket path (`$XDG_RUNTIME_DIR/ai2pc.sock`
/// or `/tmp/ai2pc-<uid>.sock`).
pub fn default_unix_socket_path() -> String {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Path::new(trimmed)
                .join("ai2pc.sock")
                .to_string_lossy()
                .into_owned();
        }
    }
    let uid = current_uid();
    format!("/tmp/ai2pc-{uid}.sock")
}

fn current_uid() -> String {
    // Prefer env to stay dependency-free on macOS; read /proc/self/status on Linux if needed.
    if let Ok(u) = std::env::var("UID") {
        if !u.is_empty() {
            return u;
        }
    }
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid) = rest.split_whitespace().nth(1) {
                    return euid.to_string();
                }
            }
        }
    }
    std::env::var("USER").unwrap_or_else(|_| "user".to_string())
}

/// Bind a Unix Domain Socket restricted strictly to owner read/write (`0o600`).
pub fn bind_owner_only_unix_socket(path: &str) -> PalResult<UnixListener> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if p.exists() {
        let _ = fs::remove_file(p);
    }
    let listener = UnixListener::bind(p)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Connect to an existing Unix Domain Socket endpoint.
pub fn open_unix_client(path: &str) -> std::io::Result<UnixStream> {
    UnixStream::connect(path)
}

/// Run an accept loop on a `0o600` Unix Domain Socket, calling `on_client(read, write)`.
pub fn run_unix_accept_loop<F>(sock_path: String, on_client: F)
where
    F: Fn(UnixStream, UnixStream) + Send + 'static,
{
    let listener = match bind_owner_only_unix_socket(&sock_path) {
        Ok(l) => {
            log::info!("IPC Server listening on unix://{sock_path} (mode 0600)");
            l
        }
        Err(e) => {
            log::error!("Failed to bind Unix socket {sock_path}: {e}");
            return;
        }
    };

    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                let read_stream = match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                on_client(read_stream, stream);
            }
            Err(e) => {
                log::debug!("Unix socket accept error: {e}");
            }
        }
    }
}

/// Generate a 256-bit cryptographically random hex token from `/dev/urandom`.
pub fn generate_csprng_token() -> String {
    let mut bytes = [0u8; 32];
    let mut f = fs::File::open("/dev/urandom").expect("failed to open /dev/urandom");
    f.read_exact(&mut bytes)
        .expect("failed to read 32 bytes from /dev/urandom");
    hex_encode_32(&bytes)
}

/// Write the session bearer token to `$XDG_RUNTIME_DIR/ai2pc/session.token`
/// (or `$HOME/.local/share/ai2pc/session.token`) with mode `0o600`.
pub fn write_user_token_file(token: &str) -> std::io::Result<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "neither XDG_RUNTIME_DIR nor HOME is set",
            )
        })?;
    let dir = base.join("ai2pc");
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let path = dir.join("session.token");
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)?;
    use std::io::Write as _;
    file.write_all(format!("{token}\n").as_bytes())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

/// Helper to construct a generic error when a platform stub is invoked.
pub fn unsupported(feature: &str) -> PalError {
    PalError::new(
        crate::PalErrorKind::Unsupported,
        format!("{feature} is not implemented on this platform yet"),
    )
}
