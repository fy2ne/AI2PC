//! Windows owner-only Named Pipe IPC and CSPRNG token helpers.

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use std::{fs, thread, time::Duration};

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, NAMED_PIPE_MODE, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::{hex_encode_32, IpcTransport};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\AI2PC";
const PIPE_ACCESS_DUPLEX: u32 = 3;

/// Generate a 256-bit cryptographically random hex token via Win32 `BCryptGenRandom`.
pub fn generate_csprng_token() -> String {
    let mut bytes = [0u8; 32];
    let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    assert!(
        status.is_ok(),
        "OS CSPRNG BCryptGenRandom failed: {status:?}"
    );
    hex_encode_32(&bytes)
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

/// Open a client connection to a Windows Named Pipe.
pub fn open_pipe_client(pipe_name: &str) -> std::io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(0)
        .open(pipe_name)
}

/// Run an infinite accept loop on an owner-only Named Pipe, calling `on_client(read, write)`.
pub fn run_pipe_accept_loop<F>(pipe_name_str: String, on_client: F)
where
    F: Fn(File, File) + Send + 'static,
{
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
            let file = unsafe { File::from_raw_handle(handle.0 as _) };
            let read_file = match file.try_clone() {
                Ok(f) => f,
                Err(_) => continue,
            };
            on_client(read_file, file);
        } else {
            unsafe {
                let _ = DisconnectNamedPipe(handle);
            }
        }
    }
}

fn create_owner_only_pipe(pipe_name: &[u16]) -> HANDLE {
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
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX),
            NAMED_PIPE_MODE(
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

/// Windows Named Pipe implementation of [`IpcTransport`].
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsIpcTransport;

impl IpcTransport for WindowsIpcTransport {
    fn default_endpoint(&self) -> String {
        DEFAULT_PIPE_NAME.to_string()
    }

    fn generate_csprng_token(&self) -> String {
        generate_csprng_token()
    }

    fn write_user_token_file(&self, token: &str) -> std::io::Result<PathBuf> {
        write_user_token_file(token)
    }
}
