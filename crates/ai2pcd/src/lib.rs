//! `ai2pcd` library interface for testing and integration.

#[cfg(target_os = "windows")]
pub use ai2pc_pal::windows::{capture, compute, ocr, os_metadata, overlay, taskbar};

pub mod channel;
pub mod cli;
pub mod io_bus;
pub mod ipc;
pub mod memory;
pub mod safety;
