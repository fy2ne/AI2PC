//! Windows global emergency kill-switch (`F12` freeze, `Ctrl+F12` reset).

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;

use crate::{KillSwitch, PalError, PalResult};

const VK_F12: i32 = 0x7B;
const VK_CONTROL: i32 = 0x11;

pub struct WindowsKillSwitch;

impl KillSwitch for WindowsKillSwitch {
    fn start(
        running: Arc<AtomicBool>,
        on_trigger: Arc<dyn Fn() + Send + Sync>,
        on_reset: Arc<dyn Fn() + Send + Sync>,
    ) -> PalResult<()> {
        thread::Builder::new()
            .name("ai2pcd-safety-monitor".to_string())
            .spawn(move || {
                log::info!(
                    "Global Safety Monitor active (Press [F12] for Emergency Stop, [Ctrl+F12] to reset)"
                );
                let mut prev_f12_down = false;

                while running.load(Ordering::SeqCst) {
                    let f12_pressed = unsafe { (GetAsyncKeyState(VK_F12) as u16 & 0x8000) != 0 };
                    let ctrl_pressed =
                        unsafe { (GetAsyncKeyState(VK_CONTROL) as u16 & 0x8000) != 0 };

                    if f12_pressed && !prev_f12_down {
                        if ctrl_pressed {
                            on_reset();
                            log::info!(
                                "[SAFETY] Emergency Stop RESET by user (Ctrl+F12) - I/O Bus UNLOCKED."
                            );
                        } else {
                            on_trigger();
                            log::warn!(
                                "[SAFETY KILL-SWITCH] EMERGENCY STOP ACTIVATED (F12) - I/O BUS FROZEN."
                            );
                        }
                    }

                    prev_f12_down = f12_pressed;
                    thread::sleep(Duration::from_millis(30));
                }

                log::debug!("Safety monitor thread exiting.");
            })
            .map_err(|e| PalError::other(format!("failed to spawn safety monitor thread: {e}")))?;

        Ok(())
    }
}
