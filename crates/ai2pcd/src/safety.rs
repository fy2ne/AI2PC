//! Cross-platform Emergency Stop & Safety Kill-Switch wrapper delegating to `ai2pc-pal`.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use ai2pc_pal::KillSwitch;

use crate::io_bus::IoBus;

pub struct SafetyMonitor {
    #[allow(dead_code)]
    running: Arc<AtomicBool>,
}

impl SafetyMonitor {
    /// Start the platform kill-switch monitor (`F12` freeze, `Ctrl+F12` reset).
    pub fn start(io_bus: Arc<IoBus>, running: Arc<AtomicBool>) -> Self {
        let bus_trigger = Arc::clone(&io_bus);
        let bus_reset = Arc::clone(&io_bus);
        let on_trigger = Arc::new(move || bus_trigger.trigger_emergency_stop());
        let on_reset = Arc::new(move || bus_reset.reset_emergency_stop());
        if let Err(e) = ai2pc_pal::platform::PlatformKillSwitch::start(
            Arc::clone(&running),
            on_trigger,
            on_reset,
        ) {
            log::warn!("Safety monitor unavailable: {e}");
        }
        Self { running }
    }
}
