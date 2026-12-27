//! Canonical cross-platform W3C `KeyboardEvent.code` ↔ USB HID (Page 0x07)
//! ↔ legacy Win32 virtual-key mapping and safety classification.

/// Modifier bitmask shared across Rust, TypeScript, and Python SDKs.
pub const MOD_SHIFT: u8 = 1 << 0;
pub const MOD_CTRL: u8 = 1 << 1;
pub const MOD_ALT: u8 = 1 << 2;
pub const MOD_META: u8 = 1 << 3;
pub const VALID_MODIFIERS: u8 = MOD_SHIFT | MOD_CTRL | MOD_ALT | MOD_META;

/// USB HID Usage Page 0x07 entry mapped to canonical W3C `KeyboardEvent.code`
/// and optional legacy Win32 virtual-key code.
struct KeyEntry {
    code: &'static str,
    hid: u16,
    vk: u16,
}

const KEY_TABLE: &[KeyEntry] = &[
    // Letters (HID 0x04..=0x1D)
    KeyEntry {
        code: "KeyA",
        hid: 0x04,
        vk: 0x41,
    },
    KeyEntry {
        code: "KeyB",
        hid: 0x05,
        vk: 0x42,
    },
    KeyEntry {
        code: "KeyC",
        hid: 0x06,
        vk: 0x43,
    },
    KeyEntry {
        code: "KeyD",
        hid: 0x07,
        vk: 0x44,
    },
    KeyEntry {
        code: "KeyE",
        hid: 0x08,
        vk: 0x45,
    },
    KeyEntry {
        code: "KeyF",
        hid: 0x09,
        vk: 0x46,
    },
    KeyEntry {
        code: "KeyG",
        hid: 0x0A,
        vk: 0x47,
    },
    KeyEntry {
        code: "KeyH",
        hid: 0x0B,
        vk: 0x48,
    },
    KeyEntry {
        code: "KeyI",
        hid: 0x0C,
        vk: 0x49,
    },
    KeyEntry {
        code: "KeyJ",
        hid: 0x0D,
        vk: 0x4A,
    },
    KeyEntry {
        code: "KeyK",
        hid: 0x0E,
        vk: 0x4B,
    },
    KeyEntry {
        code: "KeyL",
        hid: 0x0F,
        vk: 0x4C,
    },
    KeyEntry {
        code: "KeyM",
        hid: 0x10,
        vk: 0x4D,
    },
    KeyEntry {
        code: "KeyN",
        hid: 0x11,
        vk: 0x4E,
    },
    KeyEntry {
        code: "KeyO",
        hid: 0x12,
        vk: 0x4F,
    },
    KeyEntry {
        code: "KeyP",
        hid: 0x13,
        vk: 0x50,
    },
    KeyEntry {
        code: "KeyQ",
        hid: 0x14,
        vk: 0x51,
    },
    KeyEntry {
        code: "KeyR",
        hid: 0x15,
        vk: 0x52,
    },
    KeyEntry {
        code: "KeyS",
        hid: 0x16,
        vk: 0x53,
    },
    KeyEntry {
        code: "KeyT",
        hid: 0x17,
        vk: 0x54,
    },
    KeyEntry {
        code: "KeyU",
        hid: 0x18,
        vk: 0x55,
    },
    KeyEntry {
        code: "KeyV",
        hid: 0x19,
        vk: 0x56,
    },
    KeyEntry {
        code: "KeyW",
        hid: 0x1A,
        vk: 0x57,
    },
    KeyEntry {
        code: "KeyX",
        hid: 0x1B,
        vk: 0x58,
    },
    KeyEntry {
        code: "KeyY",
        hid: 0x1C,
        vk: 0x59,
    },
    KeyEntry {
        code: "KeyZ",
        hid: 0x1D,
        vk: 0x5A,
    },
    // Digits (HID 0x1E..=0x27)
    KeyEntry {
        code: "Digit1",
        hid: 0x1E,
        vk: 0x31,
    },
    KeyEntry {
        code: "Digit2",
        hid: 0x1F,
        vk: 0x32,
    },
    KeyEntry {
        code: "Digit3",
        hid: 0x20,
        vk: 0x33,
    },
    KeyEntry {
        code: "Digit4",
        hid: 0x21,
        vk: 0x34,
    },
    KeyEntry {
        code: "Digit5",
        hid: 0x22,
        vk: 0x35,
    },
    KeyEntry {
        code: "Digit6",
        hid: 0x23,
        vk: 0x36,
    },
    KeyEntry {
        code: "Digit7",
        hid: 0x24,
        vk: 0x37,
    },
    KeyEntry {
        code: "Digit8",
        hid: 0x25,
        vk: 0x38,
    },
    KeyEntry {
        code: "Digit9",
        hid: 0x26,
        vk: 0x39,
    },
    KeyEntry {
        code: "Digit0",
        hid: 0x27,
        vk: 0x30,
    },
    // Editing / control
    KeyEntry {
        code: "Enter",
        hid: 0x28,
        vk: 0x0D,
    },
    KeyEntry {
        code: "Escape",
        hid: 0x29,
        vk: 0x1B,
    },
    KeyEntry {
        code: "Backspace",
        hid: 0x2A,
        vk: 0x08,
    },
    KeyEntry {
        code: "Tab",
        hid: 0x2B,
        vk: 0x09,
    },
    KeyEntry {
        code: "Space",
        hid: 0x2C,
        vk: 0x20,
    },
    KeyEntry {
        code: "Minus",
        hid: 0x2D,
        vk: 0xBD,
    },
    KeyEntry {
        code: "Equal",
        hid: 0x2E,
        vk: 0xBB,
    },
    KeyEntry {
        code: "BracketLeft",
        hid: 0x2F,
        vk: 0xDB,
    },
    KeyEntry {
        code: "BracketRight",
        hid: 0x30,
        vk: 0xDD,
    },
    KeyEntry {
        code: "Backslash",
        hid: 0x31,
        vk: 0xDC,
    },
    KeyEntry {
        code: "Semicolon",
        hid: 0x33,
        vk: 0xBA,
    },
    KeyEntry {
        code: "Quote",
        hid: 0x34,
        vk: 0xDE,
    },
    KeyEntry {
        code: "Backquote",
        hid: 0x35,
        vk: 0xC0,
    },
    KeyEntry {
        code: "Comma",
        hid: 0x36,
        vk: 0xBC,
    },
    KeyEntry {
        code: "Period",
        hid: 0x37,
        vk: 0xBE,
    },
    KeyEntry {
        code: "Slash",
        hid: 0x38,
        vk: 0xBF,
    },
    KeyEntry {
        code: "CapsLock",
        hid: 0x39,
        vk: 0x14,
    },
    // Function keys (F1..=F12)
    KeyEntry {
        code: "F1",
        hid: 0x3A,
        vk: 0x70,
    },
    KeyEntry {
        code: "F2",
        hid: 0x3B,
        vk: 0x71,
    },
    KeyEntry {
        code: "F3",
        hid: 0x3C,
        vk: 0x72,
    },
    KeyEntry {
        code: "F4",
        hid: 0x3D,
        vk: 0x73,
    },
    KeyEntry {
        code: "F5",
        hid: 0x3E,
        vk: 0x74,
    },
    KeyEntry {
        code: "F6",
        hid: 0x3F,
        vk: 0x75,
    },
    KeyEntry {
        code: "F7",
        hid: 0x40,
        vk: 0x76,
    },
    KeyEntry {
        code: "F8",
        hid: 0x41,
        vk: 0x77,
    },
    KeyEntry {
        code: "F9",
        hid: 0x42,
        vk: 0x78,
    },
    KeyEntry {
        code: "F10",
        hid: 0x43,
        vk: 0x79,
    },
    KeyEntry {
        code: "F11",
        hid: 0x44,
        vk: 0x7A,
    },
    KeyEntry {
        code: "F12",
        hid: 0x45,
        vk: 0x7B,
    },
    // Navigation
    KeyEntry {
        code: "Insert",
        hid: 0x49,
        vk: 0x2D,
    },
    KeyEntry {
        code: "Home",
        hid: 0x4A,
        vk: 0x24,
    },
    KeyEntry {
        code: "PageUp",
        hid: 0x4B,
        vk: 0x21,
    },
    KeyEntry {
        code: "Delete",
        hid: 0x4C,
        vk: 0x2E,
    },
    KeyEntry {
        code: "End",
        hid: 0x4D,
        vk: 0x23,
    },
    KeyEntry {
        code: "PageDown",
        hid: 0x4E,
        vk: 0x22,
    },
    KeyEntry {
        code: "ArrowRight",
        hid: 0x4F,
        vk: 0x27,
    },
    KeyEntry {
        code: "ArrowLeft",
        hid: 0x50,
        vk: 0x25,
    },
    KeyEntry {
        code: "ArrowDown",
        hid: 0x51,
        vk: 0x28,
    },
    KeyEntry {
        code: "ArrowUp",
        hid: 0x52,
        vk: 0x26,
    },
    // Modifiers (HID 0xE0..=0xE7)
    KeyEntry {
        code: "ControlLeft",
        hid: 0xE0,
        vk: 0xA2,
    },
    KeyEntry {
        code: "ShiftLeft",
        hid: 0xE1,
        vk: 0xA0,
    },
    KeyEntry {
        code: "AltLeft",
        hid: 0xE2,
        vk: 0xA4,
    },
    KeyEntry {
        code: "MetaLeft",
        hid: 0xE3,
        vk: 0x5B,
    },
    KeyEntry {
        code: "ControlRight",
        hid: 0xE4,
        vk: 0xA3,
    },
    KeyEntry {
        code: "ShiftRight",
        hid: 0xE5,
        vk: 0xA1,
    },
    KeyEntry {
        code: "AltRight",
        hid: 0xE6,
        vk: 0xA5,
    },
    KeyEntry {
        code: "MetaRight",
        hid: 0xE7,
        vk: 0x5C,
    },
];

/// Map a canonical W3C key code to its USB HID Page 0x07 usage ID.
pub fn hid_usage_from_code(code: &str) -> Option<u16> {
    let norm = normalize_key_code(code);
    KEY_TABLE.iter().find(|e| e.code == norm).map(|e| e.hid)
}

/// Map a USB HID Page 0x07 usage ID to its canonical W3C key code.
pub fn code_from_hid_usage(hid: u16) -> Option<&'static str> {
    KEY_TABLE.iter().find(|e| e.hid == hid).map(|e| e.code)
}

/// Map a canonical W3C key code to a legacy Win32 virtual-key code.
pub fn vk_from_code(code: &str) -> Option<u16> {
    let norm = normalize_key_code(code);
    KEY_TABLE.iter().find(|e| e.code == norm).map(|e| e.vk)
}

/// Map a legacy Win32 virtual-key code to its canonical W3C key code.
pub fn code_from_vk(vk: u16) -> Option<&'static str> {
    match vk {
        0x10 => Some("ShiftLeft"),
        0x11 => Some("ControlLeft"),
        0x12 => Some("AltLeft"),
        _ => KEY_TABLE.iter().find(|e| e.vk == vk).map(|e| e.code),
    }
}

/// Normalize common W3C aliases (e.g. `"OSLeft"` -> `"MetaLeft"`).
pub fn normalize_key_code(code: &str) -> &str {
    match code {
        "OSLeft" => "MetaLeft",
        "OSRight" => "MetaRight",
        other => other,
    }
}

/// Resolve any combination of `(key_code, hid_usage, vk)` into a canonical W3C code.
pub fn resolve_canonical_key(
    key_code: Option<&str>,
    hid_usage: Option<u16>,
    vk: Option<u16>,
) -> Option<&str> {
    if let Some(code) = key_code {
        let norm = normalize_key_code(code);
        return KEY_TABLE.iter().find(|e| e.code == norm).map(|e| e.code);
    }
    if let Some(hid) = hid_usage {
        return code_from_hid_usage(hid);
    }
    if let Some(legacy_vk) = vk {
        return code_from_vk(legacy_vk);
    }
    None
}

/// Unconditionally blocked synthetic keys (Global Emergency Kill-Switch).
pub fn is_blocked_key(code: &str) -> bool {
    normalize_key_code(code) == "F12"
}

/// Keys gated to `ACT` mode (disallowed in `ASSIST` mode).
pub fn is_risky_key(code: &str, modifiers: u8) -> bool {
    let norm = normalize_key_code(code);
    matches!(norm, "F12" | "Delete" | "F4" | "MetaLeft" | "MetaRight")
        || (norm == "F4" && (modifiers & MOD_ALT) != 0)
        || (norm == "KeyQ" && (modifiers & MOD_META) != 0)
        || (norm == "Delete" && (modifiers & MOD_CTRL) != 0 && (modifiers & MOD_ALT) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_w3c_hid_vk() {
        for entry in KEY_TABLE {
            assert_eq!(hid_usage_from_code(entry.code), Some(entry.hid));
            assert_eq!(code_from_hid_usage(entry.hid), Some(entry.code));
            assert_eq!(vk_from_code(entry.code), Some(entry.vk));
            assert_eq!(code_from_vk(entry.vk), Some(entry.code));
        }
    }

    #[test]
    fn f12_blocked_and_aliases_normalized() {
        assert!(is_blocked_key("F12"));
        assert!(!is_blocked_key("Enter"));
        assert_eq!(
            resolve_canonical_key(Some("OSLeft"), None, None),
            Some("MetaLeft")
        );
        assert_eq!(resolve_canonical_key(None, Some(0x45), None), Some("F12"));
        assert_eq!(resolve_canonical_key(None, None, Some(0x7B)), Some("F12"));
        assert!(is_risky_key("OSLeft", 0));
        assert!(is_risky_key("KeyQ", MOD_META));
    }
}
