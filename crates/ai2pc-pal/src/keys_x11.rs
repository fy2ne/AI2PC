//! Pure-Rust canonical W3C `KeyboardEvent.code` / USB HID -> X11 keysym mapping.
//!
//! Shared across all platforms so unit tests verify the Linux keymap on Windows
//! and macOS CI as well.

use ai2pc_protocol::keys::{is_blocked_key, resolve_canonical_key};

/// X11 keysym for a canonical W3C `KeyboardEvent.code` string.
pub fn keysym_from_code(code: &str) -> Option<u32> {
    if let Some(ch) = code.strip_prefix("Key") {
        if ch.len() == 1 {
            let b = ch.as_bytes()[0];
            if b.is_ascii_uppercase() {
                return Some((b + 32) as u32); // lowercase keysym 'a'..'z'
            }
        }
    }
    if let Some(d) = code.strip_prefix("Digit") {
        if d.len() == 1 && d.as_bytes()[0].is_ascii_digit() {
            return Some(d.as_bytes()[0] as u32);
        }
    }
    if let Some(f) = code.strip_prefix('F') {
        if let Ok(n) = f.parse::<u32>() {
            if (1..=24).contains(&n) {
                return Some(0xFFBE + (n - 1)); // XK_F1 = 0xFFBE
            }
        }
    }
    Some(match code {
        "Enter" => 0xFF0D,
        "Escape" => 0xFF1B,
        "Backspace" => 0xFF08,
        "Tab" => 0xFF09,
        "Space" => 0x0020,
        "Minus" => 0x002D,
        "Equal" => 0x003D,
        "BracketLeft" => 0x005B,
        "BracketRight" => 0x005D,
        "Backslash" => 0x005C,
        "Semicolon" => 0x003B,
        "Quote" => 0x0027,
        "Backquote" => 0x0060,
        "Comma" => 0x002C,
        "Period" => 0x002E,
        "Slash" => 0x002F,
        "CapsLock" => 0xFFE5,
        "PrintScreen" => 0xFF61,
        "ScrollLock" => 0xFF14,
        "Pause" => 0xFF13,
        "Insert" => 0xFF63,
        "Home" => 0xFF50,
        "PageUp" => 0xFF55,
        "Delete" => 0xFFFF,
        "End" => 0xFF57,
        "PageDown" => 0xFF56,
        "ArrowRight" => 0xFF53,
        "ArrowLeft" => 0xFF51,
        "ArrowDown" => 0xFF54,
        "ArrowUp" => 0xFF52,
        "ShiftLeft" => 0xFFE1,
        "ShiftRight" => 0xFFE2,
        "ControlLeft" => 0xFFE3,
        "ControlRight" => 0xFFE4,
        "AltLeft" => 0xFFE9,
        "AltRight" => 0xFFEA,
        "MetaLeft" | "OSLeft" => 0xFFEB,
        "MetaRight" | "OSRight" => 0xFFEC,
        "ContextMenu" => 0xFF67,
        _ => return None,
    })
}

/// Resolve a `(key_code, hid_usage, legacy_vk)` triple to an X11 keysym,
/// unconditionally rejecting `F12` (the emergency kill-switch).
pub fn resolve_x11_keysym(
    key_code: Option<&str>,
    hid_usage: Option<u16>,
    vk: Option<u16>,
) -> Result<u32, String> {
    let resolved = resolve_canonical_key(key_code, hid_usage, vk);
    if let Some(code) = resolved {
        if is_blocked_key(code) {
            return Err("ERR_BLOCKED_KEY: synthetic F12 is prohibited".to_string());
        }
        if let Some(ks) = keysym_from_code(code) {
            return Ok(ks);
        }
    }
    Err("ERR_INVALID_KEY: unrecognized key_code/hid_usage/vk".to_string())
}

/// Convert a Unicode scalar value to its X11 keysym (Latin-1 direct, BMP/SMP via `0x01000000 | cp`).
pub fn char_to_keysym(ch: char) -> u32 {
    match ch {
        '\n' | '\r' => 0xFF0D,
        '\t' => 0xFF09,
        '\u{08}' => 0xFF08,
        c if (0x20..=0x7E).contains(&(c as u32)) => c as u32,
        c if (0xA0..=0xFF).contains(&(c as u32)) => c as u32,
        c => 0x0100_0000 | (c as u32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_canonical_keys_and_blocks_f12() {
        assert_eq!(resolve_x11_keysym(Some("KeyA"), None, None).unwrap(), 0x61);
        assert_eq!(
            resolve_x11_keysym(Some("Enter"), None, None).unwrap(),
            0xFF0D
        );
        assert_eq!(resolve_x11_keysym(None, Some(0x04), None).unwrap(), 0x61); // HID KeyA
        assert_eq!(resolve_x11_keysym(None, None, Some(0x0D)).unwrap(), 0xFF0D); // VK_RETURN
        assert_eq!(
            resolve_x11_keysym(Some("OSLeft"), None, None).unwrap(),
            0xFFEB
        );
        assert!(resolve_x11_keysym(Some("F12"), None, None).is_err());
        assert!(resolve_x11_keysym(None, Some(0x45), None).is_err());
        assert!(resolve_x11_keysym(None, None, Some(0x7B)).is_err());
    }

    #[test]
    fn maps_unicode_chars_to_keysyms() {
        assert_eq!(char_to_keysym('a'), b'a' as u32);
        assert_eq!(char_to_keysym('\n'), 0xFF0D);
        assert_eq!(char_to_keysym('€'), 0x0100_20AC);
    }
}
