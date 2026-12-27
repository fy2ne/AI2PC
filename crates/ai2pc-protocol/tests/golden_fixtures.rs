use std::fs;
use std::path::PathBuf;

use ai2pc_protocol::ipc::IpcMessage;
use ai2pc_protocol::wire::{decode_ipc_binary, encode_ipc_binary, is_ai2pc_binary};

const FIXTURES: &[&str] = &[
    "handshake",
    "handshake_ack",
    "snapshot",
    "diff",
    "action",
    "action_result",
    "action_verified",
    "heartbeat",
    "action_batch",
    "action_batch_result",
    "crop_query",
    "crop_result",
    "channel_cmd",
    "channel_result",
];

#[test]
fn golden_fixtures_roundtrip_byte_exact() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/fixtures");

    for name in FIXTURES {
        let bin = fs::read(dir.join(format!("{name}.bin")))
            .unwrap_or_else(|e| panic!("missing fixture {name}.bin: {e}"));
        let json = fs::read_to_string(dir.join(format!("{name}.json")))
            .unwrap_or_else(|e| panic!("missing fixture {name}.json: {e}"));

        assert!(is_ai2pc_binary(&bin), "{name}.bin must have A2PC v3 header");

        let from_bin =
            decode_ipc_binary(&bin).unwrap_or_else(|e| panic!("failed to decode {name}.bin: {e}"));
        let from_json: IpcMessage = serde_json::from_str(&json)
            .unwrap_or_else(|e| panic!("failed to decode {name}.json: {e}"));

        assert_eq!(from_bin, from_json, "binary vs json mismatch for {name}");

        let re_encoded = encode_ipc_binary(&from_bin)
            .unwrap_or_else(|e| panic!("failed to re-encode {name}: {e}"));
        assert_eq!(re_encoded, bin, "re-encoded bytes differ for {name}.bin");
    }
}
