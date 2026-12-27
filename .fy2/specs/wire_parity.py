#!/usr/bin/env python3
"""
FY2 Claim V3-WIRE-03 (Runtime Parity Supplement) — 3-Way Rust <-> TypeScript <-> Python
Byte-Exact Golden Wire Verification against `benchmarks/fixtures/`.

Verifies that every one of the 8 canonical AI2PC/3.0 golden fixtures:
  handshake, handshake_ack, snapshot, diff, action, action_result, action_verified, heartbeat
round-trips byte-for-byte identically across:
  1. Rust (`ai2pc-protocol` golden_fixtures test)
  2. Python (`sdks/python/ai2pc/wire.py`: binary decode -> binary encode AND JSON decode -> binary encode)
  3. TypeScript (`sdks/typescript/dist/cjs/index.js`: decodeIpcBinary -> encodeIpcBinary)

Output is strictly deterministic (no timestamps or local absolute paths) so repeated
clean-state runs yield identical SHA-256 witness hashes.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "benchmarks" / "fixtures"
PY_SDK_DIR = REPO_ROOT / "sdks" / "python"
TS_CJS_ENTRY = REPO_ROOT / "sdks" / "typescript" / "dist" / "cjs" / "index.js"

FIXTURE_NAMES = [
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
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_rust() -> bool:
    proc = subprocess.run(
        ["cargo", "test", "-p", "ai2pc-protocol", "--test", "golden_fixtures", "--quiet"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def verify_typescript(names: list[str]) -> dict[str, dict[str, Any]]:
    if not TS_CJS_ENTRY.exists():
        raise FileNotFoundError("sdks/typescript/dist/cjs/index.js not built")

    js_script = r"""
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const sdk = require(process.argv[1]);
const fixturesDir = process.argv[2];
const names = JSON.parse(process.argv[3]);

const out = {};
for (const name of names) {
  const binPath = path.join(fixturesDir, `${name}.bin`);
  const orig = fs.readFileSync(binPath);
  const msg = sdk.decodeIpcBinary(orig);
  const reenc = Buffer.from(sdk.encodeIpcBinary(msg));
  out[name] = {
    byte_exact: Buffer.compare(orig, reenc) === 0,
    orig_len: orig.length,
    reenc_len: reenc.length,
    sha256: crypto.createHash('sha256').update(reenc).digest('hex'),
  };
}
process.stdout.write(JSON.stringify(out));
"""
    proc = subprocess.run(
        ["node", "-e", js_script, str(TS_CJS_ENTRY), str(FIXTURES_DIR), json.dumps(names)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"TypeScript parity runner failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def main() -> int:
    sys.path.insert(0, str(PY_SDK_DIR))
    from ai2pc.wire import (  # type: ignore[import-not-found]
        MAGIC,
        WIRE_VERSION,
        decode_ipc_binary,
        decode_message,
        encode_ipc_binary,
    )

    rust_ok = verify_rust()
    ts_results = verify_typescript(FIXTURE_NAMES)

    fixture_reports: list[dict[str, Any]] = []
    all_passed = rust_ok

    for name in FIXTURE_NAMES:
        bin_bytes = (FIXTURES_DIR / f"{name}.bin").read_bytes()
        json_bytes = (FIXTURES_DIR / f"{name}.json").read_bytes()
        golden_sha = sha256_hex(bin_bytes)

        header_ok = len(bin_bytes) >= 8 and bin_bytes[:4] == MAGIC and bin_bytes[4] == WIRE_VERSION

        # Python binary roundtrip
        py_msg = decode_ipc_binary(bin_bytes)
        py_reenc = encode_ipc_binary(py_msg)
        py_bin_exact = py_reenc == bin_bytes

        # Python JSON -> binary parity
        py_json_msg = decode_message(json_bytes)
        py_json_to_bin = encode_ipc_binary(py_json_msg)
        py_json_parity = py_json_to_bin == bin_bytes

        # TypeScript binary roundtrip
        ts_entry = ts_results[name]
        ts_bin_exact = bool(ts_entry["byte_exact"]) and ts_entry["sha256"] == golden_sha

        ok = header_ok and py_bin_exact and py_json_parity and ts_bin_exact and rust_ok
        if not ok:
            all_passed = False

        fixture_reports.append(
            {
                "fixture": name,
                "bytes": len(bin_bytes),
                "golden_sha256": golden_sha,
                "header_ok": header_ok,
                "rust_exact": rust_ok,
                "python_bin_exact": py_bin_exact,
                "python_json_to_bin_exact": py_json_parity,
                "typescript_bin_exact": ts_bin_exact,
                "passed": ok,
            }
        )

    report = {
        "claim": "V3-WIRE-03-PARITY",
        "fixture_count": len(fixture_reports),
        "rust_golden_test_passed": rust_ok,
        "all_passed": all_passed,
        "fixtures": fixture_reports,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
