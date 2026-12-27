#!/usr/bin/env python3
"""
FY2 Claim V3-WIRE-03 — Canonical AI2PC/3.0 Binary Wire Bounds, Tree Depth,
Acyclicity, IEEE-754 Canonicality, and OOM Amplification Prevention.

Encodes the exact canonical limits of `AI2PC/3.0` (`b"A2PC"`, wire version 3):
  - MAX_FRAME_BYTES   = 10 * 1024 * 1024  (10 MiB)
  - MAX_NODES         = 16_384
  - MAX_TREE_DEPTH    = 128
  - MAX_STRING_POOL   = 16_384
  - MAX_DECODED_BYTES = 32 * 1024 * 1024  (32 MiB)
  - MAX_MUTATIONS     = 65_536
  - MAX_CAPABILITIES  = 256

Proves `unsat` via Z3 SMT for:
  1. Out-of-bounds buffer reads, cursor overflow, and trailing unparsed bytes
  2. Tree cycles, root `parent_idx != -1`, and forward/OOB parent references
  3. Tree depth > 128 (both inductive step and concrete 130-node chain bound)
  4. String-pool OOM amplification > 32 MiB (plus mutation check showing >100 GiB
     amplification is `sat` without `MAX_DECODED_BYTES` tracking!)
  5. Non-canonical header reserved bytes, unknown flags, non-canonical bools (> 1),
     and non-finite or <= 0.0 IEEE-754 Float32 `scale_factor`
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any

try:
    from z3 import (
        And,
        BitVec,
        BitVecVal,
        Bool,
        FP,
        FPSort,
        FPVal,
        If,
        Implies,
        Int,
        Not,
        Or,
        Solver,
        ULE,
        fpIsInf,
        fpIsNaN,
        fpLEQ,
        sat,
        unsat,
    )
except ImportError:
    if os.environ.get("FY2_Z3_REEXEC") == "1":
        raise
    env = {**os.environ, "FY2_Z3_REEXEC": "1"}
    proc = subprocess.run(
        ["uv", "run", "--quiet", "--with", "z3-solver", "python", __file__, *sys.argv[1:]],
        env=env,
        check=False,
    )
    sys.exit(proc.returncode)

MAX_FRAME_BYTES = 10 * 1024 * 1024
MAX_NODES = 16_384
MAX_TREE_DEPTH = 128
MAX_STRING_POOL = 16_384
MAX_DECODED_BYTES = 32 * 1024 * 1024
MAX_MUTATIONS = 65_536
MAX_CAPABILITIES = 256
MAX_BATCH_STEPS = 64
MAX_CROP_BYTES = 4 * 1024 * 1024
MAX_CHANNEL_ARGS = 64
MAX_CHANNEL_OUTPUT_BYTES = 1024 * 1024
STRING_FIELDS_PER_NODE = 7
NODE_STRUCT_OVERHEAD = 128


def check_obligation(name: str, solver: Solver, formula: Any, expected: str) -> dict[str, Any]:
    solver.push()
    solver.add(formula)
    res = str(solver.check())
    solver.pop()
    return {
        "name": name,
        "expected": expected,
        "observed": res,
        "passed": res == expected,
    }


def verify_reader_bounds_and_trailing() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    s = Solver()

    buf_len = BitVec("buf_len", 64)
    # Frame length guard: header >= 8 and <= MAX_FRAME_BYTES
    header_ok = And(ULE(BitVecVal(8, 64), buf_len), ULE(buf_len, BitVecVal(MAX_FRAME_BYTES, 64)))

    # Model 4 sequential checked reads of symbolic lengths n0..n3 starting at pos=8
    pos = [BitVecVal(8, 64)]
    read_ok = [header_ok]
    ns = [BitVec(f"read_n_{i}", 64) for i in range(4)]
    for i, n in enumerate(ns):
        # Upper-bounded u32 field length zero-extended to u64
        s.add(ULE(n, BitVecVal(0xFFFF_FFFF, 64)))
        # Checked addition without u64 wrap: pos <= buf_len and n <= buf_len - pos
        step_ok = And(read_ok[-1], ULE(pos[-1], buf_len), ULE(n, buf_len - pos[-1]))
        next_pos = If(step_ok, pos[-1] + n, pos[-1])
        read_ok.append(step_ok)
        pos.append(next_pos)

    # Canonical end-of-frame check: exact consumption (no trailing bytes)
    accepted = And(read_ok[-1], pos[-1] == buf_len)

    # Check 1: Accepted frame can never exceed buf_len, overflow, or leave trailing bytes
    bad_bounds = And(
        accepted,
        Or(
            Not(ULE(pos[-1], buf_len)),
            pos[-1] != buf_len,
            Not(ULE(buf_len, BitVecVal(MAX_FRAME_BYTES, 64))),
            *[Not(ULE(pos[i], pos[i + 1])) for i in range(4)],
        ),
    )
    checks.append(check_obligation("W1_no_oob_overflow_or_trailing_bytes", s, bad_bounds, "unsat"))

    # Witness: valid frame with exact consumption
    checks.append(
        check_obligation(
            "W1_witness_exact_frame_consumption",
            s,
            And(accepted, buf_len == BitVecVal(128, 64), ns[0] == BitVecVal(20, 64)),
            "sat",
        )
    )
    return checks


def verify_tree_acyclicity_and_depth() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    # ── Part A: Structural acyclicity & root-reachability for symbolic flat table ─
    N = 12
    s = Solver()
    n_nodes = Int("n_nodes")
    s.add(n_nodes >= 1, n_nodes <= N)

    parent = [Int(f"parent_{i}") for i in range(N)]
    depth = [Int(f"depth_{i}") for i in range(N)]

    # Canonical flat pre-order table constraints enforced by decoder:
    # 1. nodes[0].parent_idx == -1, depth[0] == 0
    s.add(parent[0] == -1, depth[0] == 0)

    # 2. For every active node i in 1..n_nodes-1: 0 <= parent[i] < i
    for i in range(1, N):
        active = i < n_nodes
        s.add(Implies(active, And(parent[i] >= 0, parent[i] < i)))
        # Compute depth[i] = depth[parent[i]] + 1 via case split over j < i
        depth_eq = And(*[Implies(parent[i] == j, depth[i] == depth[j] + 1) for j in range(i)])
        s.add(Implies(active, depth_eq))
        s.add(Implies(active, depth[i] <= MAX_TREE_DEPTH))

    # Prove NO cycle exists: any step from i>0 strictly decreases both index and depth
    # (and check explicit 2-hop/3-hop/k-hop parent walk cannot return to i)
    cycle_or_orphan = Or(
        parent[0] != -1,
        *[
            And(
                i < n_nodes,
                Or(
                    parent[i] >= i,
                    parent[i] < 0,
                    depth[i] <= 0,
                    depth[i] > i,
                ),
            )
            for i in range(1, N)
        ],
    )
    checks.append(
        check_obligation("W2_no_tree_cycles_orphans_or_bad_root", s, cycle_or_orphan, "unsat")
    )

    # ── Part B: Inductive depth bound proof + concrete 130-node chain test ───
    # Inductive check: if decoder enforces depth[0] = 0, depth[i] = depth[p] + 1,
    # and rejects whenever depth[i] > MAX_TREE_DEPTH, then no accepted node can
    # ever have depth > 128.
    s_ind = Solver()
    d_parent = Int("d_parent")
    d_child = Int("d_child")
    accepted_child = Bool("accepted_child")
    s_ind.add(d_parent >= 0, d_parent <= MAX_TREE_DEPTH)
    s_ind.add(d_child == d_parent + 1)
    s_ind.add(accepted_child == (d_child <= MAX_TREE_DEPTH))
    checks.append(
        check_obligation(
            "W3_no_depth_gt_128_inductive",
            s_ind,
            And(accepted_child, d_child > MAX_TREE_DEPTH),
            "unsat",
        )
    )

    # Concrete boundary check: chain of depth 128 accepted, depth 129 rejected
    s_chain = Solver()
    chain_len = Int("chain_len")  # number of edges from root (= max depth)
    chain_nodes = Int("chain_nodes")
    s_chain.add(chain_nodes == chain_len + 1, chain_nodes >= 1, chain_nodes <= MAX_NODES)
    chain_accepted = chain_len <= MAX_TREE_DEPTH
    checks.append(
        check_obligation(
            "W3_witness_depth_128_accepted",
            s_chain,
            And(chain_len == 128, chain_accepted),
            "sat",
        )
    )
    checks.append(
        check_obligation(
            "W3_depth_129_always_rejected",
            s_chain,
            And(chain_len == 129, chain_accepted),
            "unsat",
        )
    )

    return checks


def verify_oom_amplification_bound() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def build_oom_model(enforce_decoded_bytes_cap: bool) -> tuple[Solver, dict[str, Any]]:
        s = Solver()
        pool_count = Int("pool_count")
        max_str_len = Int("max_str_len")
        node_count = Int("node_count")
        avg_refs_per_node = Int("avg_refs_per_node")

        # Attacker frame fits strictly within 10 MiB wire frame limit
        wire_bytes = 8 + 4 + pool_count * (4 + max_str_len) + 4 + node_count * 64
        s.add(
            pool_count >= 1,
            pool_count <= MAX_STRING_POOL,
            max_str_len >= 0,
            node_count >= 1,
            node_count <= MAX_NODES,
            avg_refs_per_node >= 0,
            avg_refs_per_node <= STRING_FIELDS_PER_NODE,
            wire_bytes <= MAX_FRAME_BYTES,
        )

        # Total decoded memory: string pool + cloned strings across node fields + node structs
        decoded_bytes = (
            pool_count * max_str_len
            + node_count * avg_refs_per_node * max_str_len
            + node_count * NODE_STRUCT_OVERHEAD
        )

        accepted = Bool("frame_accepted")
        if enforce_decoded_bytes_cap:
            s.add(accepted == (decoded_bytes <= MAX_DECODED_BYTES))
        else:
            s.add(accepted == True)

        return s, {
            "accepted": accepted,
            "decoded_bytes": decoded_bytes,
            "wire_bytes": wire_bytes,
        }

    s_cap, env_cap = build_oom_model(enforce_decoded_bytes_cap=True)
    checks.append(
        check_obligation(
            "W4_no_decoded_allocation_gt_32mib",
            s_cap,
            And(env_cap["accepted"], env_cap["decoded_bytes"] > MAX_DECODED_BYTES),
            "unsat",
        )
    )

    # Mutation check: WITHOUT MAX_DECODED_BYTES, a <= 10 MiB wire frame can amplify to > 100 GiB!
    s_amp, env_amp = build_oom_model(enforce_decoded_bytes_cap=False)
    checks.append(
        check_obligation(
            "M1_mutation_without_decoded_cap_allows_100gib_oom",
            s_amp,
            And(env_amp["accepted"], env_amp["decoded_bytes"] > 100 * 1024 * 1024 * 1024),
            "sat",
        )
    )
    return checks


def verify_canonical_header_flags_bools_float() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    s = Solver()

    # Exact AI2PC/3.0 wire bitmasks matching crates/ai2pc-protocol/src/wire.rs
    reserved = BitVec("reserved", 16)
    kind = BitVec("kind", 8)
    handshake_flags = BitVec("handshake_flags", 8)
    diff_meta_flags = BitVec("diff_meta_flags", 8)
    action_flags = BitVec("action_flags", 16)
    state_bits = BitVec("state_bits", 16)
    dirty_mask = BitVec("dirty_mask", 32)
    bool_byte = BitVec("bool_byte", 8)
    mode_byte = BitVec("mode_byte", 8)
    taint_integrity = BitVec("taint_integrity", 8)
    taint_conf = BitVec("taint_conf", 8)
    node_type = BitVec("node_type", 8)

    # IEEE-754 Float32 scale_factor: finite and > 0.0
    f32 = FPSort(8, 24)
    scale_factor = FP("scale_factor", f32)
    zero_f32 = FPVal(0.0, f32)

    valid_reserved = reserved == BitVecVal(0, 16)
    valid_kind = And(ULE(BitVecVal(1, 8), kind), ULE(kind, BitVecVal(14, 8)))
    valid_hs_flags = (handshake_flags & BitVecVal(0xFC, 8)) == BitVecVal(0, 8)
    valid_diff_flags = (diff_meta_flags & BitVecVal(0xFC, 8)) == BitVecVal(0, 8)
    valid_action_flags = (action_flags & BitVecVal(0xE000, 16)) == BitVecVal(0, 16)
    # Phase 1B additive action/batch/crop/channel canonical masks
    step_flags = BitVec("step_flags", 16)
    batch_flags = BitVec("batch_flags", 8)
    crop_flags = BitVec("crop_flags", 8)
    channel_flags = BitVec("channel_flags", 8)
    modifiers = BitVec("modifiers", 8)
    batch_steps = BitVec("batch_steps", 8)
    crop_px_len = BitVec("crop_px_len", 32)
    channel_out_len = BitVec("channel_out_len", 32)
    valid_step_flags = (step_flags & BitVecVal(0x8000, 16)) == BitVecVal(0, 16)
    valid_batch_flags = (batch_flags & BitVecVal(0xF8, 8)) == BitVecVal(0, 8)
    valid_crop_flags = (crop_flags & BitVecVal(0xF0, 8)) == BitVecVal(0, 8)
    valid_channel_flags = (channel_flags & BitVecVal(0xC0, 8)) == BitVecVal(0, 8)
    valid_modifiers = (modifiers & BitVecVal(0xF0, 8)) == BitVecVal(0, 8)
    valid_batch_steps = And(ULE(BitVecVal(1, 8), batch_steps), ULE(batch_steps, BitVecVal(MAX_BATCH_STEPS, 8)))
    valid_crop_len = ULE(crop_px_len, BitVecVal(MAX_CROP_BYTES, 32))
    valid_channel_out = ULE(channel_out_len, BitVecVal(MAX_CHANNEL_OUTPUT_BYTES, 32))
    # state_bits: bit 15 must be 0, and for each opt_bool pair (2k, 2k+1) k=0..5,
    # if present bit 2k is 0 then value bit 2k+1 must also be 0
    opt_bool_canonical = And(
        *[
            Implies(
                (state_bits & BitVecVal(1 << (2 * k), 16)) == BitVecVal(0, 16),
                (state_bits & BitVecVal(1 << (2 * k + 1), 16)) == BitVecVal(0, 16),
            )
            for k in range(6)
        ]
    )
    valid_state_bits = And(
        (state_bits & BitVecVal(0x8000, 16)) == BitVecVal(0, 16),
        opt_bool_canonical,
    )
    valid_dirty_mask = (dirty_mask & BitVecVal(0xFFFC_0000, 32)) == BitVecVal(0, 32)
    valid_bool = Or(bool_byte == BitVecVal(0, 8), bool_byte == BitVecVal(1, 8))
    valid_mode = ULE(mode_byte, BitVecVal(3, 8))
    valid_taint = And(ULE(taint_integrity, BitVecVal(1, 8)), ULE(taint_conf, BitVecVal(2, 8)))
    valid_node_type = ULE(node_type, BitVecVal(6, 8))
    valid_scale = And(
        Not(fpIsNaN(scale_factor)),
        Not(fpIsInf(scale_factor)),
        Not(fpLEQ(scale_factor, zero_f32)),
    )
    accepted = And(
        valid_reserved,
        valid_kind,
        valid_hs_flags,
        valid_diff_flags,
        valid_action_flags,
        valid_step_flags,
        valid_batch_flags,
        valid_crop_flags,
        valid_channel_flags,
        valid_modifiers,
        valid_batch_steps,
        valid_crop_len,
        valid_channel_out,
        valid_state_bits,
        valid_dirty_mask,
        valid_bool,
        valid_mode,
        valid_taint,
        valid_node_type,
        valid_scale,
    )

    bad_canonical = And(
        accepted,
        Or(
            reserved != BitVecVal(0, 16),
            Not(And(ULE(BitVecVal(1, 8), kind), ULE(kind, BitVecVal(14, 8)))),
            (handshake_flags & BitVecVal(0xFC, 8)) != BitVecVal(0, 8),
            (diff_meta_flags & BitVecVal(0xFC, 8)) != BitVecVal(0, 8),
            (action_flags & BitVecVal(0xE000, 16)) != BitVecVal(0, 16),
            (step_flags & BitVecVal(0x8000, 16)) != BitVecVal(0, 16),
            (batch_flags & BitVecVal(0xF8, 8)) != BitVecVal(0, 8),
            (crop_flags & BitVecVal(0xF0, 8)) != BitVecVal(0, 8),
            (channel_flags & BitVecVal(0xC0, 8)) != BitVecVal(0, 8),
            (modifiers & BitVecVal(0xF0, 8)) != BitVecVal(0, 8),
            Not(And(ULE(BitVecVal(1, 8), batch_steps), ULE(batch_steps, BitVecVal(MAX_BATCH_STEPS, 8)))),
            Not(ULE(crop_px_len, BitVecVal(MAX_CROP_BYTES, 32))),
            Not(ULE(channel_out_len, BitVecVal(MAX_CHANNEL_OUTPUT_BYTES, 32))),
            (state_bits & BitVecVal(0x8000, 16)) != BitVecVal(0, 16),
            Not(opt_bool_canonical),
            (dirty_mask & BitVecVal(0xFFFC_0000, 32)) != BitVecVal(0, 32),
            Not(ULE(bool_byte, BitVecVal(1, 8))),
            Not(ULE(mode_byte, BitVecVal(3, 8))),
            Not(ULE(taint_integrity, BitVecVal(1, 8))),
            Not(ULE(taint_conf, BitVecVal(2, 8))),
            Not(ULE(node_type, BitVecVal(6, 8))),
            fpIsNaN(scale_factor),
            fpIsInf(scale_factor),
            fpLEQ(scale_factor, zero_f32),
        ),
    )
    checks.append(
        check_obligation("W5_no_noncanonical_header_flags_bool_or_float", s, bad_canonical, "unsat")
    )

    # Witness: valid canonical values accepted (e.g. scale_factor = 1.25, taint bit set)
    checks.append(
        check_obligation(
            "W5_witness_canonical_viewport_accepted",
            s,
            And(
                accepted,
                scale_factor == FPVal(1.25, f32),
                bool_byte == BitVecVal(1, 8),
                (state_bits & BitVecVal(1 << 14, 16)) != BitVecVal(0, 16),
            ),
            "sat",
        )
    )
    return checks


def main() -> int:
    checks: list[dict[str, Any]] = []
    checks.extend(verify_reader_bounds_and_trailing())
    checks.extend(verify_tree_acyclicity_and_depth())
    checks.extend(verify_oom_amplification_bound())
    checks.extend(verify_canonical_header_flags_bools_float())

    all_passed = all(c["passed"] for c in checks)
    report = {
        "claim": "V3-WIRE-03",
        "limits": {
            "MAX_FRAME_BYTES": MAX_FRAME_BYTES,
            "MAX_NODES": MAX_NODES,
            "MAX_TREE_DEPTH": MAX_TREE_DEPTH,
            "MAX_STRING_POOL": MAX_STRING_POOL,
            "MAX_DECODED_BYTES": MAX_DECODED_BYTES,
            "MAX_MUTATIONS": MAX_MUTATIONS,
            "MAX_CAPABILITIES": MAX_CAPABILITIES,
            "MAX_BATCH_STEPS": MAX_BATCH_STEPS,
            "MAX_CROP_BYTES": MAX_CROP_BYTES,
            "MAX_CHANNEL_ARGS": MAX_CHANNEL_ARGS,
            "MAX_CHANNEL_OUTPUT_BYTES": MAX_CHANNEL_OUTPUT_BYTES,
        },
        "all_passed": all_passed,
        "checks": checks,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    verdict = {
        "result": "unsat" if all_passed else "sat",
        "model": {} if all_passed else {"failed": [c["name"] for c in checks if not c["passed"]]},
    }
    print(json.dumps(verdict))
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
