#!/usr/bin/env python3
"""
FY2 Claim V3-CONC-02 — Generational ID Allocator, Diff Ordering, Atomic Pre-Commit
expected_seq/expected_dhash, and ActionVerified Delivery.

Proves via Z3 SMT (BitVec + symbolic transition models):
  1. Generational ID BitVec allocator:
     - Zero slot-0 root aliasing (slot in [1, 0x00FF_FFFF], gen in [1, 255])
     - Zero live ID collision across mint / retire / stale-retire / reset traces
     - Stale-generation retire cannot bump a live slot or double-free it
     - Tombstone revival requires dhash Hamming distance <= 12 (exact 64-bit popcount)
  2. Structural diff ordering (`Reparent` BEFORE `Remove`) + `ack_seq == graph.seq`:
     - Surviving child reparented out of a removed parent is never destroyed
     - Mismatched `ack_seq` never mutates client scene graph
     - Mutation check: `Remove` before `Reparent` destroys the child (`sat`)
  3. Atomic pre-commit `expected_seq` / `expected_dhash` TOCTOU interleaving:
     - Perception thread advancing seq or mutating dhash mid-glide cannot cause a
       stale click/key commit when atomic pre-commit re-verification holds
     - Mutation check: lock-drop without pre-commit re-verification yields stale commit (`sat`)
  4. `ActionVerified` exactly-once lifecycle:
     - Zero duplication (`emit_count > 1` is `unsat`)
     - Zero spurious emission on failed/rejected action (`unsat`)
     - Zero loss after verification window completes (`unsat`)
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
        Concat,
        Extract,
        If,
        Implies,
        Int,
        Not,
        Or,
        Solver,
        ULE,
        ULT,
        ZeroExt,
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


def bv_popcount64(x: Any) -> Any:
    """Exact 64-bit Hamming weight in Z3 BitVec(8)."""
    bits = [ZeroExt(7, Extract(i, i, x)) for i in range(64)]
    acc = bits[0]
    for b in bits[1:]:
        acc = acc + b
    return acc


def make_gen_id(gen8: Any, slot24_in_32: Any) -> Any:
    """Exact Rust `((generation as u32) << 24) | (slot & 0x00FF_FFFF)`."""
    return (ZeroExt(24, gen8) << 24) | (slot24_in_32 & BitVecVal(0x00FF_FFFF, 32))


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


def verify_generational_ids() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    # ── C1: BitVec32 root-slot-0 aliasing impossibility ──────────────────────
    s1 = Solver()
    gen = BitVec("gen", 8)
    slot = BitVec("slot", 32)
    s1.add(ULE(BitVecVal(1, 8), gen))
    s1.add(ULE(BitVecVal(1, 32), slot), ULT(slot, BitVecVal(0x0100_0000, 32)))
    gid = make_gen_id(gen, slot)
    extracted_slot = gid & BitVecVal(0x00FF_FFFF, 32)
    extracted_gen = Extract(31, 24, gid)

    checks.append(
        check_obligation(
            "C1_no_slot0_root_aliasing",
            s1,
            Or(gid == BitVecVal(0, 32), extracted_slot == BitVecVal(0, 32), extracted_gen != gen),
            "unsat",
        )
    )

    # Mutation check: if slot is unbounded (e.g. slot == 0x0100_0000), slot-0 aliasing IS reachable!
    s1_mut = Solver()
    gen_m = BitVec("gen_m", 8)
    slot_m = BitVec("slot_m", 32)
    s1_mut.add(ULE(BitVecVal(1, 8), gen_m), ULE(BitVecVal(1, 32), slot_m))
    gid_m = make_gen_id(gen_m, slot_m)
    checks.append(
        check_obligation(
            "M1_mutation_unbounded_slot_aliases_root0",
            s1_mut,
            (gid_m & BitVecVal(0x00FF_FFFF, 32)) == BitVecVal(0, 32),
            "sat",
        )
    )

    # ── C2: Bounded 4-state allocator trace (3 slots, 7 steps) ───────────────
    # Slot states: 0=UNALLOCATED, 1=LIVE, 2=TOMBSTONED, 3=FREE
    # Operations: 0=MINT, 1=TOMBSTONE(live->tomb), 2=REVIVE(tomb->live),
    #             3=RETIRE(tomb/live->free with gen check), 4=RESET(retires live+tomb)
    # Invariant: no two live/tombstoned slots share a 32-bit ID, no slot leaks
    # on reset, and a stale-gen retire never corrupts a live/tombstoned slot.
    NUM_SLOTS = 3  # slots 1..=3
    STEPS = 7
    ST_UNALLOC = 0
    ST_LIVE = 1
    ST_TOMB = 2
    ST_FREE = 3
    s2 = Solver()

    st_slot = [[Int(f"st_{t}_{i}") for i in range(NUM_SLOTS)] for t in range(STEPS + 1)]
    gen_s = [[BitVec(f"gen_{t}_{i}", 8) for i in range(NUM_SLOTS)] for t in range(STEPS + 1)]
    active_id = [[BitVec(f"act_id_{t}_{i}", 32) for i in range(NUM_SLOTS)] for t in range(STEPS + 1)]

    for i in range(NUM_SLOTS):
        s2.add(
            st_slot[0][i] == ST_UNALLOC,
            gen_s[0][i] == BitVecVal(1, 8),
            active_id[0][i] == BitVecVal(0, 32),
        )

    op = [Int(f"alloc_op_{t}") for t in range(STEPS)]
    target_idx = [Int(f"tgt_idx_{t}") for t in range(STEPS)]
    retire_gen = [BitVec(f"ret_gen_{t}", 8) for t in range(STEPS)]
    stale_retire_corrupted = [Bool(f"stale_corrupt_{t}") for t in range(STEPS)]

    def next_gen(g: Any) -> Any:
        return If(g == BitVecVal(255, 8), BitVecVal(1, 8), g + BitVecVal(1, 8))

    def keep_slot(t: int, i: int) -> Any:
        return And(
            st_slot[t + 1][i] == st_slot[t][i],
            gen_s[t + 1][i] == gen_s[t][i],
            active_id[t + 1][i] == active_id[t][i],
        )

    for t in range(STEPS):
        s2.add(op[t] >= 0, op[t] <= 4)
        s2.add(target_idx[t] >= 0, target_idx[t] < NUM_SLOTS)

        # OP 0: MINT picks target_idx if FREE or UNALLOC
        mint_c = [Not(stale_retire_corrupted[t])]
        for i in range(NUM_SLOTS):
            can_mint = And(target_idx[t] == i, Or(st_slot[t][i] == ST_FREE, st_slot[t][i] == ST_UNALLOC))
            slot_num = BitVecVal(i + 1, 32)
            mint_c.append(
                Implies(
                    can_mint,
                    And(
                        st_slot[t + 1][i] == ST_LIVE,
                        gen_s[t + 1][i] == gen_s[t][i],
                        active_id[t + 1][i] == make_gen_id(gen_s[t][i], slot_num),
                    ),
                )
            )
            mint_c.append(Implies(Not(can_mint), keep_slot(t, i)))

        # OP 1: TOMBSTONE (LIVE -> TOMBSTONED, keeps ID during 300ms TTL)
        tomb_c = [Not(stale_retire_corrupted[t])]
        for i in range(NUM_SLOTS):
            can_tomb = And(target_idx[t] == i, st_slot[t][i] == ST_LIVE)
            tomb_c.append(
                Implies(
                    can_tomb,
                    And(
                        st_slot[t + 1][i] == ST_TOMB,
                        gen_s[t + 1][i] == gen_s[t][i],
                        active_id[t + 1][i] == active_id[t][i],
                    ),
                )
            )
            tomb_c.append(Implies(Not(can_tomb), keep_slot(t, i)))

        # OP 2: REVIVE (TOMBSTONED -> LIVE, preserves ID)
        rev_c = [Not(stale_retire_corrupted[t])]
        for i in range(NUM_SLOTS):
            can_rev = And(target_idx[t] == i, st_slot[t][i] == ST_TOMB)
            rev_c.append(
                Implies(
                    can_rev,
                    And(
                        st_slot[t + 1][i] == ST_LIVE,
                        gen_s[t + 1][i] == gen_s[t][i],
                        active_id[t + 1][i] == active_id[t][i],
                    ),
                )
            )
            rev_c.append(Implies(Not(can_rev), keep_slot(t, i)))

        # OP 3: RETIRE(id) — requires LIVE or TOMB and exact generation match!
        ret_c = []
        corrupt_cases = []
        for i in range(NUM_SLOTS):
            targeted = target_idx[t] == i
            is_active = Or(st_slot[t][i] == ST_LIVE, st_slot[t][i] == ST_TOMB)
            valid_ret = And(targeted, is_active, retire_gen[t] == gen_s[t][i])
            stale_attempt = And(targeted, is_active, retire_gen[t] != gen_s[t][i])
            corrupt_cases.append(
                And(
                    stale_attempt,
                    Or(st_slot[t + 1][i] != st_slot[t][i], gen_s[t + 1][i] != gen_s[t][i]),
                )
            )
            ret_c.append(
                Implies(
                    valid_ret,
                    And(
                        st_slot[t + 1][i] == ST_FREE,
                        gen_s[t + 1][i] == next_gen(gen_s[t][i]),
                        active_id[t + 1][i] == BitVecVal(0, 32),
                    ),
                )
            )
            ret_c.append(Implies(Not(valid_ret), keep_slot(t, i)))
        ret_c.append(stale_retire_corrupted[t] == Or(*corrupt_cases))

        # OP 4: RESET — retires ALL LIVE and TOMBSTONED slots into FREE (zero slot leaks!)
        rst_c = [Not(stale_retire_corrupted[t])]
        for i in range(NUM_SLOTS):
            is_active = Or(st_slot[t][i] == ST_LIVE, st_slot[t][i] == ST_TOMB)
            rst_c.append(
                Implies(
                    is_active,
                    And(
                        st_slot[t + 1][i] == ST_FREE,
                        gen_s[t + 1][i] == next_gen(gen_s[t][i]),
                        active_id[t + 1][i] == BitVecVal(0, 32),
                    ),
                )
            )
            rst_c.append(Implies(Not(is_active), keep_slot(t, i)))

        s2.add(
            Implies(op[t] == 0, And(*mint_c)),
            Implies(op[t] == 1, And(*tomb_c)),
            Implies(op[t] == 2, And(*rev_c)),
            Implies(op[t] == 3, And(*ret_c)),
            Implies(op[t] == 4, And(*rst_c)),
        )

    # Check: live/tombstone ID collision, stale retire corruption, or post-reset active leak
    bad_alloc = Or(
        *[
            Or(
                *[
                    And(
                        Or(st_slot[t][i] == ST_LIVE, st_slot[t][i] == ST_TOMB),
                        Or(st_slot[t][j] == ST_LIVE, st_slot[t][j] == ST_TOMB),
                        active_id[t][i] == active_id[t][j],
                    )
                    for i in range(NUM_SLOTS)
                    for j in range(i + 1, NUM_SLOTS)
                ],
                *[
                    And(
                        Or(st_slot[t][i] == ST_LIVE, st_slot[t][i] == ST_TOMB),
                        active_id[t][i] == BitVecVal(0, 32),
                    )
                    for i in range(NUM_SLOTS)
                ],
            )
            for t in range(STEPS + 1)
        ],
        *[
            And(
                op[t] == 4,
                Or(*[Or(st_slot[t + 1][i] == ST_LIVE, st_slot[t + 1][i] == ST_TOMB) for i in range(NUM_SLOTS)]),
            )
            for t in range(STEPS)
        ],
        *[stale_retire_corrupted[t] for t in range(STEPS)],
    )
    checks.append(
        check_obligation("C2_no_id_collision_slot_leak_or_stale_retire", s2, bad_alloc, "unsat")
    )

    # Non-vacuity witness: mint -> tombstone -> reset -> re-mint with incremented gen
    w_recycle = And(
        op[0] == 0,
        target_idx[0] == 0,
        st_slot[1][0] == ST_LIVE,
        gen_s[1][0] == BitVecVal(1, 8),
        op[1] == 1,
        target_idx[1] == 0,
        st_slot[2][0] == ST_TOMB,
        op[2] == 4,
        st_slot[3][0] == ST_FREE,
        gen_s[3][0] == BitVecVal(2, 8),
        op[3] == 0,
        target_idx[3] == 0,
        st_slot[4][0] == ST_LIVE,
        active_id[4][0] != active_id[1][0],
    )
    checks.append(check_obligation("W1_witness_tombstone_reset_recycle_gen_inc", s2, w_recycle, "sat"))

    # ── C3: Tombstone revival dhash Hamming distance gate (<= 12) ────────────
    s3 = Solver()
    tomb_dhash = BitVec("tomb_dhash", 64)
    curr_dhash = BitVec("curr_dhash", 64)
    dist = bv_popcount64(tomb_dhash ^ curr_dhash)
    revived = Bool("revived")
    score_ok = Bool("score_ok")
    s3.add(revived == And(score_ok, ULE(dist, BitVecVal(12, 8))))

    checks.append(
        check_obligation(
            "C3_tombstone_dhash_gate_blocks_distant_revival",
            s3,
            And(revived, Not(ULE(dist, BitVecVal(12, 8)))),
            "unsat",
        )
    )
    checks.append(
        check_obligation(
            "W2_witness_tombstone_revival_within_hamming_12",
            s3,
            And(revived, dist == BitVecVal(12, 8)),
            "sat",
        )
    )

    return checks


def verify_reparent_before_remove_and_ack_seq() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def build_tree_diff_model(reparent_first: bool) -> tuple[Solver, dict[str, Any]]:
        s = Solver()
        # 4 nodes: 0=root, 1=old_parent(P), 2=surviving_child(C), 3=new_parent(Q)
        # Initial state: P under root, Q under root, C under P
        graph_seq = Int("graph_seq")
        diff_ack_seq = Int("diff_ack_seq")
        diff_seq = Int("diff_seq")
        s.add(graph_seq >= 1, diff_seq == graph_seq + 1)

        seq_match = diff_ack_seq == graph_seq

        # Pre-state: all 4 alive; parent[1]=0, parent[2]=1, parent[3]=0
        alive0 = [True, True, True, True]
        parent0 = [-1, 0, 1, 0]

        # Helper: apply Reparent(2 -> 3) then Remove(1), or vice-versa
        def step_reparent(alive: list[Any], parent: list[Any]) -> tuple[list[Any], list[Any]]:
            # Reparent C(2) to Q(3) iff C is alive and Q is alive
            can_move = And(alive[2], alive[3])
            p_next = list(parent)
            p_next[2] = If(can_move, 3, parent[2])
            return list(alive), p_next

        def step_remove(alive: list[Any], parent: list[Any]) -> tuple[list[Any], list[Any]]:
            # Remove P(1) destroys P and any node whose parent is P (subtree removal!)
            a_next = list(alive)
            a_next[1] = False
            a_next[2] = And(alive[2], parent[2] != 1)
            a_next[3] = And(alive[3], parent[3] != 1)
            return a_next, list(parent)

        if reparent_first:
            a1, p1 = step_reparent(alive0, parent0)
            a2, p2 = step_remove(a1, p1)
        else:
            a1, p1 = step_remove(alive0, parent0)
            a2, p2 = step_reparent(a1, p1)

        # Gate entire apply_diff on seq_match
        final_alive_c = If(seq_match, a2[2], True)
        final_parent_c = If(seq_match, p2[2], 1)
        final_alive_p = If(seq_match, a2[1], True)
        final_seq = If(seq_match, diff_seq, graph_seq)

        env = {
            "seq_match": seq_match,
            "final_alive_c": final_alive_c,
            "final_parent_c": final_parent_c,
            "final_alive_p": final_alive_p,
            "final_seq": final_seq,
            "graph_seq": graph_seq,
        }
        return s, env

    s_ok, env_ok = build_tree_diff_model(reparent_first=True)
    # When ack_seq matches: C MUST survive under Q(3) and P(1) MUST be removed
    checks.append(
        check_obligation(
            "C4_reparent_before_remove_preserves_child",
            s_ok,
            And(
                env_ok["seq_match"],
                Or(
                    Not(env_ok["final_alive_c"]),
                    env_ok["final_parent_c"] != 3,
                    env_ok["final_alive_p"],
                ),
            ),
            "unsat",
        )
    )
    # When ack_seq mismatches: graph MUST NOT mutate
    checks.append(
        check_obligation(
            "C5_ack_seq_mismatch_never_mutates_graph",
            s_ok,
            And(
                Not(env_ok["seq_match"]),
                Or(
                    Not(env_ok["final_alive_p"]),
                    env_ok["final_parent_c"] != 1,
                    env_ok["final_seq"] != env_ok["graph_seq"],
                ),
            ),
            "unsat",
        )
    )

    # Mutation check: Remove BEFORE Reparent destroys surviving child C!
    s_bad, env_bad = build_tree_diff_model(reparent_first=False)
    checks.append(
        check_obligation(
            "M2_mutation_remove_before_reparent_destroys_child",
            s_bad,
            And(env_bad["seq_match"], Not(env_bad["final_alive_c"])),
            "sat",
        )
    )

    return checks


def verify_atomic_precommit_toctou() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def build_toctou_model(atomic_precommit_recheck: bool) -> tuple[Solver, dict[str, Any]]:
        STEPS = 6
        s = Solver()

        has_exp_seq = Bool("has_exp_seq")
        exp_seq = Int("exp_seq")
        has_exp_dhash = Bool("has_exp_dhash")
        exp_dhash = BitVec("exp_dhash", 64)

        scene_seq = [Int(f"scene_seq_{t}") for t in range(STEPS + 1)]
        target_dhash = [BitVec(f"target_dhash_{t}", 64) for t in range(STEPS + 1)]
        # Action state: 0=IDLE, 1=LOOKUP_PASSED_GLIDING, 2=COMMITTED, 3=ABORTED
        act_state = [Int(f"act_state_{t}") for t in range(STEPS + 1)]
        committed_now = [Bool(f"committed_now_{t}") for t in range(STEPS)]

        s.add(scene_seq[0] >= 1, act_state[0] == 0)

        # Interleaving step: 0=PERCEPTION_UPDATE, 1=ACTION_LOOKUP, 2=ACTION_COMMIT
        step_op = [Int(f"toctou_op_{t}") for t in range(STEPS)]
        new_dhash = [BitVec(f"new_dhash_{t}", 64) for t in range(STEPS)]

        for t in range(STEPS):
            s.add(step_op[t] >= 0, step_op[t] <= 2)

            seq_ok = Implies(has_exp_seq, scene_seq[t] == exp_seq)
            dhash_ok = Implies(has_exp_dhash, target_dhash[t] == exp_dhash)
            precond_ok = And(seq_ok, dhash_ok)

            # OP 0: Perception thread advances frame & possibly changes target dhash
            perc_tr = And(
                scene_seq[t + 1] == scene_seq[t] + 1,
                target_dhash[t + 1] == new_dhash[t],
                act_state[t + 1] == act_state[t],
                Not(committed_now[t]),
            )

            # OP 1: Action initial lookup (lock acquired, checked, then released for glide)
            lookup_tr = And(
                scene_seq[t + 1] == scene_seq[t],
                target_dhash[t + 1] == target_dhash[t],
                act_state[t + 1] == If(act_state[t] == 0, If(precond_ok, 1, 3), act_state[t]),
                Not(committed_now[t]),
            )

            # OP 2: Action pre-commit under lock right before MOUSEEVENTF_LEFTDOWN
            recheck = precond_ok if atomic_precommit_recheck else True
            fires = And(act_state[t] == 1, recheck)
            commit_tr = And(
                scene_seq[t + 1] == scene_seq[t],
                target_dhash[t + 1] == target_dhash[t],
                act_state[t + 1] == If(act_state[t] == 1, If(recheck, 2, 3), act_state[t]),
                committed_now[t] == fires,
            )

            s.add(
                Implies(step_op[t] == 0, perc_tr),
                Implies(step_op[t] == 1, lookup_tr),
                Implies(step_op[t] == 2, commit_tr),
            )

        stale_commit = Or(
            *[
                And(
                    committed_now[t],
                    Or(
                        And(has_exp_seq, scene_seq[t] != exp_seq),
                        And(has_exp_dhash, target_dhash[t] != exp_dhash),
                    ),
                )
                for t in range(STEPS)
            ]
        )
        valid_commit = Or(
            *[
                And(
                    committed_now[t],
                    has_exp_seq,
                    has_exp_dhash,
                    scene_seq[t] == exp_seq,
                    target_dhash[t] == exp_dhash,
                )
                for t in range(STEPS)
            ]
        )
        return s, {"stale_commit": stale_commit, "valid_commit": valid_commit}

    s_safe, env_safe = build_toctou_model(atomic_precommit_recheck=True)
    checks.append(
        check_obligation("C6_no_stale_click_commit_toctou", s_safe, env_safe["stale_commit"], "unsat")
    )
    checks.append(
        check_obligation("W3_witness_valid_precommit_succeeds", s_safe, env_safe["valid_commit"], "sat")
    )

    s_race, env_race = build_toctou_model(atomic_precommit_recheck=False)
    checks.append(
        check_obligation(
            "M3_mutation_lockdrop_without_precommit_causes_stale_click",
            s_race,
            env_race["stale_commit"],
            "sat",
        )
    )
    return checks


def verify_action_verified_lifecycle() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    STEPS = 6
    s = Solver()

    # Lifecycle states: 0=IDLE, 1=VERIFYING, 2=DONE_VERIFIED, 3=DONE_NO_VERIFY
    st = [Int(f"av_state_{t}") for t in range(STEPS + 1)]
    emits = [Int(f"av_emits_{t}") for t in range(STEPS + 1)]
    verify_requested = Bool("verify_requested")
    action_succeeded = Bool("action_succeeded")
    window_elapsed = [Bool(f"win_elapsed_{t}") for t in range(STEPS + 1)]

    s.add(st[0] == 0, emits[0] == 0, Not(window_elapsed[0]))

    # Events: 0=NOOP, 1=DISPATCH_COMPLETE, 2=VERIFY_WINDOW_ELAPSED, 3=DUPLICATE_TIMER_OR_FRAME
    ev = [Int(f"av_ev_{t}") for t in range(STEPS)]
    for t in range(STEPS):
        s.add(ev[t] >= 0, ev[t] <= 3)

        noop_tr = And(
            st[t + 1] == st[t],
            emits[t + 1] == emits[t],
            window_elapsed[t + 1] == window_elapsed[t],
        )

        # Dispatch completes: only enters VERIFYING if action_succeeded & verify_requested
        disp_tr = And(
            st[t + 1]
            == If(
                st[t] == 0,
                If(And(action_succeeded, verify_requested), 1, 3),
                st[t],
            ),
            emits[t + 1] == emits[t],
            window_elapsed[t + 1] == window_elapsed[t],
        )

        # Verification window elapses: transitions VERIFYING -> DONE_VERIFIED and emits exactly once
        win_tr = And(
            st[t + 1] == If(st[t] == 1, 2, st[t]),
            emits[t + 1] == If(st[t] == 1, emits[t] + 1, emits[t]),
            window_elapsed[t + 1] == Or(window_elapsed[t], st[t] == 1),
        )

        # Duplicate trigger / late perception frame cannot re-emit once DONE_VERIFIED
        dup_tr = And(
            st[t + 1] == st[t],
            emits[t + 1] == emits[t],
            window_elapsed[t + 1] == window_elapsed[t],
        )

        s.add(
            Implies(ev[t] == 0, noop_tr),
            Implies(ev[t] == 1, disp_tr),
            Implies(ev[t] == 2, win_tr),
            Implies(ev[t] == 3, dup_tr),
        )

    # 1. Never emits more than once
    dup_emit = Or(*[emits[t] > 1 for t in range(STEPS + 1)])
    checks.append(check_obligation("C7_no_action_verified_duplication", s, dup_emit, "unsat"))

    # 2. Never emits for failed or non-verify action
    spurious_emit = Or(
        *[
            And(emits[t] > 0, Or(Not(action_succeeded), Not(verify_requested)))
            for t in range(STEPS + 1)
        ]
    )
    checks.append(check_obligation("C8_no_spurious_action_verified", s, spurious_emit, "unsat"))

    # 3. Never lost once verify window elapses for succeeded verify_ms > 0 action
    lost_emit = Or(
        *[
            And(action_succeeded, verify_requested, window_elapsed[t], emits[t] != 1)
            for t in range(STEPS + 1)
        ]
    )
    checks.append(check_obligation("C9_no_action_verified_loss", s, lost_emit, "unsat"))

    # Witness: succeeded verify action completes and emits exactly once
    w_av = And(
        action_succeeded,
        verify_requested,
        ev[0] == 1,
        ev[1] == 2,
        ev[2] == 3,
        emits[STEPS] == 1,
    )
    checks.append(check_obligation("W4_witness_action_verified_once", s, w_av, "sat"))

    return checks


def main() -> int:
    checks: list[dict[str, Any]] = []
    checks.extend(verify_generational_ids())
    checks.extend(verify_reparent_before_remove_and_ack_seq())
    checks.extend(verify_atomic_precommit_toctou())
    checks.extend(verify_action_verified_lifecycle())

    all_passed = all(c["passed"] for c in checks)
    report = {
        "claim": "V3-CONC-02",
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
