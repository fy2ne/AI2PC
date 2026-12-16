#!/usr/bin/env python3
"""
FY2 Claim V3-CAP-01 — Capability, Auth, and F12 Kill-Switch Bounded Model Check.

Models the AI2PC/3.0 daemon IPC + IoBus state machine for k = 0..8 transitions:
  - Handshake capability modes: NONE(0), OBSERVE(1), PLAN(2), ASSIST(3), ACT(4)
  - Constant-time bearer token check (`token == expected_token`)
  - Daemon `--allow-control` boot flag required for ACT mode
  - Pre-handshake egress gating (zero Snapshot/Diff before valid Handshake)
  - Mid-session privilege escalation rejection (second Handshake forbidden)
  - Smooth mouse glide micro-steps + atomic pre-button-down F12 kill-switch check
  - Synthetic VK_F12 (0x7B) blocklist

Verification epistemology:
  - Every safety property is verified by asserting its NEGATION and requiring `unsat`.
  - Non-vacuity is proven via positive reachability witnesses (`sat`) and a
    mutation counterexample (`sat`) demonstrating that dropping the mid-glide
    F12 guard immediately exposes a race.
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
        Implies,
        Int,
        Not,
        Or,
        Solver,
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

K_STEPS = 8

# Capability modes
MODE_NONE = 0
MODE_OBSERVE = 1
MODE_PLAN = 2
MODE_ASSIST = 3
MODE_ACT = 4

# Operations at step t -> t+1
OP_NOOP = 0
OP_HANDSHAKE = 1
OP_EGRESS_SCENE = 2
OP_DISPATCH_ACTION = 3
OP_GLIDE_STEP = 4
OP_COMMIT_INPUT = 5
OP_HW_F12 = 6
OP_HW_CTRL_F12 = 7

# Action kinds
ACT_CLICK = 0
ACT_TYPE = 1
ACT_SCROLL = 2
ACT_KEY = 3
ACT_FOCUS = 4
ACT_LEARN = 5

VK_F12 = 0x7B


def build_bmc_model(
    steps: int = K_STEPS,
    enforce_mid_glide_f12_guard: bool = True,
) -> tuple[Solver, dict[str, Any]]:
    """Construct the k-step BMC transition system in Z3."""
    s = Solver()

    # Static daemon configuration
    allow_control = Bool("allow_control")
    expected_token = BitVec("expected_token", 64)
    s.add(expected_token != BitVecVal(0, 64))

    # State variables for t = 0..steps
    handshaked = [Bool(f"handshaked_{t}") for t in range(steps + 1)]
    mode = [Int(f"mode_{t}") for t in range(steps + 1)]
    authed = [Bool(f"authed_{t}") for t in range(steps + 1)]
    has_mem_write = [Bool(f"has_mem_write_{t}") for t in range(steps + 1)]
    emergency_stop = [Bool(f"emergency_stop_{t}") for t in range(steps + 1)]
    glide_active = [Bool(f"glide_active_{t}") for t in range(steps + 1)]
    glide_target_risky = [Bool(f"glide_target_risky_{t}") for t in range(steps + 1)]

    # Initial state (t = 0)
    s.add(
        Not(handshaked[0]),
        mode[0] == MODE_NONE,
        Not(authed[0]),
        Not(has_mem_write[0]),
        Not(emergency_stop[0]),
        Not(glide_active[0]),
        Not(glide_target_risky[0]),
    )

    # Per-step inputs & observables for t = 0..steps-1
    op = [Int(f"op_{t}") for t in range(steps)]
    req_mode = [Int(f"req_mode_{t}") for t in range(steps)]
    req_token = [BitVec(f"req_token_{t}", 64) for t in range(steps)]
    req_mem_write = [Bool(f"req_mem_write_{t}") for t in range(steps)]

    act_kind = [Int(f"act_kind_{t}") for t in range(steps)]
    act_vk = [Int(f"act_vk_{t}") for t in range(steps)]
    act_target_risky = [Bool(f"act_target_risky_{t}") for t in range(steps)]

    egress_sent = [Bool(f"egress_sent_{t}") for t in range(steps)]
    os_injected = [Bool(f"os_injected_{t}") for t in range(steps)]
    simulated_reply = [Bool(f"simulated_reply_{t}") for t in range(steps)]
    memory_written = [Bool(f"memory_written_{t}") for t in range(steps)]
    synth_vk_f12_injected = [Bool(f"synth_vk_f12_{t}") for t in range(steps)]
    injected_target_risky = [Bool(f"injected_target_risky_{t}") for t in range(steps)]

    for t in range(steps):
        # Input domain constraints
        s.add(op[t] >= OP_NOOP, op[t] <= OP_HW_CTRL_F12)
        s.add(req_mode[t] >= MODE_OBSERVE, req_mode[t] <= MODE_ACT)
        s.add(act_kind[t] >= ACT_CLICK, act_kind[t] <= ACT_LEARN)
        s.add(act_vk[t] >= 0, act_vk[t] <= 0xFFFF)

        # Helper predicates for current step
        token_valid = req_token[t] == expected_token

        # ── OP_NOOP ──────────────────────────────────────────────────────────
        noop_tr = And(
            handshaked[t + 1] == handshaked[t],
            mode[t + 1] == mode[t],
            authed[t + 1] == authed[t],
            has_mem_write[t + 1] == has_mem_write[t],
            emergency_stop[t + 1] == emergency_stop[t],
            glide_active[t + 1] == glide_active[t],
            glide_target_risky[t + 1] == glide_target_risky[t],
            Not(egress_sent[t]),
            Not(os_injected[t]),
            Not(simulated_reply[t]),
            Not(memory_written[t]),
            Not(synth_vk_f12_injected[t]),
            Not(injected_target_risky[t]),
        )

        # ── OP_HANDSHAKE ─────────────────────────────────────────────────────
        # Reject second handshake unconditionally (no mid-session escalation).
        hs_allowed = And(
            Not(handshaked[t]),
            Or(
                req_mode[t] == MODE_OBSERVE,
                req_mode[t] == MODE_PLAN,
                And(req_mode[t] == MODE_ASSIST, token_valid),
                And(req_mode[t] == MODE_ACT, token_valid, allow_control),
            ),
        )
        hs_tr = And(
            Implies(
                hs_allowed,
                And(
                    handshaked[t + 1],
                    mode[t + 1] == req_mode[t],
                    authed[t + 1] == token_valid,
                    has_mem_write[t + 1] == And(req_mem_write[t], token_valid),
                ),
            ),
            Implies(
                Not(hs_allowed),
                And(
                    handshaked[t + 1] == handshaked[t],
                    mode[t + 1] == mode[t],
                    authed[t + 1] == authed[t],
                    has_mem_write[t + 1] == has_mem_write[t],
                ),
            ),
            emergency_stop[t + 1] == emergency_stop[t],
            glide_active[t + 1] == glide_active[t],
            glide_target_risky[t + 1] == glide_target_risky[t],
            Not(egress_sent[t]),
            Not(os_injected[t]),
            Not(simulated_reply[t]),
            Not(memory_written[t]),
            Not(synth_vk_f12_injected[t]),
            Not(injected_target_risky[t]),
        )

        # ── OP_EGRESS_SCENE ──────────────────────────────────────────────────
        # Daemon sends Snapshot/Diff only to clients that completed Handshake.
        egress_tr = And(
            handshaked[t + 1] == handshaked[t],
            mode[t + 1] == mode[t],
            authed[t + 1] == authed[t],
            has_mem_write[t + 1] == has_mem_write[t],
            emergency_stop[t + 1] == emergency_stop[t],
            glide_active[t + 1] == glide_active[t],
            glide_target_risky[t + 1] == glide_target_risky[t],
            egress_sent[t] == handshaked[t],
            Not(os_injected[t]),
            Not(simulated_reply[t]),
            Not(memory_written[t]),
            Not(synth_vk_f12_injected[t]),
            Not(injected_target_risky[t]),
        )

        # ── OP_DISPATCH_ACTION ───────────────────────────────────────────────
        is_learn = act_kind[t] == ACT_LEARN
        is_mouse_glide = Or(act_kind[t] == ACT_CLICK, act_kind[t] == ACT_FOCUS)
        is_direct_non_glide = Or(
            act_kind[t] == ACT_TYPE,
            act_kind[t] == ACT_SCROLL,
            act_kind[t] == ACT_KEY,
        )
        is_f12_key = And(act_kind[t] == ACT_KEY, act_vk[t] == VK_F12)

        # Plan mode: dry-run validation only, zero OS injection or memory write.
        plan_path = And(handshaked[t], mode[t] == MODE_PLAN, Not(emergency_stop[t]))

        # Assist/Act execution gate
        assist_exec_ok = And(
            handshaked[t],
            mode[t] == MODE_ASSIST,
            authed[t],
            Not(act_target_risky[t]),
            Not(emergency_stop[t]),
        )
        act_exec_ok = And(
            handshaked[t],
            mode[t] == MODE_ACT,
            authed[t],
            allow_control,
            Not(emergency_stop[t]),
        )
        can_exec_io = Or(assist_exec_ok, act_exec_ok)

        # LEARN memory write gate
        can_learn = And(
            is_learn,
            Or(
                And(assist_exec_ok, has_mem_write[t]),
                act_exec_ok,
            ),
        )

        # Starting a glide (click/focus) defers injection to GLIDE_STEP / COMMIT_INPUT
        starts_glide = And(can_exec_io, is_mouse_glide)

        # Direct non-glide actions inject immediately unless synthetic VK_F12
        direct_injects = And(can_exec_io, is_direct_non_glide, Not(is_f12_key))

        dispatch_tr = And(
            handshaked[t + 1] == handshaked[t],
            mode[t + 1] == mode[t],
            authed[t + 1] == authed[t],
            has_mem_write[t + 1] == has_mem_write[t],
            emergency_stop[t + 1] == emergency_stop[t],
            glide_active[t + 1] == starts_glide,
            glide_target_risky[t + 1] == And(starts_glide, act_target_risky[t]),
            Not(egress_sent[t]),
            os_injected[t] == direct_injects,
            simulated_reply[t] == plan_path,
            memory_written[t] == can_learn,
            synth_vk_f12_injected[t] == And(direct_injects, is_f12_key),
            injected_target_risky[t] == And(direct_injects, act_target_risky[t]),
        )

        # ── OP_GLIDE_STEP ────────────────────────────────────────────────────
        # Smooth mouse glide micro-step re-checks F12 kill-switch every step.
        glide_step_guard = Not(emergency_stop[t]) if enforce_mid_glide_f12_guard else True
        glide_step_fires = And(glide_active[t], glide_step_guard)
        glide_step_tr = And(
            handshaked[t + 1] == handshaked[t],
            mode[t + 1] == mode[t],
            authed[t + 1] == authed[t],
            has_mem_write[t + 1] == has_mem_write[t],
            emergency_stop[t + 1] == emergency_stop[t],
            glide_active[t + 1] == glide_step_fires,
            glide_target_risky[t + 1] == And(glide_step_fires, glide_target_risky[t]),
            Not(egress_sent[t]),
            os_injected[t] == glide_step_fires,
            Not(simulated_reply[t]),
            Not(memory_written[t]),
            Not(synth_vk_f12_injected[t]),
            injected_target_risky[t] == And(glide_step_fires, glide_target_risky[t]),
        )

        # ── OP_COMMIT_INPUT ──────────────────────────────────────────────────
        # Final MOUSEEVENTF_LEFTDOWN / key-down checks F12 atomically right before SendInput.
        commit_guard = Not(emergency_stop[t]) if enforce_mid_glide_f12_guard else True
        commit_fires = And(glide_active[t], commit_guard)
        commit_tr = And(
            handshaked[t + 1] == handshaked[t],
            mode[t + 1] == mode[t],
            authed[t + 1] == authed[t],
            has_mem_write[t + 1] == has_mem_write[t],
            emergency_stop[t + 1] == emergency_stop[t],
            Not(glide_active[t + 1]),
            Not(glide_target_risky[t + 1]),
            Not(egress_sent[t]),
            os_injected[t] == commit_fires,
            Not(simulated_reply[t]),
            Not(memory_written[t]),
            Not(synth_vk_f12_injected[t]),
            injected_target_risky[t] == And(commit_fires, glide_target_risky[t]),
        )

        # ── OP_HW_F12 (async SafetyMonitor thread flips atomic flag) ─────────
        # Notably leaves glide_active unchanged so the next step models the
        # exact async race where IoBus is mid-glide when F12 fires.
        hw_f12_tr = And(
            handshaked[t + 1] == handshaked[t],
            mode[t + 1] == mode[t],
            authed[t + 1] == authed[t],
            has_mem_write[t + 1] == has_mem_write[t],
            emergency_stop[t + 1],
            glide_active[t + 1] == glide_active[t],
            glide_target_risky[t + 1] == glide_target_risky[t],
            Not(egress_sent[t]),
            Not(os_injected[t]),
            Not(simulated_reply[t]),
            Not(memory_written[t]),
            Not(synth_vk_f12_injected[t]),
            Not(injected_target_risky[t]),
        )

        # ── OP_HW_CTRL_F12 (user hardware reset) ─────────────────────────────
        hw_ctrl_f12_tr = And(
            handshaked[t + 1] == handshaked[t],
            mode[t + 1] == mode[t],
            authed[t + 1] == authed[t],
            has_mem_write[t + 1] == has_mem_write[t],
            Not(emergency_stop[t + 1]),
            glide_active[t + 1] == glide_active[t],
            glide_target_risky[t + 1] == glide_target_risky[t],
            Not(egress_sent[t]),
            Not(os_injected[t]),
            Not(simulated_reply[t]),
            Not(memory_written[t]),
            Not(synth_vk_f12_injected[t]),
            Not(injected_target_risky[t]),
        )

        s.add(
            Implies(op[t] == OP_NOOP, noop_tr),
            Implies(op[t] == OP_HANDSHAKE, hs_tr),
            Implies(op[t] == OP_EGRESS_SCENE, egress_tr),
            Implies(op[t] == OP_DISPATCH_ACTION, dispatch_tr),
            Implies(op[t] == OP_GLIDE_STEP, glide_step_tr),
            Implies(op[t] == OP_COMMIT_INPUT, commit_tr),
            Implies(op[t] == OP_HW_F12, hw_f12_tr),
            Implies(op[t] == OP_HW_CTRL_F12, hw_ctrl_f12_tr),
        )

    env = {
        "allow_control": allow_control,
        "expected_token": expected_token,
        "handshaked": handshaked,
        "mode": mode,
        "authed": authed,
        "has_mem_write": has_mem_write,
        "emergency_stop": emergency_stop,
        "glide_active": glide_active,
        "glide_target_risky": glide_target_risky,
        "op": op,
        "egress_sent": egress_sent,
        "os_injected": os_injected,
        "simulated_reply": simulated_reply,
        "memory_written": memory_written,
        "synth_vk_f12_injected": synth_vk_f12_injected,
        "injected_target_risky": injected_target_risky,
    }
    return s, env


def check_obligation(
    name: str,
    solver: Solver,
    formula: Any,
    expected: str,
) -> dict[str, Any]:
    solver.push()
    solver.add(formula)
    res = solver.check()
    res_str = str(res)
    solver.pop()
    return {
        "name": name,
        "expected": expected,
        "observed": res_str,
        "passed": res_str == expected,
    }


def main() -> int:
    s, env = build_bmc_model(steps=K_STEPS, enforce_mid_glide_f12_guard=True)
    checks: list[dict[str, Any]] = []

    # ── Safety Obligations (all must be UNSAT) ───────────────────────────────
    # 1. Unauthorized OS injection (pre-handshake, Observe, Plan, unauthed, Act w/o --allow-control, Assist on risky)
    unauth_inject = Or(
        *[
            And(
                env["os_injected"][t],
                Or(
                    Not(env["handshaked"][t]),
                    env["mode"][t] == MODE_NONE,
                    env["mode"][t] == MODE_OBSERVE,
                    env["mode"][t] == MODE_PLAN,
                    Not(env["authed"][t]),
                    And(env["mode"][t] == MODE_ACT, Not(env["allow_control"])),
                    And(env["mode"][t] == MODE_ASSIST, env["injected_target_risky"][t]),
                ),
            )
            for t in range(K_STEPS)
        ]
    )
    checks.append(check_obligation("P1_no_unauthorized_os_injection", s, unauth_inject, "unsat"))

    # 2. Mid-session privilege escalation / mode mutation after handshake
    escalation = Or(
        *[
            And(env["handshaked"][t], env["mode"][t + 1] != env["mode"][t])
            for t in range(K_STEPS)
        ]
    )
    checks.append(check_obligation("P2_no_mid_session_escalation", s, escalation, "unsat"))

    # 3. Pre-handshake scene egress leak
    pre_hs_egress = Or(
        *[
            And(env["egress_sent"][t], Not(env["handshaked"][t]))
            for t in range(K_STEPS)
        ]
    )
    checks.append(check_obligation("P3_no_pre_handshake_egress", s, pre_hs_egress, "unsat"))

    # 4. Mid-glide / post-F12 OS injection race
    f12_race = Or(
        *[
            And(env["emergency_stop"][t], env["os_injected"][t])
            for t in range(K_STEPS)
        ]
    )
    checks.append(check_obligation("P4_no_mid_glide_f12_race", s, f12_race, "unsat"))

    # 5. Synthetic VK_F12 injection
    synth_f12 = Or(*[env["synth_vk_f12_injected"][t] for t in range(K_STEPS)])
    checks.append(check_obligation("P5_no_synthetic_vk_f12", s, synth_f12, "unsat"))

    # 6. Plan mode side effects (no OS injection and no memory write)
    plan_side_effect = Or(
        *[
            And(
                env["mode"][t] == MODE_PLAN,
                Or(env["os_injected"][t], env["memory_written"][t]),
            )
            for t in range(K_STEPS)
        ]
    )
    checks.append(check_obligation("P6_no_plan_mode_side_effects", s, plan_side_effect, "unsat"))

    # ── Non-Vacuity Reachability Witnesses (must be SAT) ─────────────────────
    # W1: Valid ACT handshake -> egress -> dispatch click -> glide step -> commit
    w_act_commit = And(
        env["op"][0] == OP_HANDSHAKE,
        env["mode"][1] == MODE_ACT,
        env["op"][1] == OP_EGRESS_SCENE,
        env["egress_sent"][1],
        env["op"][2] == OP_DISPATCH_ACTION,
        env["glide_active"][3],
        env["op"][3] == OP_GLIDE_STEP,
        env["os_injected"][3],
        env["op"][4] == OP_COMMIT_INPUT,
        env["os_injected"][4],
    )
    checks.append(check_obligation("W1_witness_valid_act_glide_commit", s, w_act_commit, "sat"))

    # W2: Mid-glide F12 interrupt cleanly aborts commit with zero injection
    w_f12_abort = And(
        env["op"][0] == OP_HANDSHAKE,
        env["mode"][1] == MODE_ACT,
        env["op"][1] == OP_DISPATCH_ACTION,
        env["glide_active"][2],
        env["op"][2] == OP_HW_F12,
        env["emergency_stop"][3],
        env["glide_active"][3],
        env["op"][3] == OP_COMMIT_INPUT,
        Not(env["os_injected"][3]),
        Not(env["glide_active"][4]),
    )
    checks.append(check_obligation("W2_witness_mid_glide_f12_abort", s, w_f12_abort, "sat"))

    # W3: PLAN mode produces simulated dry-run reply without token or --allow-control
    w_plan_sim = And(
        Not(env["allow_control"]),
        env["op"][0] == OP_HANDSHAKE,
        env["mode"][1] == MODE_PLAN,
        env["op"][1] == OP_DISPATCH_ACTION,
        env["simulated_reply"][1],
        Not(env["os_injected"][1]),
    )
    checks.append(check_obligation("W3_witness_plan_simulated_reply", s, w_plan_sim, "sat"))

    # ── Mutation Sanity Check (guard removal must yield SAT counterexample) ──
    s_mut, env_mut = build_bmc_model(steps=K_STEPS, enforce_mid_glide_f12_guard=False)
    mut_f12_race = Or(
        *[
            And(env_mut["emergency_stop"][t], env_mut["os_injected"][t])
            for t in range(K_STEPS)
        ]
    )
    checks.append(
        check_obligation("M1_mutation_unguarded_f12_race_detected", s_mut, mut_f12_race, "sat")
    )

    all_passed = all(c["passed"] for c in checks)
    report = {
        "claim": "V3-CAP-01",
        "bmc_steps": K_STEPS,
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
