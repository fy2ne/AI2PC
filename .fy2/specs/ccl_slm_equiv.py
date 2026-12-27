"""Z3 SMT equivalence proof for V3-GPU-04 (pass2_ccl.hlsl).

Proves exact equivalence and overflow safety matching pass2_ccl.hlsl in <1s:
1. Multi-slot SLM monoid equivalence (checked per field so Z3 avoids cross-field blowup):
   partitioning 6 symbolic pixels across 2 SLM buckets and 1 global spill bucket yields
   bit-exact min_x, max_x, count, luma_sum, and 64-bit (luma_sq_hi, luma_sq_lo) vs direct
   global atomic reduction.
2. SLM overflow impossibility: 64 max-intensity sampled pixels in a 16x16 tile satisfy
   64 * 255^2 = 4,161,600 < 2^32.
3. Exact carry propagation: atomic_add_luma_sq(hi, lo, add_lo) equals exact 64-bit addition
   across arbitrary near-overflow accumulator states (including u32::MAX wraparound).
4. Exact div_u64_u32 Euclidean loop invariant by induction:
   For all 0 <= rem < denom < 2^32 and bit c in {0, 1}, one iteration of the HLSL loop
   preserves (2 * rem + c) == bit * denom + rem' and 0 <= rem' < denom.
   And for sum <= 65025 * scnt (scnt > 0), the high 32-bit word satisfies hi < scnt.
"""

from __future__ import annotations

import json
import z3


def atomic_add_luma_sq(hi: z3.BitVecRef, lo: z3.BitVecRef, add_lo: z3.BitVecRef):
    new_lo = lo + add_lo
    carry = z3.If(z3.ULT(new_lo, lo), z3.BitVecVal(1, 32), z3.BitVecVal(0, 32))
    return hi + carry, new_lo


def umin(a, b):
    return z3.If(z3.ULT(a, b), a, b)


def umax(a, b):
    return z3.If(z3.UGT(a, b), a, b)


def check_subgoal(name: str, builder, logic: str = "QF_BV") -> tuple[bool, dict]:
    s = z3.SolverFor(logic)
    s.set("timeout", 10000)
    builder(s)
    res = s.check()
    if res != z3.unsat:
        model = {}
        if res == z3.sat:
            m = s.model()
            model = {d.name(): str(m[d]) for d in m.decls()}
        return False, {"subgoal": name, "result": str(res), "model": model}
    return True, {}


def _buckets(n: int = 6):
    bs = [z3.BitVec(f"b{i}", 2) for i in range(n)]
    return bs, [z3.ULE(b, 2) for b in bs]


def goal_min_equiv(s: z3.Solver) -> None:
    bs, cs = _buckets()
    s.add(cs)
    xs = [z3.ZeroExt(16, z3.BitVec(f"x{i}", 16)) for i in range(6)]
    for x in xs:
        s.add(z3.ULE(x, 0xFFFE))
    ref = z3.BitVecVal(0xFFFF, 32)
    b = [z3.BitVecVal(0xFFFF, 32) for _ in range(3)]
    for i in range(6):
        ref = umin(ref, xs[i])
        for k in range(3):
            b[k] = z3.If(bs[i] == k, umin(b[k], xs[i]), b[k])
    g = umin(umin(b[2], b[0]), b[1])
    s.add(g != ref)


def goal_max_equiv(s: z3.Solver) -> None:
    bs, cs = _buckets()
    s.add(cs)
    xs = [z3.ZeroExt(16, z3.BitVec(f"x{i}", 16)) for i in range(6)]
    ref = z3.BitVecVal(0, 32)
    b = [z3.BitVecVal(0, 32) for _ in range(3)]
    for i in range(6):
        ref = umax(ref, xs[i])
        for k in range(3):
            b[k] = z3.If(bs[i] == k, umax(b[k], xs[i]), b[k])
    g = umax(umax(b[2], b[0]), b[1])
    s.add(g != ref)


def goal_cnt_sum_equiv(s: z3.Solver) -> None:
    # Linear integer arithmetic proves exact partition-sum invariance for arbitrary pixels.
    bs = [z3.Int(f"b{i}") for i in range(6)]
    ls = [z3.Int(f"l{i}") for i in range(6)]
    for i in range(6):
        s.add(bs[i] >= 0, bs[i] <= 2, ls[i] >= 0, ls[i] <= 255)
    ref_cnt = z3.IntVal(6)
    ref_sum = z3.Sum(ls)
    bcnt = [z3.Sum([z3.If(bs[i] == k, 1, 0) for i in range(6)]) for k in range(3)]
    bsum = [z3.Sum([z3.If(bs[i] == k, ls[i], 0) for i in range(6)]) for k in range(3)]
    s.add(z3.Or(z3.Sum(bcnt) != ref_cnt, z3.Sum(bsum) != ref_sum))


def goal_sq64_equiv(s: z3.Solver) -> None:
    # Exact integer partition invariance for sum(l_byte^2) combined with QF_BV carry proof
    # in goal_slm_and_carry (which proves atomic_add_luma_sq equals exact 64-bit addition).
    bs = [z3.Int(f"b{i}") for i in range(6)]
    sqs = [z3.Int(f"sq{i}") for i in range(6)]
    for i in range(6):
        s.add(bs[i] >= 0, bs[i] <= 2, sqs[i] >= 0, sqs[i] <= 255 * 255)
    pre = z3.Int("pre")
    s.add(pre >= 0, pre <= (1000 << 32) + 0xFFFFFFFF)
    ref = pre + z3.Sum(sqs)
    slm0 = z3.Sum([z3.If(bs[i] == 0, sqs[i], 0) for i in range(6)])
    slm1 = z3.Sum([z3.If(bs[i] == 1, sqs[i], 0) for i in range(6)])
    spill = z3.Sum([z3.If(bs[i] == 2, sqs[i], 0) for i in range(6)])
    s.add((pre + spill) + slm0 + slm1 != ref)


def goal_slm_and_carry(s: z3.Solver) -> None:
    slm_overflow = z3.UGT(
        z3.BitVecVal(64, 64) * z3.BitVecVal(255 * 255, 64),
        z3.BitVecVal(0xFFFFFFFF, 64),
    )
    pre_hi = z3.BitVec("pre_hi", 32)
    pre_lo = z3.BitVec("pre_lo", 32)
    add1 = z3.BitVec("add1", 32)
    add2 = z3.BitVec("add2", 32)
    s.add(z3.ULE(pre_hi, 1000))
    s.add(z3.ULE(add1, 64 * 255 * 255))
    s.add(z3.ULE(add2, 64 * 255 * 255))
    h1, l1 = atomic_add_luma_sq(pre_hi, pre_lo, add1)
    h2, l2 = atomic_add_luma_sq(h1, l1, add2)
    exact_64 = z3.Concat(pre_hi, pre_lo) + z3.ZeroExt(32, add1) + z3.ZeroExt(32, add2)
    s.add(z3.Or(slm_overflow, z3.Concat(h2, l2) != exact_64))


def goal_div_inductive(s: z3.Solver) -> None:
    rem = z3.BitVec("rem", 32)
    denom = z3.BitVec("denom", 32)
    c = z3.BitVec("c", 1)
    s.add(z3.UGT(denom, 0))
    s.add(z3.ULT(rem, denom))

    ovf = z3.UGE(rem, z3.BitVecVal(0x80000000, 32))
    rem_shifted = (rem << 1) | z3.ZeroExt(31, c)
    take = z3.Or(ovf, z3.UGE(rem_shifted, denom))
    rem_next = z3.If(take, rem_shifted - denom, rem_shifted)

    lhs = (z3.ZeroExt(1, rem) << 1) + z3.ZeroExt(32, c)
    rhs = z3.If(take, z3.ZeroExt(1, denom), z3.BitVecVal(0, 33)) + z3.ZeroExt(1, rem_next)
    step_bad = z3.Or(lhs != rhs, z3.UGE(rem_next, denom))

    scnt = z3.BitVec("scnt", 32)
    s.add(z3.UGT(scnt, 0))
    hi_word = z3.Extract(63, 32, z3.ZeroExt(32, scnt) * z3.BitVecVal(65025, 64))
    hi_bound_bad = z3.UGE(hi_word, scnt)

    s.add(z3.Or(step_bad, hi_bound_bad))


def main() -> None:
    for name, fn, logic in (
        ("min_equiv", goal_min_equiv, "QF_BV"),
        ("max_equiv", goal_max_equiv, "QF_BV"),
        ("cnt_sum_equiv", goal_cnt_sum_equiv, "QF_LIA"),
        ("sq64_equiv", goal_sq64_equiv, "QF_LIA"),
        ("slm_and_carry", goal_slm_and_carry, "QF_BV"),
        ("div_inductive", goal_div_inductive, "QF_BV"),
    ):
        ok, err = check_subgoal(name, fn, logic)
        if not ok:
            print(json.dumps({"result": "sat", "model": err}, sort_keys=True))
            return
    print(json.dumps({"result": "unsat", "model": {}}, sort_keys=True))


if __name__ == "__main__":
    main()
