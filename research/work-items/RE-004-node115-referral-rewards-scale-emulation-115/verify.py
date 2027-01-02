#!/usr/bin/env python3
"""RE-004 #3913: interpret node #115 active_referral_discount (0x3c17390),
claim_rewards (0x3c17fc0), and FeeDistributionRecord::scale_x100 (0x46a6860).

Reads the pinned ELF only; the binary is never executed. The shared offline interpreter
tools/x86_115.py walks each function from its entry to its return (or panic hook for
scale_x100 overflow). Boundaries:

* active_referral_discount 0x3c17390..0x3c17590 (512 B): 0x4716f00 (user lookup) and
  0x37c6220 (tree-form iterator next) are hooks; deque-form iteration runs inline as
  target code; overflow hook slot 0x64e4ea8 records saturating-add overflows.
* claim_rewards 0x3c17fc0..0x3c18252 (658 B): 0x4717930 (mutable user lookup), slot
  0x64e7168 (token px lookup), 0x4217e60 ($1 USDC -> token wei min threshold), slot
  0x64e64d8 (Vec::grow_one), and slot 0x64e4ea8 (overflow hook) are hooks; the map
  iterator next 0x4506370 runs as real target code on the deque form.
* scale_x100 0x46a6860..0x46a69cf (367 B): pure integer arithmetic over the 0x78-byte
  distribution record; slot 0x64df830 (panic_const_mul_overflow) raises x.Panicked
  and records its Location argument (0x6493610 = l1/src/fees/compute.rs:45:42).

    python3 research/work-items/RE-004-node115-referral-rewards-scale-emulation-115/verify.py [--write]

--write regenerates cases.tsv, the vectors read by
src/node115-fees/tests/referral_rewards_scale_emulation.rs.
Without it the file must equal the regenerated text.
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
NICHE_NONE = 0x8000000000000000

REF_START, REF_END = 0x3C17390, 0x3C17590
CLAIM_START, CLAIM_END = 0x3C17FC0, 0x3C18252
SCALE_START, SCALE_END = 0x46A6860, 0x46A69CF

LOOKUP_IMMUT, LOOKUP_MUT = 0x4716F00, 0x4717930
TREE_NEXT, ITER_MUT_NEXT = 0x37C6220, 0x4506370
MIN_CLAIM_FN = 0x4217E60

SLOT_OVERFLOW, SLOT_PANIC_MUL = 0x64E4EA8, 0x64DF830
SLOT_TOKEN_PX, SLOT_VEC_GROW = 0x64E7168, 0x64E64D8
LOC_COMPUTE, LOC_IMPL_NTL, LOC_QTYS = 0x6493610, 0x646E990, 0x6487460

H = x.HEAP_BASE
TRACKER, USER_AT, ENTRY_AT, META_AT, OUT_AT, IN_AT = (
    H + 0x1000, H + 0x2000, H + 0x3000, H + 0x4000, H + 0x5000, H + 0x6000)
DEQUE_BUF, VEC_BUF, TREE_VALS = H + 0x8000, H + 0xC000, H + 0xE000
USED = 0x12000
MARK_OVERFLOW, MARK_PANIC_MUL, MARK_TOKEN_PX, MARK_VEC_GROW = (
    x.MARK_BASE + 0x100, x.MARK_BASE + 0x200, x.MARK_BASE + 0x300, x.MARK_BASE + 0x400)

USER = b"\x33" * 20
ADDR_A, ADDR_B = b"\xaa" * 20, b"\xbb" * 20
PRE_X100_CAP = U64 // 100  # 184467440737095516


def require(cond, label):
    if not cond:
        raise ValueError(label)


def raw(image, va, count):
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


def bits(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


# --- 1. active_referral_discount (0x3c17390) ---
# (label, present, has_referrer, form, rows [(token, cum_raw_vlm)], head, spare, discount)
REF_CASES = [
    ("absent user returns 0.0", False, 0, "deque", [], 0, 0, 0.04),
    ("present user without referrer returns 0.0", True, 0, "deque", [(0, 100)], 0, 2, 0.04),
    ("invalid referrer tag 2 returns 0.0", True, 2, "deque", [(0, 100)], 0, 2, 0.04),
    ("referred user with empty map gets discount", True, 1, "deque", [], 0, 0, 0.04),
    ("referred user at 0 volume gets discount", True, 1, "deque", [(0, 0)], 0, 1, 0.04),
    ("referred user at 2499999999 (cap - 1) gets discount", True, 1, "deque", [(0, 2_499_999_999)], 0, 1, 0.04),
    ("referred user at 2500000000 (exact $25M cap) gets 0.0", True, 1, "deque", [(0, 2_500_000_000)], 0, 1, 0.04),
    ("referred user split across 3 tokens sums to 2499999999: gets discount",
     True, 1, "deque", [(0, 1_000_000_000), (1, 1_000_000_000), (2, 499_999_999)], 0, 1, 0.04),
    ("referred user split across 3 tokens sums to 2500000000: gets 0.0",
     True, 1, "deque", [(0, 1_000_000_000), (1, 1_000_000_000), (2, 500_000_000)], 0, 1, 0.04),
    ("wrapped deque below cap gets custom discount 0.125",
     True, 1, "deque", [(0, 900_000_000), (1, 900_000_000), (2, 699_999_999)], 2, 1, 0.125),
    ("wrapped deque at exact cap gets 0.0",
     True, 1, "deque", [(0, 900_000_000), (1, 900_000_000), (2, 700_000_000)], 2, 1, 0.125),
    ("overflow saturates to u64::MAX, reports, and returns 0.0",
     True, 1, "deque", [(0, U64 - 5), (1, 10)], 0, 1, 0.04),
    ("tree-form map below cap gets discount",
     True, 1, "tree", [(0, 1_200_000_000), (5, 1_299_999_999)], 0, 0, 0.04),
    ("tree-form map at exact cap gets 0.0",
     True, 1, "tree", [(0, 1_200_000_000), (5, 1_300_000_000)], 0, 0, 0.04),
]

REF_CONTROLS = [
    (0x3C173BA, 0x84, 0x85, "null entry branch inverted"),
    (0x3C173C5, 0x01, 0x00, "referrer tag compared with 0"),
    (0x3C173C7, 0x85, 0x84, "referrer tag branch inverted"),
    (0x3C174B0, 0x75, 0x74, "deque vs tree dispatch inverted"),
    (0x3C17526, 0x72, 0x73, "volume sum overflow test inverted"),
    (0x3C17563, 0x08, 0x09, "cap shift 9 instead of 8"),
    (0x3C17567, 0xF8, 0xF9, "shifted cap 0x9502f9 instead of 0x9502f8"),
    (0x3C1756B, 0x77, 0x76, "cap comparison inverted"),
    (0x3C17571, 0x88, 0x80, "discount read from tracker +0x80"),
]


class RefRun:
    def __init__(self, image, case, patches=None):
        self.label, self.present, self.has_ref, self.form, self.rows, self.head, self.spare, self.discount = case
        self.overflows = 0
        self.tree_idx = 0
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        self.m = m
        mem.statics[SLOT_OVERFLOW] = MARK_OVERFLOW
        m.slots[MARK_OVERFLOW] = self.on_overflow
        m.calls.update({LOOKUP_IMMUT: self.on_lookup, TREE_NEXT: self.on_tree_next})
        mem.put_bytes(TRACKER, bytes(0x200))
        mem.put_bytes(TRACKER + 0x88, struct.pack("<d", self.discount))
        mem.put_bytes(USER_AT, USER)
        mem.put_bytes(ENTRY_AT, bytes(0x100))
        if self.present:
            mem.write(ENTRY_AT + 0xC4, 1, self.has_ref)
            if self.form == "deque":
                cap = len(self.rows) + self.spare
                if self.rows:
                    cap = max(cap, self.head + 1)
                mem.put_bytes(DEQUE_BUF, bytes(0x38 * max(cap, 1)))
                for i, (tok, vlm) in enumerate(self.rows):
                    at = DEQUE_BUF + 0x38 * ((self.head + i) % cap)
                    mem.write(at, 8, tok)
                    mem.write(at + 8, 8, vlm)
                mem.write(ENTRY_AT + 0xA0, 8, cap)
                mem.write(ENTRY_AT + 0xA8, 8, DEQUE_BUF)
                mem.write(ENTRY_AT + 0xB0, 8, self.head % cap if cap else 0)
                mem.write(ENTRY_AT + 0xB8, 8, len(self.rows))
            else:
                mem.write(ENTRY_AT + 0xA0, 8, NICHE_NONE)
                mem.write(ENTRY_AT + 0xA8, 8, TREE_VALS)
                mem.write(ENTRY_AT + 0xB8, 8, len(self.rows))
                mem.put_bytes(TREE_VALS, bytes(0x38 * max(len(self.rows), 1)))
                for i, (tok, vlm) in enumerate(self.rows):
                    mem.write(TREE_VALS + 0x38 * i, 8, tok)
                    mem.write(TREE_VALS + 0x38 * i + 8, 8, vlm)

    def on_lookup(self, m):
        require(m.regs[x.RDI] == TRACKER + 0xB0 and m.memory.bytes_at(m.regs[x.RSI], 20) == USER, "ref lookup args")
        m.regs[x.RAX] = ENTRY_AT if self.present else 0

    def on_tree_next(self, m):
        if self.tree_idx < len(self.rows):
            at = TREE_VALS + 0x38 * self.tree_idx
            self.tree_idx += 1
            m.regs[x.RAX] = at
            m.regs[x.RDX] = at + 8
            m.keep_rdx = True
        else:
            m.regs[x.RAX] = 0

    def on_overflow(self, m):
        require(m.regs[x.RDI] == 0 and m.regs[x.RSI] == LOC_IMPL_NTL, "ref overflow args")
        self.overflows += 1

    def run(self):
        self.m.run(REF_START, {x.RDI: TRACKER, x.RSI: USER_AT})
        return {"discount_bits": self.m.xmm[0] & x.MASK[8], "overflows": self.overflows}


def ref_expected(case):
    _, present, has_ref, _, rows, _, _, discount = case
    if not present or has_ref != 1:
        return bits(0.0), 0
    total = overflows = 0
    for _, vlm in rows:
        if total + vlm > U64:
            overflows += 1
            total = U64
        else:
            total += vlm
    return (bits(0.0) if (total >> 8) > 0x9502F8 else bits(discount)), overflows


# --- 2. claim_rewards (0x3c17fc0) ---
# (label, present, rows [(token, unclaimed, claimed)], head, spare, thresholds {tok: min_wei or None})
CLAIM_CASES = [
    ("absent user returns 0xaa", False, [], 0, 0, {}),
    ("empty token map returns 0xaa", True, [], 0, 0, {}),
    ("all-zero unclaimed rows return 0xaa", True, [(0, 0, 50), (1, 0, 0)], 0, 1, {0: 100, 1: 100}),
    ("positive dust one below threshold returns 0xab", True, [(0, 99, 10)], 0, 1, {0: 100}),
    ("positive reward with None threshold conversion returns 0xab", True, [(0, 500, 10)], 0, 1, {0: None}),
    ("exact threshold equality claims and returns 0x1a2", True, [(0, 100, 10)], 0, 1, {0: 100}),
    ("above threshold claims and updates claimed", True, [(0, 250, 750)], 0, 1, {0: 100}),
    ("mixed zero, dust, None, and claimable rows: claims only eligible tokens",
     True, [(0, 0, 5), (1, 99, 20), (2, 500, 30), (3, 1_000, 40), (4, 100, 50)], 0, 2,
     {0: 100, 1: 100, 2: None, 3: 1_000, 4: 50}),
    ("wrapped ring claims multiple tokens across wrap boundary",
     True, [(10, 500, 0), (11, 20, 1), (12, 300, 5), (13, 400, 6)], 3, 1,
     {10: 500, 11: 100, 12: 200, 13: 400}),
    ("claimed_rewards saturates on u64::MAX carry and reports overflow",
     True, [(7, 500, U64 - 100)], 0, 1, {7: 100}),
    ("two dust tokens both below threshold return 0xab without mutating",
     True, [(1, 1, 0), (2, 999, 5)], 0, 1, {1: 2, 2: 1000}),
]

CLAIM_CONTROLS = [
    (0x3C17FE8, 0x74, 0x75, "null user entry test inverted"),
    (0x3C18049, 0xAA, 0xAC, "missing user status 0xac"),
    (0x3C180E3, 0xAA, 0xAC, "empty map default status 0xac"),
    (0x3C1810B, 0x74, 0x75, "zero unclaimed skip inverted"),
    (0x3C1811F, 0x00, 0x01, "min USDC threshold 0x5f5e101"),
    (0x3C18139, 0x93, 0x97, "unclaimed >= min_wei changed to >"),
    (0x3C18140, 0xAB, 0xAC, "too-small status 0xac"),
    (0x3C18145, 0x75, 0x74, "claimable gate inverted"),
    (0x3C1815B, 0x72, 0x73, "claimed_rewards overflow test inverted"),
    (0x3C181D4, 0x74, 0x75, "claimed_out empty test inverted"),
    (0x3C181F0, 0xA2, 0xA3, "success status 0x1a3"),
]


class ClaimRun:
    def __init__(self, image, case, patches=None):
        self.label, self.present, self.rows, self.head, self.spare, self.thresholds = case
        self.overflows = 0
        self.vec_cap = 0
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        self.m = m
        mem.statics.update({
            SLOT_OVERFLOW: MARK_OVERFLOW,
            SLOT_TOKEN_PX: MARK_TOKEN_PX,
            SLOT_VEC_GROW: MARK_VEC_GROW,
        })
        m.real = frozenset({ITER_MUT_NEXT})
        m.slots.update({
            MARK_OVERFLOW: self.on_overflow,
            MARK_TOKEN_PX: self.on_token_px,
            MARK_VEC_GROW: self.on_vec_grow,
        })
        m.calls.update({LOOKUP_MUT: self.on_lookup, MIN_CLAIM_FN: self.on_min_claim})
        mem.put_bytes(TRACKER, bytes(0x200))
        mem.put_bytes(USER_AT, USER)
        mem.put_bytes(META_AT, bytes(0x40))
        mem.put_bytes(OUT_AT, bytes(0x40))
        mem.put_bytes(ENTRY_AT, bytes(0x100))
        if self.present:
            cap = len(self.rows) + self.spare
            if self.rows:
                cap = max(cap, self.head + 1)
            self.cap = cap
            mem.put_bytes(DEQUE_BUF, bytes(0x38 * max(cap, 1)))
            for i, (tok, unc, clm) in enumerate(self.rows):
                at = DEQUE_BUF + 0x38 * ((self.head + i) % cap)
                mem.write(at, 8, tok)
                mem.write(at + 8, 8, 0)
                mem.write(at + 0x10, 8, unc)
                mem.write(at + 0x18, 8, clm)
            mem.write(ENTRY_AT + 0xA0, 8, cap)
            mem.write(ENTRY_AT + 0xA8, 8, DEQUE_BUF)
            mem.write(ENTRY_AT + 0xB0, 8, self.head % cap if cap else 0)
            mem.write(ENTRY_AT + 0xB8, 8, len(self.rows))

    def on_lookup(self, m):
        require(m.regs[x.RDI] == TRACKER + 0xB0 and m.memory.bytes_at(m.regs[x.RSI], 20) == USER, "claim lookup args")
        m.regs[x.RAX] = ENTRY_AT if self.present else 0

    def on_token_px(self, m):
        require(m.regs[x.RDI] == META_AT, "token_px meta")
        m.regs[x.RAX] = 0x1000 + m.regs[x.RSI]

    def on_min_claim(self, m):
        require(m.regs[x.RDI] & x.MASK[4] == 100_000_000, "min claim $1 USDC wei")
        tok = m.regs[x.RSI]
        require(m.regs[x.RDX] == 0x1000 + tok and m.regs[x.RCX] == 0 and m.regs[x.R8] == META_AT, "min_claim args")
        val = self.thresholds[tok]
        if val is None:
            m.regs[x.RAX] = 0
            m.regs[x.RDX] = 0
        else:
            m.regs[x.RAX] = 1
            m.regs[x.RDX] = val
        m.keep_rdx = True

    def on_vec_grow(self, m):
        vec_ptr = m.regs[x.RDI]
        old_cap = m.memory.read(vec_ptr, 8)
        old_buf = m.memory.read(vec_ptr + 8, 8)
        old_len = m.memory.read(vec_ptr + 16, 8)
        new_cap = max(4, old_cap * 2)
        new_buf = VEC_BUF + self.vec_cap * 16
        self.vec_cap += new_cap
        m.memory.put_bytes(new_buf, bytes(new_cap * 16))
        if old_len:
            m.memory.copy(new_buf, old_buf, old_len * 16)
        m.memory.write(vec_ptr, 8, new_cap)
        m.memory.write(vec_ptr + 8, 8, new_buf)

    def on_overflow(self, m):
        require(m.regs[x.RDI] == 0 and m.regs[x.RSI] == LOC_QTYS, "claim overflow args")
        self.overflows += 1

    def run(self):
        ret = self.m.run(CLAIM_START, {x.RDI: OUT_AT, x.RSI: TRACKER, x.RDX: USER_AT, x.RCX: META_AT})
        require(ret == OUT_AT, "claim returns out")
        mem = self.m.memory
        status = mem.read(OUT_AT, 2)
        claimed = []
        if status == 0x1A2:
            buf = mem.read(OUT_AT + 16, 8)
            length = mem.read(OUT_AT + 24, 8)
            for i in range(length):
                claimed.append((mem.read(buf + 16 * i, 8), mem.read(buf + 16 * i + 8, 8)))
        after_rows = []
        if self.present and self.rows:
            for i in range(len(self.rows)):
                at = DEQUE_BUF + 0x38 * ((self.head + i) % self.cap)
                after_rows.append((mem.read(at, 8), mem.read(at + 0x10, 8), mem.read(at + 0x18, 8)))
        return {
            "status": status,
            "claimed": tuple(claimed),
            "after_rows": tuple(after_rows),
            "overflows": self.overflows,
        }


def claim_expected(case):
    _, present, rows, _, _, thresholds = case
    if not present:
        return 0xAA, (), (), 0
    claimed = []
    after = []
    saw_pos = False
    overflows = 0
    for tok, unc, clm in rows:
        if unc == 0:
            after.append((tok, unc, clm))
            continue
        saw_pos = True
        thr = thresholds[tok]
        if thr is not None and unc >= thr:
            if clm + unc > U64:
                overflows += 1
                clm = U64
            else:
                clm += unc
            claimed.append((tok, unc))
            after.append((tok, 0, clm))
        else:
            after.append((tok, unc, clm))
    if claimed:
        return 0x1A2, tuple(claimed), tuple(after), overflows
    return (0xAB if saw_pos else 0xAA), (), tuple(after), overflows


# --- 3. FeeDistributionRecord::scale_x100 (0x46a6860) ---
# (label, primary (amt or None), secondary (total or None), gross, rebate, protocol)
SCALE_CASES = [
    ("none optional fields, small values", None, None, 100, 30, 20),
    ("primary only, small values", 40, None, 100, 30, 20),
    ("secondary only, small values", None, 1000, 100, 30, 20),
    ("both primary and secondary, small values", 40, 1000, 100, 30, 20),
    ("all zeros with both optionals", 0, 0, 0, 0, 0),
    ("all fields at exact PRE_X100_CAP pass", PRE_X100_CAP, PRE_X100_CAP, PRE_X100_CAP, PRE_X100_CAP, PRE_X100_CAP),
    ("gross at PRE_X100_CAP + 1 overflows", 1, 1, PRE_X100_CAP + 1, 1, 1),
    ("rebate at PRE_X100_CAP + 1 overflows", 1, 1, 1, PRE_X100_CAP + 1, 1),
    ("primary at PRE_X100_CAP + 1 overflows", PRE_X100_CAP + 1, 1, 1, 1, 1),
    ("secondary_total at PRE_X100_CAP + 1 overflows", 1, PRE_X100_CAP + 1, 1, 1, 1),
    ("protocol at PRE_X100_CAP + 1 overflows", 1, 1, 1, 1, PRE_X100_CAP + 1),
    ("protocol overflow without optionals", None, None, 1, 1, PRE_X100_CAP + 1),
    ("secondary_total overflow without primary", None, PRE_X100_CAP + 1, 1, 1, 1),
]

SCALE_CONTROLS = [
    (0x46A6872, 0x64, 0x65, "gross multiplier 101"),
    (0x46A6884, 0x64, 0x65, "rebate multiplier 101"),
    (0x46A68A0, 0x01, 0x02, "primary tag compared with 2"),
    (0x46A68A8, 0x64, 0x65, "primary multiplier 101"),
    (0x46A68D6, 0x70, 0x71, "secondary niche check inverted"),
    (0x46A68D9, 0x64, 0x65, "secondary multiplier 101"),
    (0x46A6911, 0x64, 0x65, "protocol multiplier 101"),
    (0x46A691B, 0x70, 0x71, "protocol overflow branch inverted"),
]


class ScaleRun:
    def __init__(self, image, case, patches=None):
        self.label, self.primary, self.secondary, self.gross, self.rebate, self.protocol = case
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        self.m = m
        mem.statics[SLOT_PANIC_MUL] = MARK_PANIC_MUL
        m.slots[MARK_PANIC_MUL] = self.on_panic
        mem.put_bytes(IN_AT, bytes(0x80))
        mem.put_bytes(OUT_AT, bytes(0x80))
        if self.primary is not None:
            mem.write(IN_AT + 0x00, 8, 1)
            mem.write(IN_AT + 0x08, 8, self.primary)
            mem.put_bytes(IN_AT + 0x10, ADDR_A)
        else:
            mem.write(IN_AT + 0x00, 8, 0)
        if self.secondary is not None:
            mem.write(IN_AT + 0x28, 8, 0)  # empty Vec cap = 0 (not niche)
            mem.write(IN_AT + 0x30, 8, 8)  # dangling ptr
            mem.write(IN_AT + 0x38, 8, 0)  # len = 0
            mem.write(IN_AT + 0x40, 8, self.secondary)
            mem.put_bytes(IN_AT + 0x48, ADDR_B)
        else:
            mem.write(IN_AT + 0x28, 8, NICHE_NONE)
        mem.write(IN_AT + 0x60, 8, self.gross)
        mem.write(IN_AT + 0x68, 8, self.rebate)
        mem.write(IN_AT + 0x70, 8, self.protocol)

    def on_panic(self, m):
        require(m.regs[x.RDI] == LOC_COMPUTE, "panic location %#x" % m.regs[x.RDI])
        raise x.Panicked("mul_overflow@%#x" % m.regs[x.RDI])

    def run(self):
        try:
            ret = self.m.run(SCALE_START, {x.RDI: OUT_AT, x.RSI: IN_AT})
        except x.Panicked as exc:
            return {"status": "overflow", "panic": str(exc)}
        require(ret == OUT_AT, "scale_x100 returns out")
        mem = self.m.memory
        p_tag = mem.read(OUT_AT + 0x00, 8)
        s_cap = mem.read(OUT_AT + 0x28, 8)
        out = {
            "status": "ok",
            "primary": (mem.bytes_at(OUT_AT + 0x10, 20), mem.read(OUT_AT + 0x08, 8)) if p_tag == 1 else None,
            "secondary": (mem.bytes_at(OUT_AT + 0x48, 20), mem.read(OUT_AT + 0x40, 8)) if s_cap != NICHE_NONE else None,
            "gross": mem.read(OUT_AT + 0x60, 8),
            "rebate": mem.read(OUT_AT + 0x68, 8),
            "protocol": mem.read(OUT_AT + 0x70, 8),
        }
        return out


def scale_expected(case):
    _, primary, secondary, gross, rebate, protocol = case
    for v in (gross, rebate, primary, secondary, protocol):
        if v is not None and v < 0:
            raise ValueError("scale_x100 amounts must be u64")
        if v is not None and v * 100 > U64:
            return {"status": "overflow", "panic": "mul_overflow@%#x" % LOC_COMPUTE}
    return {
        "status": "ok",
        "primary": (ADDR_A, primary * 100) if primary is not None else None,
        "secondary": (ADDR_B, secondary * 100) if secondary is not None else None,
        "gross": gross * 100,
        "rebate": rebate * 100,
        "protocol": protocol * 100,
    }


def run_suite(image, cls, cases, patches=None):
    out = []
    for c in cases:
        r = cls(image, c, patches)
        try:
            res = r.run()
        except (x.Halt, ValueError, x.EvidenceError) as err:
            res = ("stopped", str(err))
        out.append((res, frozenset(r.m.seen)))
    return out


def tsv(ref_res, claim_res, scale_res):
    lines = [
        "# RE-004-node115-referral-rewards-scale-emulation-115: node #115 0x3c17390, 0x3c17fc0, 0x46a6860",
        "# ref\tlabel\tpresent\thas_ref\tform\trows(tok:vlm;)\tdiscount_hex\tout_bits_hex\toverflows",
        "# claim\tlabel\tpresent\trows(tok:unc:clm;)\tthresholds(tok:val;)\tstatus_hex\tclaimed(tok:amt;)\tafter(tok:unc:clm;)\toverflows",
        "# scale\tlabel\tprimary\tsecondary\tgross\trebate\tprotocol\tstatus\tout_primary\tout_secondary\tout_gross\tout_rebate\tout_protocol",
    ]
    for case, (res, _) in zip(REF_CASES, ref_res):
        label, present, has_ref, form, rows, _, _, discount = case
        rstr = ";".join("%d:%d" % row for row in rows) or "none"
        lines.append("\t".join([
            "ref", label, str(int(present)), str(has_ref), form, rstr,
            "%016x" % bits(discount), "%016x" % res["discount_bits"], str(res["overflows"]),
        ]))
    for case, (res, _) in zip(CLAIM_CASES, claim_res):
        label, present, rows, _, _, thresholds = case
        rstr = ";".join("%d:%d:%d" % row for row in rows) or "none"
        tstr = ";".join("%d:%s" % (k, "-" if v is None else str(v)) for k, v in sorted(thresholds.items())) or "none"
        cstr = ";".join("%d:%d" % row for row in res["claimed"]) or "none"
        astr = ";".join("%d:%d:%d" % row for row in res["after_rows"]) or "none"
        lines.append("\t".join([
            "claim", label, str(int(present)), rstr, tstr,
            "%x" % res["status"], cstr, astr, str(res["overflows"]),
        ]))
    for case, (res, _) in zip(SCALE_CASES, scale_res):
        label, p, s, g, r, pr = case
        opt = lambda v: "-" if v is None else str(v)  # noqa: E731
        if res["status"] == "ok":
            op = "-" if res["primary"] is None else str(res["primary"][1])
            os_ = "-" if res["secondary"] is None else str(res["secondary"][1])
            tail = ["ok", op, os_, str(res["gross"]), str(res["rebate"]), str(res["protocol"])]
        else:
            tail = ["overflow", "-", "-", "-", "-", "-"]
        lines.append("\t".join(["scale", label, opt(p), opt(s), str(g), str(r), str(pr)] + tail))
    return "\n".join(lines) + "\n"


def static_facts(image):
    rel = image.relative()
    facts = []
    for name, s, e in (
        ("active_referral_discount", REF_START, REF_END),
        ("claim_rewards", CLAIM_START, CLAIM_END),
        ("scale_x100", SCALE_START, SCALE_END),
        ("iter_mut_next", ITER_MUT_NEXT, 0x45065C0),
    ):
        require(image.exact_fde(s) == (s, e), "FDE %s" % name)
        facts.append("FDE %s %#x..%#x (%d B)" % (name, s, e, e - s))
    loc_c = image.location(LOC_COMPUTE, rel)
    loc_n = image.location(LOC_IMPL_NTL, rel)
    loc_q = image.location(LOC_QTYS, rel)
    require(loc_c == ("l1/src/fees/compute.rs", 45, 42), "compute loc %r" % (loc_c,))
    require(loc_n == ("l1/src/qtys/impl_ntl.rs", 682, 1), "ntl loc %r" % (loc_n,))
    require(loc_q == ("l1/src/qtys/mod.rs", 835, 1), "qtys loc %r" % (loc_q,))
    facts.append("locations: %s:%d:%d, %s:%d:%d, %s:%d:%d" % (*loc_c, *loc_n, *loc_q))
    return facts


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    facts = static_facts(image)

    ref_res = run_suite(image, RefRun, REF_CASES)
    for c, (res, _) in zip(REF_CASES, ref_res):
        require(isinstance(res, dict), "ref %s: %r" % (c[0], res))
        exp_bits, exp_ovf = ref_expected(c)
        require(res["discount_bits"] == exp_bits and res["overflows"] == exp_ovf,
                "ref %s: got %r vs (%#x, %d)" % (c[0], res, exp_bits, exp_ovf))

    claim_res = run_suite(image, ClaimRun, CLAIM_CASES)
    for c, (res, _) in zip(CLAIM_CASES, claim_res):
        require(isinstance(res, dict), "claim %s: %r" % (c[0], res))
        st, cl, af, ov = claim_expected(c)
        require((res["status"], res["claimed"], res["after_rows"], res["overflows"]) == (st, cl, af, ov),
                "claim %s: got %r vs (%#x, %r, %r, %d)" % (c[0], res, st, cl, af, ov))

    scale_res = run_suite(image, ScaleRun, SCALE_CASES)
    for c, (res, _) in zip(SCALE_CASES, scale_res):
        require(res == scale_expected(c), "scale %s: got %r vs %r" % (c[0], res, scale_expected(c)))

    detected = []
    for cls, cases, base_res, controls in (
        (RefRun, REF_CASES, [r for r, _ in ref_res], REF_CONTROLS),
        (ClaimRun, CLAIM_CASES, [r for r, _ in claim_res], CLAIM_CONTROLS),
        (ScaleRun, SCALE_CASES, [r for r, _ in scale_res], SCALE_CONTROLS),
    ):
        for addr, orig, repl, label in controls:
            got = raw(image, addr, 1)[0]
            require(got == orig, "control byte %#x is %#x != %#x" % (addr, got, orig))
            mut = [r for r, _ in run_suite(image, cls, cases, {addr: repl})]
            require(mut != base_res, "control not detected: %s at %#x" % (label, addr))
            detected.append("%#x %s" % (addr, label))

    text = tsv(ref_res, claim_res, scale_res)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from interpreted cases")
    return {
        "target_sha256": SHA,
        "ref_cases": len(REF_CASES),
        "claim_cases": len(CLAIM_CASES),
        "scale_cases": len(SCALE_CASES),
        "total_cases": len(REF_CASES) + len(CLAIM_CASES) + len(SCALE_CASES),
        "controls_detected": "%d of %d" % (len(detected), len(REF_CONTROLS) + len(CLAIM_CONTROLS) + len(SCALE_CONTROLS)),
        "static_facts": facts,
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
