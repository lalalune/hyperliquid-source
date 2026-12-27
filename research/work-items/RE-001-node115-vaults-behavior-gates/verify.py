#!/usr/bin/env python3
"""RE-001 #3925: interpret node #115 vault gate/core FDEs for the Rust `vaults` crate.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated .eh_frame FDEs read from
artifacts/node/115/hl-node; the Rust integration tests in src/vaults/tests replay the committed rows.

Sections (each: authenticated FDE, interpreted rows, byte-patch mutation controls):
  withdraw_gate      0x44ab4a0..0x44abfaf  -> src/vaults/tests/withdraw_gate_115.tsv
  deposit_move_core  0x44ae810..0x44af2e1  -> src/vaults/tests/deposit_move_core_115.tsv
  vault_modify       0x44ad030..0x44ad9d4  -> src/vaults/tests/vault_modify_115.tsv

    python3 research/work-items/RE-001-node115-vaults-behavior-gates/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-vaults-behavior-gates/verify.py --write   # regenerate rows
"""
import argparse
import hashlib
import json
import math
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TESTS = ROOT / "src/vaults/tests"
RESULT = PACKET / "verification.json"
M32 = (1 << 32) - 1
M64 = (1 << 64) - 1
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)


def sgn(value, bits=64):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def f64(bits):
    return struct.unpack("<d", struct.pack("<Q", bits & M64))[0]


def bits64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def lcg(seed):
    state = seed & M64
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) & M64
        yield state


def key_u64(n):
    return int(n).to_bytes(20, "big")


def memcmp20(a, b):
    for x0, y0 in zip(a, b):
        if x0 != y0:
            return (x0 - y0) & M64
    return 0


# --------------------------------------------------------------------------- B-tree builder (shared)
def min_items(height):
    return 1 if height == 0 else (6 ** height) - 1


def max_items(height):
    return (12 ** (height + 1)) - 1


def split_tree(items, height, rng):
    if height == 0:
        return (list(items), None)
    count = len(items)
    lo_child, hi_child = min_items(height - 1), max_items(height - 1)
    # Choose number of children c in [2, 12] feasible for count
    feasible = [c for c in range(2, 13) if c * lo_child + (c - 1) <= count <= c * hi_child + (c - 1)]
    if not feasible:
        raise ValueError(f"cannot split {count} items at height {height}")
    c = feasible[next(rng) % len(feasible)]
    rem = count - (c - 1)
    sizes = [lo_child] * c
    extra = rem - c * lo_child
    for i in range(c):
        cap = hi_child - lo_child
        take = min(extra, cap) if i == c - 1 else min(extra, next(rng) % (cap + 1))
        sizes[i] += take
        extra -= take
    keys, children = [], []
    pos = 0
    for i, sz in enumerate(sizes):
        children.append(split_tree(items[pos:pos + sz], height - 1, rng))
        pos += sz
        if i + 1 < c:
            keys.append(items[pos])
            pos += 1
    return (keys, children)


# --------------------------------------------------------------------------- Section 1: withdraw_gate (0x44ab4a0)
WG_START, WG_END = 0x44AB4A0, 0x44ABFAF
DEQ_START, DEQ_END = 0x45578E0, 0x4557ACC
FEE_CALL = 0x44A9430

WG_SLOT_OVERFLOW = 0x64E4EA8
WG_SLOT_DURATION = 0x64E0F70
WG_SLOT_TIME_ADD = 0x64E0F78
WG_SLOT_DATE_ADD = 0x64E0AA0
WG_SLOT_AVAIL = 0x64EAAE0
WG_SLOT_LATE = 0x64E0B20
WG_SLOT_LOCK = 0x64E5078
WG_SLOT_PANIC = 0x64DF830
WG_SLOT_ONCE = 0x64DF9F0
WG_SLOT_MEMCMP = 0x64DFB50
WG_FLAG_WORD = 0x64F01D8
WG_MARK_BASE = 0x7700000000

WG_OUT = x.HEAP_BASE + 0x100
WG_SELF = x.HEAP_BASE + 0x1000
WG_SEARCH = x.HEAP_BASE + 0x1100
WG_DATE_IN = x.HEAP_BASE + 0x1120
WG_CTX = x.HEAP_BASE + 0x1140
WG_RING = x.HEAP_BASE + 0x1400
WG_ARENA_BASE = x.HEAP_BASE + 0x2400
WG_USED = 0x98000
TREE_NICHE = 1 << 63
WG_SUCCESS_TAG = 0x1A2
WG_ERROR_TAGS = (0xA, 0xB, 0xC, 0xD, 0xE, 0xF, 0x10, 0x2A, 0x11F)

WG_CONSTANTS = (
    (0x450E80, 8, bits64(1_000_000.0)),
    (0x459BA0, 8, bits64(1e-15)),
    (0x459B00, 8, bits64(1e-8)),
    (0x459038, 8, bits64(0.05)),
    (0x4592D8, 8, bits64(0.2)),
    (0x4592B0, 8, bits64(1.0)),
    (0x4679D0, 4, 0x7FFFD6DE),  # latest_date
    (0x4679D4, 4, 86399),       # latest_seconds
    (0x4679D8, 4, 999999999),   # latest_fraction
)

WG_HEADER = (
    "case\tvault_tag\tstore\tvault_key\tself_key\tsearch_key\tchildren\tvault_own_equity\t"
    "depositors\treq_time\tmode\trequested_amount\tavailable_amount\tmode2\tmin_remaining\t"
    "locked_amount\tkind_flag\toutcome\terr_code\tkind\tshown_ratio_bits\ttaken\tratio_bits\t"
    "vault_equity\tsum_overflows"
)


def model_duration(bits):
    val = f64(bits)
    if not (0.0 <= val < 18446744073709551616.0):
        raise x.Panicked("duration")
    secs = int(val)
    nanos = int((val - secs) * 1e9 + 0.5)
    if nanos >= 10 ** 9:
        secs, nanos = secs + 1, nanos - 10 ** 9
    return secs, nanos


def model_time_add(tsecs, tfrac, secs, nanos):
    total = tsecs + secs
    frac = tfrac + nanos
    if frac >= 10 ** 9:
        frac -= 10 ** 9
        total += 1
    days = total // 86400
    return total - days * 86400, frac, days * 86400


def model_date_add(date, days):
    result = sgn(date, 32) + sgn(days, 32)
    return result & M32 if -0x1000000 <= result <= 0x1000000 else 0


def compute_unlock(record_date, lock_bits, latest):
    """Pure contract matching the chrono hooks (Duration + NaiveTime + NaiveDate)."""
    secs, nanos = model_duration(lock_bits)
    total = min(secs * 10 ** 9 + nanos, I64_MAX)
    quot, rem = divmod(total, 10 ** 9)
    new_secs, new_frac, whole = model_time_add(record_date[1], record_date[2], quot, rem)
    comp = latest
    first = (whole + 0xFFDF3B645A1CAC08) & M64
    second = (whole + 0xFFFF574000000000) & M64
    if first > 0xFFBE76C8B4395810 and second >= 0xFFFEAE7FFFFEAE81:
        high = (sgn(whole) * 0x1845C8A0CE512957) >> 64
        days = ((high >> 63 & 1) + ((high & M64) >> 13)) & M32
        moved = model_date_add(record_date[0], days)
        if moved:
            comp = (moved, new_secs, new_frac)
    return (sgn(comp[0], 32), comp[1], comp[2])


class WithdrawRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset({DEQ_START})
        self.calls = {FEE_CALL: self.on_fee}
        hooks = {
            WG_SLOT_OVERFLOW: self.on_overflow,
            WG_SLOT_DURATION: self.on_duration,
            WG_SLOT_TIME_ADD: self.on_time_add,
            WG_SLOT_DATE_ADD: self.on_date_add,
            WG_SLOT_AVAIL: self.on_avail,
            WG_SLOT_LATE: self.on_late,
            WG_SLOT_LOCK: self.on_lock,
            WG_SLOT_PANIC: self.on_panic,
            WG_SLOT_ONCE: self.on_once,
            WG_SLOT_MEMCMP: self.on_memcmp,
        }
        for slot, hook in hooks.items():
            self.memory.statics[slot] = WG_MARK_BASE + slot
            self.slots[WG_MARK_BASE + slot] = hook
        self.latest = (
            struct.unpack_from("<I", image.blob, image.offset(0x4679D0))[0],
            struct.unpack_from("<I", image.blob, image.offset(0x4679D4))[0],
            struct.unpack_from("<I", image.blob, image.offset(0x4679D8))[0],
        )

    def step_vector(self, row, op):
        if op == "cmppd" and row.target in (0, 3):
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            value = 0
            for shift in (0, 64):
                one = x.to_float((left >> shift) & M64)
                two = x.to_float((right >> shift) & M64)
                hit = (one == two) if row.target == 0 else (one != one or two != two)
                if hit:
                    value |= M64 << shift
            self.xmm[row.a[1]] = value
            return
        super().step_vector(row, op)

    def _alloc(self, size):
        at = self.arena
        self.arena += (size + 15) & ~15
        if self.arena > x.HEAP_BASE + WG_USED:
            raise x.Halt("withdraw arena exhausted")
        return at

    def on_fee(self, m):
        if m.regs[x.RDI] != WG_CTX:
            raise x.Halt("bad fee ctx")
        key = bytes(m.memory.bytes_at(m.regs[x.RSI], 20))
        val = self.fee_map[key]
        m.regs[x.RAX] = val & M64

    def on_overflow(self, m):
        self.overflows += 1

    def on_duration(self, m):
        secs, nanos = model_duration(m.xmm[0] & M64)
        m.regs[x.RAX], m.regs[x.RDX] = secs, nanos
        m.keep_rdx = True

    def on_time_add(self, m):
        out, src = m.regs[x.RDI], m.regs[x.RSI]
        tsecs, tfrac = m.memory.read(src, 4), m.memory.read(src + 4, 4)
        new_secs, new_frac, whole = model_time_add(tsecs, tfrac, m.regs[x.RDX], m.regs[x.RCX] & M32)
        m.memory.write(out, 4, new_secs)
        m.memory.write(out + 4, 4, new_frac)
        m.memory.write(out + 8, 8, whole & M64)

    def on_date_add(self, m):
        m.regs[x.RAX] = model_date_add(m.regs[x.RDI] & M32, m.regs[x.RSI] & M32)

    def on_avail(self, m):
        if m.regs[x.RDI] != WG_SELF or m.regs[x.RSI] != WG_CTX:
            raise x.Halt("bad avail args")
        m.regs[x.RAX] = self.available & M64

    def on_late(self, m):
        pass

    def on_lock(self, m):
        if m.regs[x.RDI] != m.memory.read(WG_CTX, 8):
            raise x.Halt("bad locked ctx word")
        m.regs[x.RAX] = self.locked & M64

    def on_panic(self, m):
        raise x.Panicked(f"panic-{m.regs[x.RDI]:#x}")

    def on_once(self, m):
        pass

    def on_memcmp(self, m):
        if m.regs[x.RDX] != 20:
            raise x.Halt("bad memcmp len")
        a = bytes(m.memory.bytes_at(m.regs[x.RDI], 20))
        b = bytes(m.memory.bytes_at(m.regs[x.RSI], 20))
        m.regs[x.RAX] = memcmp20(a, b)

    def _build_set(self, shape, parent, index):
        keys, children = shape
        node = self._alloc(0x148)
        self.memory.write(node, 8, parent)
        self.memory.write(node + 0xE4, 2, index)
        self.memory.write(node + 0xE6, 2, len(keys))
        for pos, k in enumerate(keys):
            self.memory.put_bytes(node + 8 + 20 * pos, k)
        if children is not None:
            for pos, ch in enumerate(children):
                self.memory.write(node + 0xE8 + 8 * pos, 8, self._build_set(ch, node, pos))
        return node

    def _build_map(self, shape, records, parent, index):
        keys, children = shape
        node = self._alloc(0x360)
        self.memory.write(node + 0x210, 8, parent)
        self.memory.write(node + 0x2F4, 2, index)
        self.memory.write(node + 0x2F6, 2, len(keys))
        for pos, k in enumerate(keys):
            self.memory.put_bytes(node + 0x218 + 20 * pos, k)
            self.memory.put_bytes(node + 0x30 * pos, records[k])
        if children is not None:
            for pos, ch in enumerate(children):
                self.memory.write(node + 0x2F8 + 8 * pos, 8, self._build_map(ch, records, node, pos))
        return node

    def eval_case(self, case):
        mem = self.memory
        mem.reset(WG_USED)
        self.xmm = [x.POISON | (x.POISON << 64)] * 16
        mem.put_bytes(WG_OUT, bytes(0x40 * [0xEE]))
        self.arena = WG_ARENA_BASE
        self.overflows = 0
        self.fee_map = {case["vault_key"]: case["vault_own_equity"]}
        for ck, ce in case["children"]:
            self.fee_map[ck] = ce
        self.available = case["available_amount"]
        self.locked = case["locked_amount"]

        mem.write(WG_SELF + 0x00, 8, case["vault_tag"])
        child_keys = [ck for ck, _ in case["children"]]
        if child_keys:
            ch_h = case.get("set_height", 0 if len(child_keys) <= 11 else 1)
            shape = split_tree(child_keys, ch_h, lcg(case.get("seed", 1)))
            root = self._build_set(shape, 0, 0)
            mem.write(WG_SELF + 0x08, 8, root)
            mem.write(WG_SELF + 0x10, 8, ch_h)
            mem.write(WG_SELF + 0x18, 8, len(child_keys))
        else:
            mem.write(WG_SELF + 0x08, 8, 0)
            mem.write(WG_SELF + 0x10, 8, 0)
            mem.write(WG_SELF + 0x18, 8, 0)

        mem.write(WG_SELF + 0x78, 8, case["lock_bits"])
        mem.put_bytes(WG_SELF + 0x8C, case["vault_key"])
        mem.put_bytes(WG_SELF + 0xA0, case["self_key"])
        mem.write(WG_SELF + 0xB6, 1, case["kind_flag"])
        mem.put_bytes(WG_SEARCH, case["search_key"])
        for i, word in enumerate(case["req_time"]):
            mem.write(WG_DATE_IN + 4 * i, 4, word & M32)
        mem.write(WG_CTX, 8, 0x0C0FFEE000000000 + (case["locked_amount"] & 0xFFFF))
        mem.statics[WG_FLAG_WORD] = case.get("log_flag", 0)

        records = {}
        for dk, frac_bits, dep_time in case["depositors"]:
            rec = bytearray(0x30)
            struct.pack_into("<Q", rec, 0, frac_bits & M64)
            struct.pack_into("<3I", rec, 0x24, dep_time[0] & M32, dep_time[1] & M32, dep_time[2] & M32)
            records[dk] = bytes(rec)

        entries = sorted(records.items(), key=lambda kv: kv[0])
        if case["store"] == "deque":
            cap = max(len(entries) + 3, case.get("cap", 8))
            head = case.get("head", 0) % cap
            for idx, (dk, rec) in enumerate(entries):
                phys = (head + idx) % cap
                at = WG_RING + 72 * phys
                mem.put_bytes(at, dk + bytes(4))
                mem.put_bytes(at + 0x18, rec)
            mem.write(WG_SELF + 0x50, 8, cap)
            mem.write(WG_SELF + 0x58, 8, WG_RING)
            mem.write(WG_SELF + 0x60, 8, head)
            mem.write(WG_SELF + 0x68, 8, len(entries))
        else:
            dkeys = [k for k, _ in entries]
            if dkeys:
                mh = case.get("map_height", 0 if len(dkeys) <= 11 else 1)
                shape = split_tree(dkeys, mh, lcg(case.get("seed", 2) + 7))
                mroot = self._build_map(shape, records, 0, 0)
            else:
                mh, mroot = 0, 0
            mem.write(WG_SELF + 0x50, 8, TREE_NICHE)
            mem.write(WG_SELF + 0x58, 8, mroot)
            mem.write(WG_SELF + 0x60, 8, mh)
            mem.write(WG_SELF + 0x68, 8, len(entries))

        regs = {
            x.RDI: WG_OUT,
            x.RSI: WG_SELF,
            x.RDX: WG_SEARCH,
            x.RCX: case["mode"] & M64,
            x.R8: case["requested_amount"] & M64,
            x.R9: WG_DATE_IN,
        }
        res = self.run(WG_START, regs, stack=(case["mode2"] & M64, case["min_remaining"] & M64, WG_CTX))
        if res != WG_OUT:
            raise x.Halt("bad sret return")
        tag = mem.read(WG_OUT, 2)
        raw = mem.bytes_at(WG_OUT, 0x40)

        # Compute expected vault equity sum from the same inputs to cross-check
        total = case["vault_own_equity"]
        if case["vault_tag"] == 2:
            for _, ce in case["children"]:
                g = total + ce
                if g > I64_MAX:
                    total = I64_MAX
                elif g < I64_MIN:
                    total = I64_MIN
                else:
                    total = g

        if tag == WG_SUCCESS_TAG:
            kind, fbits, taken_u, ratio_u = (
                int.from_bytes(raw[o:o + 8], "little") for o in (8, 0x10, 0x18, 0x20)
            )
            shown = "-" if fbits == x.POISON else "%#018x" % fbits
            return ("ok", "-", str(kind), shown, str(sgn(taken_u)), "%#018x" % ratio_u, str(total), str(self.overflows))
        if tag not in WG_ERROR_TAGS:
            raise x.Halt(f"unexpected tag {tag:#x}")
        return ("err", hex(tag), "-", "-", "-", "-", str(total), str(self.overflows))


def wg_base_case(**kw):
    vk = key_u64(100)
    sk = key_u64(200)
    dk = key_u64(300)
    c = {
        "name": "base",
        "vault_tag": 0,
        "store": "deque",
        "vault_key": vk,
        "self_key": sk,
        "search_key": dk,
        "children": [],
        "vault_own_equity": 100_000_000_000,  # $100,000
        "depositors": [(dk, bits64(0.5), (1000, 100, 500))],
        "lock_bits": bits64(86400.0),
        "req_time": (1001, 100, 500),
        "mode": 1,
        "requested_amount": 10_000_000_000,  # $10,000 (ratio = 0.1)
        "available_amount": 50_000_000_000,
        "mode2": 0,
        "min_remaining": 0,
        "locked_amount": 20_000_000_000,
        "kind_flag": 0,
        "log_flag": 0,
        "head": 0,
        "cap": 8,
        "seed": 1,
    }
    c.update(kw)
    return c


def withdraw_cases():
    vk, sk, dk = key_u64(100), key_u64(200), key_u64(300)
    # 16-byte prefix collision keys
    pref_a = bytes([0xAA] * 16 + [0x00, 0x00, 0x00, 0x01])
    pref_b = bytes([0xAA] * 16 + [0x00, 0x00, 0x00, 0x02])
    cases = [
        # Error 0xA: non-positive vault equity
        wg_base_case(name="err_0a_zero", vault_own_equity=0),
        wg_base_case(name="err_0a_neg", vault_own_equity=-1),
        wg_base_case(name="err_0a_parent_neg_sum", vault_tag=2, vault_own_equity=10,
                     children=[(key_u64(1), -20)], store="btree"),
        wg_base_case(name="err_0a_parent_sat_min", vault_tag=2, vault_own_equity=I64_MIN + 5,
                     children=[(key_u64(1), -100)], store="btree"),
        # Error 0xB: missing depositor (both deque and btree, including 16-byte prefix collision)
        wg_base_case(name="err_0b_deque_empty", depositors=[]),
        wg_base_case(name="err_0b_btree_empty", store="btree", depositors=[]),
        wg_base_case(name="err_0b_prefix_collision_deque", search_key=pref_b,
                     depositors=[(pref_a, bits64(0.5), (1000, 0, 0))]),
        wg_base_case(name="err_0b_prefix_collision_btree", store="btree", search_key=pref_b,
                     depositors=[(pref_a, bits64(0.5), (1000, 0, 0))]),
        # Error 0xC: lockup not expired (days, secs, nanos boundaries + date overflow fallback + duration sat)
        wg_base_case(name="err_0c_day_short", req_time=(1000, 86399, 999999999)),
        wg_base_case(name="err_0c_sec_short", req_time=(1001, 99, 999999999)),
        wg_base_case(name="err_0c_nano_short", req_time=(1001, 100, 499)),
        wg_base_case(name="ok_exact_unlock", req_time=(1001, 100, 500)),
        wg_base_case(name="ok_day_carry", depositors=[(dk, bits64(0.5), (1000, 86390, 900_000_000))],
                     lock_bits=bits64(15.2), req_time=(1001, 6, 100_000_000)),
        wg_base_case(name="err_0c_day_carry_short", depositors=[(dk, bits64(0.5), (1000, 86390, 900_000_000))],
                     lock_bits=bits64(15.2), req_time=(1001, 6, 99_999_999)),
        wg_base_case(name="err_0c_date_overflow_latest", depositors=[(dk, bits64(0.5), (0x00FFFFF0, 100, 0))],
                     lock_bits=bits64(86400.0 * 100), req_time=(0x01000000, 0, 0)),
        wg_base_case(name="err_0c_dur_sat_i64max", lock_bits=bits64(1e12), req_time=(1_000_000, 0, 0)),
        # Tag 1 bypasses lockup (including upper-32 bits non-zero -> tag as u32 == 1)
        wg_base_case(name="ok_tag1_bypass_lock", vault_tag=1, req_time=(0, 0, 0)),
        wg_base_case(name="ok_tag1_upper_bits", vault_tag=(5 << 32) | 1, req_time=(0, 0, 0)),
        # Error 0xE: ratio out of range (ratio > frac, ratio < 1e-8, log_flag=0 and 1, mode=0 and 1)
        wg_base_case(name="err_0e_ratio_gt_frac", requested_amount=50_000_000_001, log_flag=0),
        wg_base_case(name="err_0e_ratio_gt_frac_logged", requested_amount=50_000_000_001, log_flag=1),
        wg_base_case(name="ok_ratio_eq_frac", requested_amount=50_000_000_000),
        wg_base_case(name="err_0e_ratio_lt_min", requested_amount=999, vault_own_equity=100_000_000_000,
                     mode=0, available_amount=999, log_flag=1),
        wg_base_case(name="ok_ratio_eq_min", requested_amount=1_000, vault_own_equity=100_000_000_000,
                     depositors=[(dk, bits64(1e-7), (1000, 100, 500))], available_amount=1_000),
        wg_base_case(name="err_0e_mode0_zero_avail", mode=0, available_amount=0, log_flag=1),
        wg_base_case(name="err_0e_mode2_uses_avail", mode=2, requested_amount=10_000_000_000, available_amount=0),
        # Error 0x2A: remaining below dust ($5 = 5_000_000)
        wg_base_case(name="err_2a_dust_1", requested_amount=50_000_000_000 - 1),
        wg_base_case(name="err_2a_dust_max", requested_amount=50_000_000_000 - 4_999_999),
        wg_base_case(name="ok_dust_exact_5m", requested_amount=50_000_000_000 - 5_000_000),
        wg_base_case(name="ok_limit_inf_clamped_zero", vault_own_equity=100_000_000_000,
                     depositors=[(dk, bits64(1e308), (1000, 100, 500))], requested_amount=10_000_000_000),
        wg_base_case(name="ok_limit_finite_clamp_hi", vault_own_equity=100_000_000_000,
                     depositors=[(dk, bits64(1e12), (1000, 100, 500))], requested_amount=10_000_000_000),
        wg_base_case(name="ok_taken_finite_clamp_hi", vault_own_equity=10,
                     depositors=[(dk, bits64(1e20), (1000, 100, 500))],
                     requested_amount=(1 << 64) - 1, available_amount=(1 << 64) - 1, locked_amount=0),
        wg_base_case(name="ok_leader_diff_finite_clamp_hi", search_key=sk, vault_own_equity=100_000_000_000,
                     depositors=[(sk, bits64(1e12), (1000, 100, 500))],
                     requested_amount=10_000_000_000, available_amount=50_000_000_000),
        # Error 0xD: amount > available
        wg_base_case(name="err_0d_exceeds_avail", requested_amount=10_000_000_001, available_amount=10_000_000_000),
        wg_base_case(name="ok_eq_avail", requested_amount=10_000_000_000, available_amount=10_000_000_000),
        # Leader self-withdrawal checks: 0xF (slack) and 0x10 (min remaining $100)
        wg_base_case(name="err_0f_leader_slack", search_key=sk,
                     depositors=[(sk, bits64(0.10), (1000, 100, 500))],
                     requested_amount=6_000_000_000, available_amount=10_000_000_000),
        wg_base_case(name="ok_leader_slack_edge", search_key=sk,
                     depositors=[(sk, bits64(0.3), (1000, 100, 500))],
                     requested_amount=20_000_000_000, available_amount=30_000_000_000),
        wg_base_case(name="err_0f_leader_slack_1ulp_below", search_key=sk,
                     depositors=[(sk, 0x3FE0CCCCC76E6914, (1000, 100, 500))],
                     requested_amount=50_000_000_000, available_amount=60_000_000_000),
        wg_base_case(name="ok_leader_slack_1ulp_above", search_key=sk,
                     depositors=[(sk, 0x3FE0CCCCC76E6915, (1000, 100, 500))],
                     requested_amount=50_000_000_000, available_amount=60_000_000_000),
        wg_base_case(name="err_10_leader_min_rem", search_key=sk,
                     vault_own_equity=1_000_000_000,  # $1000
                     depositors=[(sk, bits64(0.5), (1000, 100, 500))],
                     requested_amount=400_000_001, available_amount=500_000_000),  # rem = 99_999_999 < 100M
        wg_base_case(name="err_10_leader_f64_trunc", search_key=sk,
                     vault_own_equity=1_000_000_000,
                     depositors=[(sk, bits64(0.5), (1000, 100, 500))],
                     requested_amount=400_000_000, available_amount=500_000_000),  # (0.5 - 0.4)*1e9 truncates to 99_999_999
        wg_base_case(name="ok_leader_min_rem_exact", search_key=sk,
                     vault_own_equity=800_000_000,
                     depositors=[(sk, bits64(0.5), (1000, 100, 500))],
                     requested_amount=300_000_000, available_amount=400_000_000),  # (0.5 - 0.375)*8e8 == 100M exact
        wg_base_case(name="err_10_leader_inf_diff", search_key=sk,
                     vault_own_equity=1_000_000_000,
                     depositors=[(sk, bits64(1e308), (1000, 100, 500))],
                     requested_amount=100_000_000, available_amount=500_000_000),
        # Error 0x11F: enforce_min_remaining (mode2 == 1 vs 0 vs 2, signed compare)
        wg_base_case(name="err_11f_below_min_rem", mode2=1, min_remaining=90_000_000_001),
        wg_base_case(name="ok_min_rem_exact", mode2=1, min_remaining=90_000_000_000),
        wg_base_case(name="ok_min_rem_neg_signed", mode2=1, min_remaining=-1000),
        wg_base_case(name="ok_mode2_eq_2_ignored", mode2=2, min_remaining=I64_MAX),
        # Tail admitted variants: taken <= locked (b6=0, b6=1), taken > locked (ratio <= 0.2, ratio > 0.2)
        wg_base_case(name="ok_locked_eq_b6_0", locked_amount=10_000_000_000, kind_flag=0),
        wg_base_case(name="ok_locked_eq_b6_1", locked_amount=10_000_000_000, kind_flag=1),
        wg_base_case(name="ok_gt_locked_floor_02", locked_amount=9_999_999_999, requested_amount=10_000_000_000),
        wg_base_case(name="ok_gt_locked_above_02", locked_amount=9_999_999_999, requested_amount=25_000_000_000),
        wg_base_case(name="ok_gt_locked_eq_02", locked_amount=9_999_999_999, requested_amount=20_000_000_000),
        # Parent child-walk B-trees: height 0, 1, 2, overflow saturation up/down
        wg_base_case(name="ok_parent_h0", vault_tag=2, vault_own_equity=10_000_000_000,
                     children=[(key_u64(i), 10_000_000_000) for i in range(1, 10)],
                     set_height=0, store="deque", head=5, cap=16),
        wg_base_case(name="ok_parent_h1_sat_max", vault_tag=2, vault_own_equity=I64_MAX - 100,
                     children=[(key_u64(i), 500) for i in range(1, 20)],
                     set_height=1, store="btree",
                     depositors=[(key_u64(i * 10), bits64(0.5), (1000, 100, 500)) for i in range(1, 35)],
                     search_key=key_u64(300), map_height=1,
                     requested_amount=100_000_000_000_000, available_amount=100_000_000_000_000),
        wg_base_case(name="ok_parent_h2_and_btree_h2", vault_tag=2, vault_own_equity=1_000_000_000,
                     children=[(key_u64(i), 1_000_000_000) for i in range(1, 70)],
                     set_height=2, store="btree",
                     depositors=[(key_u64(i * 3), bits64(0.4), (1000, 100, 500)) for i in range(1, 70)],
                     search_key=key_u64(150), map_height=2,
                     requested_amount=5_000_000_000, available_amount=20_000_000_000),
        # Deque wrapped-ring binary search edges (first, middle, last, missing low/mid/high)
        wg_base_case(name="ok_deque_wrap_first", store="deque", head=7, cap=10,
                     depositors=[(key_u64(i * 10), bits64(0.5), (1000, 100, 500)) for i in range(1, 8)],
                     search_key=key_u64(10)),
        wg_base_case(name="ok_deque_wrap_last", store="deque", head=7, cap=10,
                     depositors=[(key_u64(i * 10), bits64(0.5), (1000, 100, 500)) for i in range(1, 8)],
                     search_key=key_u64(70)),
        wg_base_case(name="err_0b_deque_wrap_missing_mid", store="deque", head=7, cap=10,
                     depositors=[(key_u64(i * 10), bits64(0.5), (1000, 100, 500)) for i in range(1, 8)],
                     search_key=key_u64(45)),
    ]

    # Seeded pseudo-random cases across both stores, all tags, modes, edge proportions
    rng = lcg(0x115_44AB4A0)
    for idx in range(160):
        r = lambda: next(rng)
        store = "deque" if (r() & 1) else "btree"
        vtag = [0, 0, 1, 2, 2, 3][r() % 6]
        own_eq = sgn(r()) % 500_000_000_000 if (r() % 8) else (r() % 200_000_000_000)
        if r() % 10 != 0:
            own_eq = abs(own_eq) + 1_000_000
        n_children = (r() % 18) if vtag == 2 else (r() % 3)
        children = [(key_u64(1000 + i * 7), (sgn(r()) % 50_000_000_000)) for i in range(n_children)]
        if n_children > 0 and r() % 5 == 0:
            children[0] = (children[0][0], I64_MAX - 10)
        n_deps = 1 + (r() % (20 if store == "btree" else 12))
        dkeys = [key_u64(2000 + i * 11) for i in range(n_deps)]
        is_self = (r() % 4 == 0)
        self_k = dkeys[r() % n_deps] if is_self else key_u64(99999)
        search_k = self_k if is_self else (dkeys[r() % n_deps] if (r() % 8 != 0) else key_u64(88888))
        depositors = []
        for k in dkeys:
            frac = [0.05, 0.1, 0.25, 0.5, 0.8, 1.0, 1e-6][r() % 7]
            dday = 1000 + (r() % 5)
            dsec = r() % 86400
            dnano = r() % 1_000_000_000
            depositors.append((k, bits64(frac), (dday, dsec, dnano)))
        lock_secs = [0.0, 20.0, 3600.0, 86400.0][r() % 4]
        req_day = 1000 + (r() % 8)
        req_sec = r() % 86400
        req_nano = r() % 1_000_000_000
        mode = [0, 1, 1, 1, 2][r() % 5]
        avail = (r() % 300_000_000_000) + 1000
        req_amt = (r() % 300_000_000_000) + 1000
        mode2 = [0, 1, 1, 2][r() % 4]
        min_rem = (sgn(r()) % 200_000_000_000)
        locked = (sgn(r()) % 200_000_000_000)
        b6 = r() & 1
        cases.append({
            "name": f"rand_{idx:03d}",
            "vault_tag": vtag,
            "store": store,
            "vault_key": key_u64(500 + idx),
            "self_key": self_k,
            "search_key": search_k,
            "children": children,
            "vault_own_equity": own_eq,
            "depositors": depositors,
            "lock_bits": bits64(lock_secs),
            "req_time": (req_day, req_sec, req_nano),
            "mode": mode,
            "requested_amount": req_amt,
            "available_amount": avail,
            "mode2": mode2,
            "min_remaining": min_rem,
            "locked_amount": locked,
            "kind_flag": b6,
            "log_flag": r() & 1,
            "head": r() % 16,
            "cap": n_deps + 4,
            "seed": idx + 10,
        })
    return cases


def withdraw_rows(image, patches=None, sink=None):
    rig = WithdrawRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for case in withdraw_cases():
        outcome, err_code, kind, shown, taken, ratio_bits, veq, ovf = rig.eval_case(case)
        ch_str = ",".join(f"{ck.hex()}={ce}" for ck, ce in case["children"]) or "-"
        dep_parts = []
        for dk, fbits, dtime in case["depositors"]:
            u_day, u_sec, u_nano = compute_unlock(dtime, case["lock_bits"], rig.latest)
            dep_parts.append(f"{dk.hex()}:{fbits:#018x}:{u_day}:{u_sec}:{u_nano}")
        dep_str = ",".join(dep_parts) or "-"
        rt = case["req_time"]
        rt_str = f"{sgn(rt[0], 32)}:{rt[1]}:{rt[2]}"
        yield "\t".join([
            case["name"],
            str(case["vault_tag"]),
            case["store"],
            case["vault_key"].hex(),
            case["self_key"].hex(),
            case["search_key"].hex(),
            ch_str,
            str(case["vault_own_equity"]),
            dep_str,
            rt_str,
            str(case["mode"]),
            str(case["requested_amount"]),
            str(case["available_amount"]),
            str(case["mode2"]),
            str(case["min_remaining"]),
            str(case["locked_amount"]),
            str(case["kind_flag"]),
            outcome,
            err_code,
            kind,
            shown,
            taken,
            ratio_bits,
            veq,
            ovf,
        ])


WG_CONTROLS = (
    (0x44AB4F9, 0x02, 0x03),  # parent vault_tag == 2 check
    (0x44AB76F, 0x8E, 0x8C),  # base <= 0 (jle -> jl)
    (0x44AB8CC, 0x01, 0x03),  # vault_tag == 1 lockup bypass
    (0x44AB969, 0x76, 0x77),  # date carry range (jbe -> ja)
    (0x44ABA0D, 0x73, 0x77),  # unlock nanos >= (jae -> ja)
    (0x44ABB9F, 0x87, 0x83),  # ratio > frac (ja -> jae)
    (0x44ABBB1, 0x87, 0x83),  # MIN_WITHDRAW_RATIO > ratio (ja -> jae)
    (0x44ABC5C, 0x4C, 0x4B),  # 5_000_000 excess dust threshold immediate
    (0x44ABC6C, 0x87, 0x83),  # amount > available (ja -> jae)
    (0x44ABCA7, 0x84, 0x85),  # leader self-withdrawal check (je -> jne)
    (0x44ABD65, 0x76, 0x77),  # leader slack check (jbe -> ja)
    (0x44ABE63, 0x8D, 0x8F),  # leader min remaining 100M (jge -> jg)
    (0x44ABCFD, 0x01, 0x02),  # mode2 == 1 enforce_min_remaining
    (0x44ABD1C, 0x8C, 0x8E),  # left < min_remaining (jl -> jle)
    (0x44ABD25, 0x01, 0x03),  # bypass_lock tail tag == 1
    (0x44ABDA0, 0x7E, 0x7C),  # taken <= locked (jle -> jl)
    (0x44ABDF5, 0x00, 0x01),  # kind_flag (always_close_on_withdraw) byte compare
)


# --------------------------------------------------------------------------- Section 2: deposit_move_core (0x44ae810)
DM_START, DM_END = 0x44AE810, 0x44AF2E1
COND_A_START, COND_A_END = 0x421A3C0, 0x421A51B
COND_B_START, COND_B_END = 0x421A520, 0x421A67B
RATIO_START, RATIO_END = 0x14CA350, 0x14CA3E4

DM_CALL_VALUE = 0x44A9430
DM_CALL_SETTLE = 0x44AD9E0
DM_CALL_CREDIT = 0x4472EA0
DM_CALL_LOG = 0x44E0810

DM_SLOT_AVAIL = 0x64E5078
DM_SLOT_DEBIT = 0x64E7170
DM_SLOT_COND_A = 0x64E6A80
DM_SLOT_COND_B = 0x64E5AE8
DM_SLOT_MEMCMP = 0x64DFB50
DM_SLOT_OVF = 0x64E4EA8
DM_SLOT_PANIC = 0x64DF830
DM_SLOT_PANIC_FMT = 0x64DF6A0
DM_SLOT_RATIO = 0x64E0058
DM_MARK_BASE = 0x7800000000

DM_OUT = x.HEAP_BASE + 0x100
DM_VAULT = x.HEAP_BASE + 0x1000
DM_CTX = x.HEAP_BASE + 0x1200
DM_KEY = x.HEAP_BASE + 0x1800
DM_AUX = x.HEAP_BASE + 0x1820
DM_CLO = x.HEAP_BASE + 0x1840
DM_RING = x.HEAP_BASE + 0x1900
DM_ARENA_BASE = x.HEAP_BASE + 0x3000
DM_USED = 0x98000
DM_ERR_HEAD = 0x8000000000000019
DM_OK_HEAD = 0x8000000000000004
DM_ERROR_TAGS = (0x02, 0x09, 0x16, 0x17, 0x2D)

DM_CONSTANTS = (
    (0x4599A0, 8, bits64(1_000_000.0)),
    (0x459920, 8, bits64(1e-7)),
    (0x459038, 8, bits64(0.05)),
    (0x458FA0, 8, bits64(-1e-15)),
    (0x459BA0, 8, bits64(1e-15)),
)

PROTECTED_A = [
    bytes.fromhex(h) for h in (
        "2e3d94f0562703b25c83308a05046ddaf9a8dd14",
        "b0a55f13d22f66e6d495ac98113841b2326e9540",
        "5e177e5e39c0f4e421f5865a6d8beed8d921cb70",
        "2ed5c4484ea3ff8b57d5f2fb152a40d9f2b68308",
        "6a8750a4cccffdb394a7bbe9d4d0dcef23fb1417",
        "d0761c281945ec084d324415bb0606be2c8df382",
        "cbf4dfba8cdf9558e81553b08f0d7c910b8c4e90",
        "4fbe634d3328b1d56f105b887ed25dcb2c71b88d",
    )
]

PROTECTED_B = [
    bytes.fromhex(h) for h in (
        "010461c14e146ac35fe42271bdc1134ee31c703a",
        "31ca8395cf837de08b24da3f660e77761dfb974b",
        "768484f7e2ebb675c57838366c02ae99ba2a9b08",
        "c64cc00b46101bd40aa1c3121195e85c0b0918d8",
        "07bed5c08306e026797e5ea93c293abc5673c2ad",
        "93e2551d821dda1080a372f0b04b86468320333d",
        "a15099a30bbf2e68942d6f4c43d70d04faeab0a0",
        "dfc24b077bc1425ad1dea75bcb6f8158e10df303",
    )
]

DM_HEADER = (
    "case\traw_mode\tpolicy_byte\tbypass_r9\tstore\tvault\tleader\tdepositor\tamount\t"
    "available\tglobal_balance\taux\tchildren\tvault_own_equity\tentries\toutcome\t"
    "err_code\tamount_usd_bits\tout_vault\tvault_equity_before\toverflows\tfinal_balance\t"
    "final_u64\tfinal_i64\tfinal_mid\tfinal_aux"
)


def rip_lea_target(image, va):
    row = x.decode(lambda a, n: image.blob[image.offset(a):image.offset(a) + n], va)
    return row.b[4] & M64


class MoveRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset({DEQ_START, COND_A_START, COND_B_START, RATIO_START})
        self.calls = {
            DM_CALL_VALUE: self.on_value,
            DM_CALL_SETTLE: self.on_settle,
            DM_CALL_CREDIT: self.on_credit,
            DM_CALL_LOG: self.on_log,
        }
        rel = image.relative()
        for slot, want in (
            (DM_SLOT_COND_A, COND_A_START),
            (DM_SLOT_COND_B, COND_B_START),
            (DM_SLOT_RATIO, RATIO_START),
        ):
            if rel.get(slot) != want:
                raise x.EvidenceError(f"move slot {slot:#x} moved")
            self.memory.statics[slot] = want

        hooks = {
            DM_SLOT_AVAIL: self.on_avail,
            DM_SLOT_DEBIT: self.on_debit,
            DM_SLOT_MEMCMP: self.on_memcmp,
            DM_SLOT_OVF: self.on_ovf,
            DM_SLOT_PANIC: self.on_panic,
            DM_SLOT_PANIC_FMT: self.on_panic_fmt,
        }
        for slot, hook in hooks.items():
            self.memory.statics[slot] = DM_MARK_BASE + slot
            self.slots[DM_MARK_BASE + slot] = hook

        self.ovf_by_loc_post_debit = {
            rip_lea_target(image, 0x44AF152): "balance-sub",
            rip_lea_target(image, 0x44AF181): "balance-add",
            rip_lea_target(image, 0x44AF19C): "entry-u64",
            rip_lea_target(image, 0x44AF1D7): "entry-i64",
        }
        self.ovf_leader_total_loc = rip_lea_target(image, 0x44AF206)
        self.entry_missing_loc = rip_lea_target(image, 0x44AF2AD)

    def _alloc(self, size):
        at = self.arena
        self.arena += (size + 15) & ~15
        if self.arena > x.HEAP_BASE + DM_USED:
            raise x.Halt("move arena exhausted")
        return at

    def on_value(self, m):
        key = bytes(m.memory.bytes_at(m.regs[x.RSI], 20))
        m.regs[x.RAX] = self.equity_map[key] & M64

    def on_settle(self, m):
        # Verify vault_equity_before passed in RCX and amount in RDX
        self.settle_vault_eq = sgn(m.regs[x.RCX])

    def on_credit(self, m):
        pass

    def on_log(self, m):
        pass

    def on_avail(self, m):
        m.regs[x.RAX] = self.available & M64

    def on_debit(self, m):
        self.debit_called = True

    def on_memcmp(self, m):
        if m.regs[x.RDX] != 20:
            raise x.Halt("bad memcmp len")
        a = bytes(m.memory.bytes_at(m.regs[x.RDI], 20))
        b = bytes(m.memory.bytes_at(m.regs[x.RSI], 20))
        m.regs[x.RAX] = memcmp20(a, b)

    def on_ovf(self, m):
        loc = m.regs[x.RSI]
        if self.debit_called:
            self.overflows.append(self.ovf_by_loc_post_debit[loc])
        elif loc == self.ovf_leader_total_loc:
            self.overflows.append("leader-total")
        else:
            self.overflows.append("vault-sum")

    def on_panic(self, m):
        if m.regs[x.RDI] == self.entry_missing_loc:
            raise x.Panicked("missing")
        raise x.Panicked(f"panic-{m.regs[x.RDI]:#x}")

    def on_panic_fmt(self, m):
        raise x.Panicked("neg")

    def _build_set(self, shape, parent, index):
        keys, children = shape
        node = self._alloc(0x148)
        self.memory.write(node, 8, parent)
        self.memory.write(node + 0xE4, 2, index)
        self.memory.write(node + 0xE6, 2, len(keys))
        for pos, k in enumerate(keys):
            self.memory.put_bytes(node + 8 + 20 * pos, k)
        if children is not None:
            for pos, ch in enumerate(children):
                self.memory.write(node + 0xE8 + 8 * pos, 8, self._build_set(ch, node, pos))
        return node

    def _build_map(self, shape, records, parent, index, where):
        keys, children = shape
        node = self._alloc(0x360)
        self.memory.write(node + 0x210, 8, parent)
        self.memory.write(node + 0x2F4, 2, index)
        self.memory.write(node + 0x2F6, 2, len(keys))
        for pos, k in enumerate(keys):
            self.memory.put_bytes(node + 0x218 + 20 * pos, k)
            rec_addr = node + 0x30 * pos
            self.memory.put_bytes(rec_addr, records[k])
            where[k] = rec_addr
        if children is not None:
            for pos, ch in enumerate(children):
                self.memory.write(node + 0x2F8 + 8 * pos, 8, self._build_map(ch, records, node, pos, where))
        return node

    def eval_case(self, case):
        mem = self.memory
        mem.reset(DM_USED)
        self.xmm = [x.POISON | (x.POISON << 64)] * 16
        mem.put_bytes(DM_OUT, bytes(0x30 * [0xA5]))
        self.arena = DM_ARENA_BASE
        self.overflows = []
        self.debit_called = False
        self.settle_vault_eq = None
        self.equity_map = {case["vault"]: case["vault_own_equity"]}
        for ck, ce in case["children"]:
            self.equity_map[ck] = ce
        self.available = case["available"]

        mem.write(DM_VAULT + 0x00, 8, case["raw_mode"] & M64)
        child_keys = [ck for ck, _ in case["children"]]
        if child_keys:
            ch_h = case.get("set_height", 0 if len(child_keys) <= 11 else 1)
            shape = split_tree(child_keys, ch_h, lcg(case.get("seed", 1)))
            root = self._build_set(shape, 0, 0)
            mem.write(DM_VAULT + 0x08, 8, root)
            mem.write(DM_VAULT + 0x10, 8, ch_h)
            mem.write(DM_VAULT + 0x18, 8, len(child_keys))
        else:
            mem.write(DM_VAULT + 0x08, 8, 0)
            mem.write(DM_VAULT + 0x10, 8, 0)
            mem.write(DM_VAULT + 0x18, 8, 0)

        mem.put_bytes(DM_VAULT + 0x8C, case["vault"])
        mem.put_bytes(DM_VAULT + 0xA0, case["leader"])
        mem.write(DM_VAULT + 0xB5, 1, case["policy_byte"] & 0xFF)

        mem.write(DM_CTX + 0x4A8, 8, case["global_balance"] & M64)
        mem.put_bytes(DM_KEY, case["depositor"])
        mem.put_bytes(DM_AUX, case["aux"])
        mem.write(DM_CLO + 0x00, 8, DM_CTX)
        mem.write(DM_CLO + 0x08, 8, 0x11111111)
        mem.write(DM_CLO + 0x10, 8, 0x22222222)

        records = {}
        for ek, wbits, u64_v, i64_v, mid, eaux in case["entries"]:
            rec = bytearray(0x30)
            struct.pack_into("<QQq", rec, 0, wbits & M64, u64_v & M64, i64_v)
            rec[0x18:0x24] = mid
            rec[0x24:0x30] = eaux
            records[ek] = bytes(rec)

        where = {}
        entries = sorted(records.items(), key=lambda kv: kv[0])
        if case["store"] == "deque":
            cap = max(len(entries) + 3, case.get("cap", 8))
            head = case.get("head", 0) % cap
            for idx, (ek, rec) in enumerate(entries):
                phys = (head + idx) % cap
                at = DM_RING + 0x48 * phys
                mem.put_bytes(at, ek + bytes(4))
                mem.put_bytes(at + 0x18, rec)
                where[ek] = at + 0x18
            mem.write(DM_VAULT + 0x50, 8, cap)
            mem.write(DM_VAULT + 0x58, 8, DM_RING)
            mem.write(DM_VAULT + 0x60, 8, head)
            mem.write(DM_VAULT + 0x68, 8, len(entries))
        else:
            ekeys = [k for k, _ in entries]
            if ekeys:
                mh = case.get("map_height", 0 if len(ekeys) <= 11 else 1)
                shape = split_tree(ekeys, mh, lcg(case.get("seed", 2) + 19))
                mroot = self._build_map(shape, records, 0, 0, where)
            else:
                mh, mroot = 0, 0
            mem.write(DM_VAULT + 0x50, 8, TREE_NICHE)
            mem.write(DM_VAULT + 0x58, 8, mroot)
            mem.write(DM_VAULT + 0x60, 8, mh)
            mem.write(DM_VAULT + 0x68, 8, len(entries))

        regs = {
            x.RDI: DM_OUT,
            x.RSI: DM_VAULT,
            x.RDX: DM_KEY,
            x.RCX: case["amount"] & M64,
            x.R8: DM_AUX,
            x.R9: case["bypass_r9"] & M64,
        }
        try:
            res = self.run(DM_START, regs, stack=(DM_CLO,))
        except x.Panicked as p:
            tag = str(p)
            if tag == "neg":
                return ("panic_neg", "-", "-", "-", "-", "-", "-", "-", "-", "-", "-")
            if tag == "missing":
                return ("panic_missing", "-", "-", "-", "-", "-", "-", "-", "-", "-", "-")
            raise

        if res != DM_OUT:
            raise x.Halt("bad move sret return")
        head_word = mem.read(DM_OUT, 8)
        if head_word == DM_ERR_HEAD:
            code = mem.read(DM_OUT + 0x10, 2)
            if code not in DM_ERROR_TAGS:
                raise x.Halt(f"unexpected move err {code:#x}")
            return ("err", hex(code), "-", "-", "-", "-", "-", "-", "-", "-", "-")
        if head_word != DM_OK_HEAD:
            raise x.Halt(f"unexpected move head {head_word:#x}")
        amt_bits = mem.read(DM_OUT + 8, 8)
        out_vault = bytes(mem.bytes_at(DM_OUT + 0x10, 20)).hex()
        final_bal = sgn(mem.read(DM_CTX + 0x4A8, 8))
        rec_at = where[case["depositor"]]
        final_u64 = mem.read(rec_at + 0x08, 8)
        final_i64 = sgn(mem.read(rec_at + 0x10, 8))
        final_mid = bytes(mem.bytes_at(rec_at + 0x18, 12)).hex()
        final_aux = bytes(mem.bytes_at(rec_at + 0x24, 12)).hex()
        ovf_str = ",".join(self.overflows) if self.overflows else "-"
        return (
            "ok", "-", "%#018x" % amt_bits, out_vault, str(self.settle_vault_eq),
            ovf_str, str(final_bal), str(final_u64), str(final_i64), final_mid, final_aux,
        )


def dm_base_case(**kw):
    vk = key_u64(100)
    lk = key_u64(200)
    dk = key_u64(300)
    mid_l = bytes(range(1, 13))
    mid_d = bytes(range(0x11, 0x1D))
    old_aux = bytes(range(0x21, 0x2D))
    new_aux = bytes(range(0xA1, 0xAD))
    c = {
        "name": "base",
        "raw_mode": 0,
        "policy_byte": 1,
        "bypass_r9": 0,
        "store": "deque",
        "vault": vk,
        "leader": lk,
        "depositor": dk,
        "amount": 10_000_000_000,
        "available": 50_000_000_000,
        "global_balance": 100_000_000_000,
        "aux": new_aux,
        "children": [],
        "vault_own_equity": 100_000_000_000,
        "entries": [
            (lk, bits64(0.2), 20_000_000_000, 20_000_000_000, mid_l, old_aux),
            (dk, bits64(0.1), 5_000_000_000, 5_000_000_000, mid_d, old_aux),
        ],
        "head": 0,
        "cap": 8,
        "seed": 1,
    }
    c.update(kw)
    return c


def deposit_cases():
    vk, lk, dk = key_u64(100), key_u64(200), key_u64(300)
    mid_l, mid_d = bytes(range(1, 13)), bytes(range(0x11, 0x1D))
    old_aux = bytes(range(0x21, 0x2D))
    cases = [
        # Gate 1 (0x16) and Gate 2 (0x17) + precedence + 64-bit vs 32-bit mode
        dm_base_case(name="err_16_mode1_nonleader", raw_mode=1),
        dm_base_case(name="err_16_beats_17", raw_mode=1, policy_byte=0),
        dm_base_case(name="ok_mode1_leader", raw_mode=1, policy_byte=0, depositor=lk),
        dm_base_case(name="ok_mode_upper32_1_skips_gate1_and_leader_check",
                     raw_mode=(1 << 32) | 1, entries=[(dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_17_policy0_nonleader", policy_byte=0),
        dm_base_case(name="ok_policy0_leader", policy_byte=0, depositor=lk),
        # Negative vault equity: 0x09 vs PROTECTED_VAULT_SET_A (all 8 + 1-bit flip)
        dm_base_case(name="err_09_neg_equity", vault_own_equity=-1),
        dm_base_case(name="err_09_neg_child_sum", raw_mode=2, vault_own_equity=5,
                     children=[(key_u64(1), -10)], store="btree"),
    ]
    for i, pa in enumerate(PROTECTED_A):
        cases.append(dm_base_case(name=f"ok_prot_a_{i}", vault=pa, vault_own_equity=-500, bypass_r9=1))
    flip_a0 = bytearray(PROTECTED_A[0]); flip_a0[0] ^= 1
    flip_a7 = bytearray(PROTECTED_A[7]); flip_a7[19] ^= 1
    cases.append(dm_base_case(name="err_09_prot_a0_head_flip", vault=bytes(flip_a0), vault_own_equity=-1, bypass_r9=1))
    cases.append(dm_base_case(name="err_09_prot_a7_tail_flip", vault=bytes(flip_a7), vault_own_equity=-1, bypass_r9=1))

    # Protected set B (all 8 + 1-bit flip)
    for i, pb in enumerate(PROTECTED_B):
        cases.append(dm_base_case(name=f"ok_prot_b_{i}", vault=pb,
                                  entries=[(dk, bits64(0.1), 1, 1, mid_d, old_aux)]))
    flip_b7 = bytearray(PROTECTED_B[7]); flip_b7[19] ^= 1
    cases.append(dm_base_case(name="err_02_prot_b7_tail_flip", vault=bytes(flip_b7),
                              entries=[(dk, bits64(0.1), 1, 1, mid_d, old_aux)]))

    cases.extend([
        # Leader-share check edges: bypass_r9 low-byte vs upper bytes, missing leader, floor 1e-7, 5% ratio, clamps
        dm_base_case(name="ok_bypass_r9_1", bypass_r9=1, entries=[(dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_r9_0x100_not_bypass", bypass_r9=0x100,
                     entries=[(dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_leader_missing_deque", entries=[(dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_leader_missing_btree", store="btree",
                     entries=[(dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_lead_below_floor", vault_own_equity=0,
                     entries=[(lk, bits64(0.5), 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="ok_lead_above_floor_exact_5pct", vault_own_equity=100_000_000, amount=100_000_000,
                     entries=[(lk, bits64(0.1), 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_ratio_below_5pct", vault_own_equity=100_000_000, amount=100_000_001,
                     entries=[(lk, bits64(0.1), 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_leader_weight_nan",
                     entries=[(lk, 0x7FF8000000000000, 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_leader_weight_inf",
                     entries=[(lk, 0x7FF0000000000000, 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="ok_leader_finite_clamp_hi", vault_own_equity=100_000_000_000, amount=10_000_000,
                     entries=[(lk, bits64(1e12), 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_leader_finite_clamp_lo", vault_own_equity=100_000_000_000, amount=10_000_000,
                     entries=[(lk, bits64(-1e12), 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="err_02_leader_total_u64_ovf_neg_amt", vault_own_equity=100_000_000_000, amount=-10,
                     entries=[(lk, bits64(0.5), 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        # Negative amount panic (0x44af2ba) and insufficient balance (0x2d)
        dm_base_case(name="panic_neg_amount", bypass_r9=1, amount=-1),
        dm_base_case(name="err_2d_insufficient_avail", amount=50_000_000_001, available=50_000_000_000),
        dm_base_case(name="ok_exact_avail", amount=50_000_000_000, available=50_000_000_000),
        # Missing depositor after settle panic (both deque and btree)
        dm_base_case(name="panic_missing_dep_deque", bypass_r9=1,
                     entries=[(lk, bits64(0.2), 1, 1, mid_l, old_aux)]),
        dm_base_case(name="panic_missing_dep_btree", store="btree", bypass_r9=1,
                     entries=[(lk, bits64(0.2), 1, 1, mid_l, old_aux)]),
        # Overflow saturation paths: balance-sub, entry-u64, entry-i64, vault-sum (pos & neg)
        dm_base_case(name="ok_balance_sub_ovf", global_balance=I64_MIN + 5, amount=100, available=1000, bypass_r9=1),
        dm_base_case(name="ok_entry_u64_and_i64_ovf", amount=100, available=1000, bypass_r9=1,
                     entries=[(dk, bits64(0.1), M64 - 50, I64_MAX - 50, mid_d, old_aux)]),
        dm_base_case(name="ok_entry_u64_only_ovf", amount=100, available=1000, bypass_r9=1, store="btree",
                     entries=[(dk, bits64(0.1), M64 - 50, -100, mid_d, old_aux)]),
        dm_base_case(name="ok_parent_h1_vault_sum_ovf", raw_mode=2, vault_own_equity=I64_MAX - 10,
                     children=[(key_u64(i), 100) for i in range(1, 20)], set_height=1, store="btree",
                     entries=[(lk, bits64(0.5), 1, 1, mid_l, old_aux), (dk, bits64(0.1), 1, 1, mid_d, old_aux)]),
        dm_base_case(name="ok_parent_h2_and_btree_h2", raw_mode=2, vault_own_equity=1_000_000_000,
                     children=[(key_u64(i), 1_000_000_000) for i in range(1, 70)], set_height=2, store="btree",
                     entries=[(key_u64(i * 5), bits64(0.3), i, i, mid_d, old_aux) for i in range(1, 70)],
                     leader=key_u64(200), depositor=key_u64(300), map_height=2),
        dm_base_case(name="ok_deque_wrapped", store="deque", head=6, cap=10,
                     entries=[(key_u64(i * 10), bits64(0.25), i * 100, i * 50, mid_d, old_aux) for i in range(1, 8)],
                     leader=key_u64(20), depositor=key_u64(70), amount=1_000_000, available=5_000_000),
    ])

    # 150 seeded pseudo-random cases across both stores, modes, protected sets, overflows
    rng = lcg(0x115_44AE810)
    for idx in range(150):
        r = lambda: next(rng)
        store = "deque" if (r() & 1) else "btree"
        raw_mode = [0, 0, 1, 2, 2, (1 << 32) | 1, (3 << 32) | 2][r() % 7]
        pol = 0 if (r() % 5 == 0) else 1
        bypass = [0, 0, 0, 1, 0x100][r() % 5]
        v_pick = r() % 12
        vault = PROTECTED_A[r() % 8] if v_pick == 0 else (PROTECTED_B[r() % 8] if v_pick == 1 else key_u64(600 + idx))
        own_eq = (sgn(r()) % 500_000_000_000) if (r() % 5 == 0) else ((r() % 500_000_000_000) + 10_000_000)
        n_ch = (r() % 16) if (raw_mode & M32) == 2 else (r() % 3)
        children = [(key_u64(1000 + i * 7), sgn(r()) % 50_000_000_000) for i in range(n_ch)]
        n_ent = 1 + (r() % (20 if store == "btree" else 10))
        ekeys = [key_u64(2000 + i * 13) for i in range(n_ent)]
        leader = ekeys[r() % n_ent] if (r() % 6 != 0) else key_u64(99990)
        dep = leader if (r() % 5 == 0) else (ekeys[r() % n_ent] if (r() % 8 != 0) else key_u64(88880))
        entries = []
        for k in ekeys:
            w = [0.0, 0.02, 0.05, 0.1, 0.25, 0.5, 0.9][r() % 7]
            u64_v = (M64 - 50) if (r() % 15 == 0) else (r() % 10_000_000_000)
            i64_v = (I64_MAX - 50) if (r() % 15 == 0) else (sgn(r()) % 10_000_000_000)
            mid_b = (r() & ((1 << 96) - 1)).to_bytes(12, "little")
            aux_b = (r() & ((1 << 96) - 1)).to_bytes(12, "little")
            entries.append((k, bits64(w), u64_v, i64_v, mid_b, aux_b))
        amount = -(int(r() % 100) + 1) if (r() % 14 == 0) else int(r() % 100_000_000_000)
        avail = int(r() % 120_000_000_000)
        gbal = (I64_MIN + 10) if (r() % 15 == 0) else (sgn(r()) % 200_000_000_000)
        aux = (r() & ((1 << 96) - 1)).to_bytes(12, "little")
        cases.append({
            "name": f"rand_{idx:03d}",
            "raw_mode": raw_mode,
            "policy_byte": pol,
            "bypass_r9": bypass,
            "store": store,
            "vault": vault,
            "leader": leader,
            "depositor": dep,
            "amount": amount,
            "available": avail,
            "global_balance": gbal,
            "aux": aux,
            "children": children,
            "vault_own_equity": own_eq,
            "entries": entries,
            "head": r() % 16,
            "cap": n_ent + 4,
            "seed": idx + 50,
        })
    return cases


def deposit_rows(image, patches=None, sink=None):
    rig = MoveRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for case in deposit_cases():
        res = rig.eval_case(case)
        ch_str = ",".join(f"{ck.hex()}={ce}" for ck, ce in case["children"]) or "-"
        ent_str = ",".join(
            f"{ek.hex()}:{wb:#018x}:{uv}:{iv}:{mid.hex()}:{eaux.hex()}"
            for ek, wb, uv, iv, mid, eaux in case["entries"]
        ) or "-"
        yield "\t".join([
            case["name"],
            str(case["raw_mode"]),
            str(case["policy_byte"]),
            str(case["bypass_r9"]),
            case["store"],
            case["vault"].hex(),
            case["leader"].hex(),
            case["depositor"].hex(),
            str(case["amount"]),
            str(case["available"]),
            str(case["global_balance"]),
            case["aux"].hex(),
            ch_str,
            str(case["vault_own_equity"]),
            ent_str,
            *res,
        ])


DM_CONTROLS = (
    (0x44AE830, 0x01, 0x03),  # Gate 1 raw_mode == 1
    (0x44AE831, 0x75, 0x74),  # Gate 1 jne -> je
    (0x44AE874, 0x00, 0x01),  # Gate 2 policy_byte == 0
    (0x44AE875, 0x75, 0x74),  # Gate 2 jne -> je
    (0x44AE914, 0x02, 0x03),  # child-set walk low-32 mode == 2
    (0x44AEB9A, 0x79, 0x78),  # vault_equity < 0 (jns -> js)
    (0x44AEBAC, 0x84, 0x85),  # PROTECTED_VAULT_SET_A return (je -> jne)
    (0x44AEBBE, 0x00, 0x01),  # bypass_leader_check r9b == 0
    (0x44AEC7C, 0x01, 0x03),  # low-32 mode == 1 leader-check bypass
    (0x44AEC9D, 0x85, 0x84),  # PROTECTED_VAULT_SET_B return (jne -> je)
    (0x44AF124, 0x86, 0x87),  # LEADER_SHARE_FLOOR (jbe -> ja)
    (0x44AF282, 0x01, 0x02),  # checked_ratio valid tag == 1
    (0x44AF296, 0x86, 0x82),  # LEADER_MIN_SHARE_RATIO 0.05 (jbe -> jb)
    (0x44AEC0A, 0x88, 0x89),  # negative amount panic (js -> jns)
    (0x44AEC13, 0x83, 0x87),  # available >= amount (jae -> ja)
    (0x44AF054, 0x02, 0x03),  # missing leader error code 0x02 -> 0x03
)


# --------------------------------------------------------------------------- Section 3: vault_modify (0x44ad030)
VM_START, VM_END = 0x44AD030, 0x44AD9D4
VM_UNWIND_START = 0x44AD959

VM_CALL_USER_LOOKUP = 0x4716BE0
VM_CALL_DROP_REL = 0x3935F50
VM_CALL_PERP_ITER = 0x3C6D1B0
VM_CALL_SPOT_ITER = 0x3C6D040
VM_CALL_PERP_NEXT = 0x37C4880
VM_CALL_SPOT_NEXT = 0x37C9030

VM_SLOT_MARGIN = 0x64E6D20      # -> 0x3beb980
VM_SLOT_PERP_MAP = 0x64E77F8    # -> 0x3bf4c30
VM_SLOT_SPOT_MAP = 0x64E6498    # -> 0x369a210
VM_SLOT_DEALLOC = 0x64DF4A0     # -> 0x635de30
VM_SLOT_ONCE = 0x64DF9F0        # -> 0x5c87d50
VM_ONCE_FLAG = 0x64FDAF8
VM_MARK_BASE = 0x7900000000

VM_OUT = x.HEAP_BASE + 0x100
VM_VAULT = x.HEAP_BASE + 0x200
VM_ACTION = x.HEAP_BASE + 0x400
VM_CTX = x.HEAP_BASE + 0x500
VM_CH = x.HEAP_BASE + 0x600
VM_PERP = x.HEAP_BASE + 0x800
VM_SPOT = x.HEAP_BASE + 0x900
VM_USER_STATE = x.HEAP_BASE + 0xA00
VM_PERP_SLICE1 = x.HEAP_BASE + 0x1000
VM_PERP_SLICE2 = x.HEAP_BASE + 0x1400
VM_SPOT_SLICE1 = x.HEAP_BASE + 0x1800
VM_SPOT_SLICE2 = x.HEAP_BASE + 0x1C00
VM_BTREE_BUF = x.HEAP_BASE + 0x2000
VM_OLD_NAME_PTR = x.HEAP_BASE + 0x3000
VM_OLD_DESC_PTR = x.HEAP_BASE + 0x3100
VM_NEW_NAME_PTR = x.HEAP_BASE + 0x3200
VM_NEW_DESC_PTR = x.HEAP_BASE + 0x3300
VM_USED = 0x8000

VM_CONSTANTS = (
    (0x459380, 8, bits64(10_000.0)),
)

VM_HEADER = (
    "case\trel_in\tinit_name_len\tinit_desc_len\tinit_comm_bits\tinit_lockup_bits\tvault_addr\t"
    "init_b5\tinit_b6\tinit_b7\taction_addr\tconvert\tact_name_len\tact_desc_len\tact_lockup\t"
    "act_comm\tact_b5\tact_b6\tact_b7\tmargin_ntl\tperp_szi\tspot_bals\tout_tag\terr_payload\t"
    "rel_out\tname_len_out\tdesc_len_out\tcomm_out_bits\tlockup_b5_b6_b7"
)


class ModifyRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls = {
            VM_CALL_USER_LOOKUP: self.on_user_lookup,
            VM_CALL_DROP_REL: self.on_drop_rel,
            VM_CALL_PERP_ITER: self.on_perp_iter,
            VM_CALL_SPOT_ITER: self.on_spot_iter,
            VM_CALL_PERP_NEXT: self.on_perp_next,
            VM_CALL_SPOT_NEXT: self.on_spot_next,
        }
        rel = image.relative()
        for slot, want in (
            (VM_SLOT_MARGIN, 0x3BEB980),
            (VM_SLOT_PERP_MAP, 0x3BF4C30),
            (VM_SLOT_SPOT_MAP, 0x369A210),
            (VM_SLOT_DEALLOC, 0x635DE30),
            (VM_SLOT_ONCE, 0x5C87D50),
        ):
            if rel.get(slot) != want:
                raise x.EvidenceError(f"modify slot {slot:#x} moved")
            self.memory.statics[slot] = VM_MARK_BASE + slot
            self.slots[VM_MARK_BASE + slot] = {
                VM_SLOT_MARGIN: self.on_margin,
                VM_SLOT_PERP_MAP: self.on_perp_map,
                VM_SLOT_SPOT_MAP: self.on_spot_map,
                VM_SLOT_DEALLOC: self.on_dealloc,
                VM_SLOT_ONCE: self.on_once,
            }[slot]

    def on_user_lookup(self, m):
        m.regs[x.RAX] = VM_USER_STATE if self.user_found else 0

    def on_drop_rel(self, m):
        self.drop_rel_calls += 1

    def on_margin(self, m):
        sret = m.regs[x.RDI]
        m.memory.write(sret + 0x00, 8, 0)
        m.memory.write(sret + 0x08, 8, 0)
        m.memory.write(sret + 0x10, 8, self.margin_ntl & M64)
        m.regs[x.RAX] = sret

    def on_perp_map(self, m):
        m.regs[x.RAX] = VM_PERP

    def on_spot_map(self, m):
        m.regs[x.RAX] = VM_SPOT

    def on_perp_iter(self, m):
        sret = m.regs[x.RDI]
        for off in range(0, 0x48, 8):
            m.memory.write(sret + off, 8, 0)
        if self.perp_iter_mode == "slice":
            m.memory.write(sret + 0x00, 8, 2)
            split = self.perp_split
            p1, p2 = self.perp_positions[:split], self.perp_positions[split:]
            for idx, szi in enumerate(p1):
                m.memory.write(VM_PERP_SLICE1 + idx * 0x20 + 0x08, 8, szi & M64)
            for idx, szi in enumerate(p2):
                m.memory.write(VM_PERP_SLICE2 + idx * 0x20 + 0x08, 8, szi & M64)
            m.memory.write(sret + 0x08, 8, VM_PERP_SLICE1)
            m.memory.write(sret + 0x10, 8, VM_PERP_SLICE1 + len(p1) * 0x20)
            m.memory.write(sret + 0x18, 8, VM_PERP_SLICE2)
            m.memory.write(sret + 0x20, 8, VM_PERP_SLICE2 + len(p2) * 0x20)
        else:
            m.memory.write(sret + 0x00, 8, 1)
            self.perp_idx = 0
        m.regs[x.RAX] = sret

    def on_perp_next(self, m):
        if self.perp_idx >= len(self.perp_positions):
            m.regs[x.RAX] = 0
            m.regs[x.RDX] = 0
            m.keep_rdx = True
            return
        szi = self.perp_positions[self.perp_idx]
        at = VM_BTREE_BUF + self.perp_idx * 0x20
        m.memory.write(at, 8, szi & M64)
        self.perp_idx += 1
        m.regs[x.RAX] = at
        m.regs[x.RDX] = at
        m.keep_rdx = True

    def on_spot_iter(self, m):
        sret = m.regs[x.RDI]
        for off in range(0, 0x48, 8):
            m.memory.write(sret + off, 8, 0)
        if self.spot_iter_mode == "slice":
            m.memory.write(sret + 0x00, 8, 2)
            split = self.spot_split
            s1, s2 = self.spot_balances[:split], self.spot_balances[split:]
            for idx, (tot, hold) in enumerate(s1):
                m.memory.write(VM_SPOT_SLICE1 + idx * 0x28 + 0x10, 8, hold & M64)
                m.memory.write(VM_SPOT_SLICE1 + idx * 0x28 + 0x20, 8, tot & M64)
            for idx, (tot, hold) in enumerate(s2):
                m.memory.write(VM_SPOT_SLICE2 + idx * 0x28 + 0x10, 8, hold & M64)
                m.memory.write(VM_SPOT_SLICE2 + idx * 0x28 + 0x20, 8, tot & M64)
            m.memory.write(sret + 0x08, 8, VM_SPOT_SLICE1)
            m.memory.write(sret + 0x10, 8, VM_SPOT_SLICE1 + len(s1) * 0x28)
            m.memory.write(sret + 0x18, 8, VM_SPOT_SLICE2)
            m.memory.write(sret + 0x20, 8, VM_SPOT_SLICE2 + len(s2) * 0x28)
        else:
            m.memory.write(sret + 0x00, 8, 1)
            self.spot_idx = 0
        m.regs[x.RAX] = sret

    def on_spot_next(self, m):
        if self.spot_idx >= len(self.spot_balances):
            m.regs[x.RAX] = 0
            m.regs[x.RDX] = 0
            m.keep_rdx = True
            return
        tot, hold = self.spot_balances[self.spot_idx]
        at = VM_BTREE_BUF + 0x400 + self.spot_idx * 0x28
        m.memory.write(at + 0x08, 8, hold & M64)
        m.memory.write(at + 0x18, 8, tot & M64)
        self.spot_idx += 1
        m.regs[x.RAX] = at
        m.regs[x.RDX] = at
        m.keep_rdx = True

    def on_dealloc(self, m):
        self.deallocs += 1

    def on_once(self, m):
        pass

    def eval_case(self, case):
        mem = self.memory
        mem.reset(VM_USED)
        self.xmm = [x.POISON | (x.POISON << 64)] * 16
        for off in range(0, 0x40, 8):
            mem.write(VM_OUT + off, 8, 0)
        self.user_found = case.get("user_found", True)
        self.margin_ntl = case["margin_ntl"]
        self.perp_positions = case["perp_szi"]
        self.spot_balances = case["spot_bals"]
        self.perp_iter_mode = case.get("perp_mode", "slice")
        self.spot_iter_mode = case.get("spot_mode", "slice")
        self.perp_split = case.get("perp_split", len(self.perp_positions))
        self.spot_split = case.get("spot_split", len(self.spot_balances))
        self.deallocs = 0
        self.drop_rel_calls = 0
        mem.statics[VM_ONCE_FLAG] = case.get("once_flag", 0)

        # Vault state
        mem.write(VM_VAULT + 0x00, 8, case["rel_in"] & M64)
        mem.write(VM_VAULT + 0x08, 8, 0)
        mem.write(VM_VAULT + 0x18, 8, 0)
        old_ncap = case["init_name_len"] if case["init_name_len"] else 0
        mem.write(VM_VAULT + 0x20, 8, old_ncap)
        mem.write(VM_VAULT + 0x28, 8, VM_OLD_NAME_PTR if old_ncap else 1)
        mem.write(VM_VAULT + 0x30, 8, case["init_name_len"])
        old_dcap = case["init_desc_len"] if case["init_desc_len"] else 0
        mem.write(VM_VAULT + 0x38, 8, old_dcap)
        mem.write(VM_VAULT + 0x40, 8, VM_OLD_DESC_PTR if old_dcap else 1)
        mem.write(VM_VAULT + 0x48, 8, case["init_desc_len"])
        mem.write(VM_VAULT + 0x70, 8, case["init_comm_bits"] & M64)
        mem.write(VM_VAULT + 0x78, 8, case["init_lockup_bits"] & M64)
        mem.put_bytes(VM_VAULT + 0x8C, case["vault_addr"])
        mem.write(VM_VAULT + 0xB5, 1, case["init_b5"])
        mem.write(VM_VAULT + 0xB6, 1, case["init_b6"])
        mem.write(VM_VAULT + 0xB7, 1, case["init_b7"])

        # Action struct
        if case["act_comm"] is None:
            mem.write(VM_ACTION + 0x00, 8, 0)
            mem.write(VM_ACTION + 0x08, 8, 0)
        else:
            mem.write(VM_ACTION + 0x00, 8, 1)
            mem.write(VM_ACTION + 0x08, 8, case["act_comm"] & M64)
        if case["act_lockup"] is None:
            mem.write(VM_ACTION + 0x10, 8, 0)
            mem.write(VM_ACTION + 0x18, 8, 0)
        else:
            mem.write(VM_ACTION + 0x10, 8, 1)
            mem.write(VM_ACTION + 0x18, 8, case["act_lockup"] & M64)
        if case["act_name_len"] is None:
            mem.write(VM_ACTION + 0x20, 8, TREE_NICHE)
            mem.write(VM_ACTION + 0x28, 8, 0)
            mem.write(VM_ACTION + 0x30, 8, 0)
        else:
            ncap = case.get("act_name_cap", case["act_name_len"])
            mem.write(VM_ACTION + 0x20, 8, ncap)
            mem.write(VM_ACTION + 0x28, 8, VM_NEW_NAME_PTR if ncap else 1)
            mem.write(VM_ACTION + 0x30, 8, case["act_name_len"])
        if case["act_desc_len"] is None:
            mem.write(VM_ACTION + 0x38, 8, TREE_NICHE)
            mem.write(VM_ACTION + 0x40, 8, 0)
            mem.write(VM_ACTION + 0x48, 8, 0)
        else:
            dcap = case.get("act_desc_cap", case["act_desc_len"])
            mem.write(VM_ACTION + 0x38, 8, dcap)
            mem.write(VM_ACTION + 0x40, 8, VM_NEW_DESC_PTR if dcap else 1)
            mem.write(VM_ACTION + 0x48, 8, case["act_desc_len"])
        mem.put_bytes(VM_ACTION + 0x50, case["action_addr"])
        mem.write(VM_ACTION + 0x64, 1, 1 if case["convert"] else 0)
        mem.write(VM_ACTION + 0x65, 1, 2 if case["act_b5"] is None else case["act_b5"])
        mem.write(VM_ACTION + 0x66, 1, 2 if case["act_b6"] is None else case["act_b6"])
        mem.write(VM_ACTION + 0x67, 1, 2 if case["act_b7"] is None else case["act_b7"])

        mem.write(VM_CTX + 0x00, 8, VM_CH)
        mem.write(VM_CTX + 0x08, 8, VM_PERP)
        mem.write(VM_CTX + 0x10, 8, VM_SPOT)

        regs = {x.RDI: VM_OUT, x.RSI: VM_VAULT, x.RDX: VM_ACTION, x.RCX: VM_CTX}
        res = self.run(VM_START, regs)
        if res != VM_OUT:
            raise x.Halt("bad modify sret return")
        tag = mem.read(VM_OUT, 2)
        if tag == 0x158:
            payload = str(mem.read(VM_OUT + 0x18, 8))
        elif tag == 0x154:
            payload = str(mem.read(VM_OUT + 0x08, 8))
        else:
            payload = "-"
        rel_out = mem.read(VM_VAULT + 0x00, 8)
        name_len_out = mem.read(VM_VAULT + 0x30, 8)
        desc_len_out = mem.read(VM_VAULT + 0x48, 8)
        comm_out = mem.read(VM_VAULT + 0x70, 8)
        lockup_out = mem.read(VM_VAULT + 0x78, 8)
        b5_out = mem.read(VM_VAULT + 0xB5, 1)
        b6_out = mem.read(VM_VAULT + 0xB6, 1)
        b7_out = mem.read(VM_VAULT + 0xB7, 1)
        return (
            hex(tag), payload, str(rel_out), str(name_len_out), str(desc_len_out),
            "%#018x" % comm_out, f"{lockup_out:#018x}:{b5_out}:{b6_out}:{b7_out}",
        )


def vm_base_case(**kw):
    va = key_u64(0x1234)
    c = {
        "name": "base",
        "rel_in": 0,
        "init_name_len": 10,
        "init_desc_len": 20,
        "init_comm_bits": bits64(0.1),
        "init_lockup_bits": bits64(86400.0),
        "vault_addr": va,
        "init_b5": 1,
        "init_b6": 0,
        "init_b7": 0,
        "action_addr": va,
        "convert": False,
        "act_name_len": None,
        "act_desc_len": None,
        "act_lockup": None,
        "act_comm": None,
        "act_b5": None,
        "act_b6": None,
        "act_b7": None,
        "margin_ntl": 0,
        "perp_szi": [],
        "spot_bals": [],
        "perp_mode": "slice",
        "spot_mode": "slice",
        "user_found": True,
        "once_flag": 0,
    }
    c.update(kw)
    return c


def modify_cases():
    va = key_u64(0x1234)
    va_diff_head = bytearray(va); va_diff_head[0] ^= 1
    va_diff_tail = bytearray(va); va_diff_tail[19] ^= 1
    max_raw = 0x0CCCCCCCCCCCCCCC
    cases = [
        # Vault address mismatch (head byte, tail byte, with strings needing drop)
        vm_base_case(name="addr_mismatch_head", action_addr=bytes(va_diff_head),
                     act_name_len=12, act_desc_len=25, act_b5=0),
        vm_base_case(name="addr_mismatch_tail", action_addr=bytes(va_diff_tail),
                     act_name_len=0, act_name_cap=0, act_desc_len=0, act_desc_cap=0, act_b5=0),
        # convert_to_parent (rel=0 ok, rel=0 user_found=False + once_flag=1, rel=0 margin_ntl!=0, rel=1/2 reject)
        vm_base_case(name="convert_ok_user_found", convert=True, margin_ntl=0),
        vm_base_case(name="convert_ok_user_missing_once", convert=True, margin_ntl=0, user_found=False, once_flag=1),
        vm_base_case(name="convert_blocked_ntl_nonzero", convert=True, margin_ntl=1, act_b5=0),
        vm_base_case(name="convert_blocked_rel_child", rel_in=1, convert=True, act_b5=0),
        vm_base_case(name="convert_blocked_rel_parent", rel_in=2, convert=True, act_b5=0),
        # Name validation boundaries (0, 2, 3, 50, 51, 100, 101; old_name cap=0 vs nonzero)
        vm_base_case(name="name_err_short_0", act_name_len=0, act_name_cap=0),
        vm_base_case(name="name_err_short_2", act_name_len=2),
        vm_base_case(name="name_ok_3_old_empty", init_name_len=0, act_name_len=3),
        vm_base_case(name="name_ok_50", act_name_len=50),
        vm_base_case(name="name_err_long_51", act_name_len=51),
        vm_base_case(name="name_err_long_100", act_name_len=100),
        vm_base_case(name="name_err_outer_101", act_name_len=101),
        vm_base_case(name="name_err_outer_101_cap0", act_name_len=101, act_name_cap=0),
        # Description validation boundaries (0, 9, 10, 250, 251; preceded by valid name -> name stays updated!)
        vm_base_case(name="desc_err_short_0", act_desc_len=0, act_desc_cap=0),
        vm_base_case(name="desc_err_short_9_after_name", act_name_len=15, act_desc_len=9),
        vm_base_case(name="desc_ok_10_old_empty", init_desc_len=0, act_desc_len=10),
        vm_base_case(name="desc_ok_250", act_desc_len=250),
        vm_base_case(name="desc_err_outer_251", act_desc_len=251),
        vm_base_case(name="desc_err_outer_251_cap0", act_desc_len=251, act_desc_cap=0),
        # Lockup validation boundaries (0, 4_000_000, 4_000_001, max_raw - 1, max_raw)
        vm_base_case(name="lockup_ok_0", act_lockup=0),
        vm_base_case(name="lockup_ok_4m", act_lockup=4_000_000),
        vm_base_case(name="lockup_silent_4m_plus_1", act_name_len=12, act_lockup=4_000_001, act_b5=0),
        vm_base_case(name="lockup_silent_max_minus_1", act_lockup=max_raw - 1, act_b5=0),
        vm_base_case(name="lockup_err_154_max_raw", act_lockup=max_raw),
        vm_base_case(name="lockup_err_154_u64max", act_lockup=M64),
        # Commission validation boundaries (0, 1000, 1001, max_raw - 1, max_raw)
        vm_base_case(name="comm_ok_0", act_comm=0),
        vm_base_case(name="comm_ok_1000", act_comm=1_000),
        vm_base_case(name="comm_silent_1001", act_lockup=100, act_comm=1_001, act_b5=0),
        vm_base_case(name="comm_err_154_max_raw", act_comm=max_raw),
        # Policy bytes b5, b6, b7
        vm_base_case(name="b5_only", act_b5=0),
        vm_base_case(name="b6_only", act_b6=1),
        vm_base_case(name="b5_and_b6", act_b5=0, act_b6=1),
        vm_base_case(name="b7_blocked_rel0", rel_in=0, act_b7=1),
        vm_base_case(name="b7_blocked_rel2", rel_in=2, act_b7=1),
        vm_base_case(name="b7_ok_rel1_upper32", rel_in=(7 << 32) | 1, act_b7=1),
        # b7 slice iterators (empty, seg1 zero + seg2 zero, seg1 nonzero, seg2 nonzero)
        vm_base_case(name="b7_slice_empty_ok", rel_in=1, act_b7=1),
        vm_base_case(name="b7_slice_two_segs_all_zero_ok", rel_in=1, act_b7=1,
                     perp_szi=[0, 0, 0, 0], perp_split=2,
                     spot_bals=[(0, 0), (0, 0), (0, 0)], spot_split=1),
        vm_base_case(name="b7_slice_perp_seg1_nonzero", rel_in=1, act_b7=1,
                     perp_szi=[0, -5, 0], perp_split=2),
        vm_base_case(name="b7_slice_perp_seg2_nonzero", rel_in=1, act_b7=1,
                     perp_szi=[0, 0, 7], perp_split=2),
        vm_base_case(name="b7_slice_spot_seg1_hold_nonzero", rel_in=1, act_b7=1,
                     perp_szi=[0], perp_split=1,
                     spot_bals=[(0, 1), (0, 0)], spot_split=1),
        vm_base_case(name="b7_slice_spot_seg2_total_nonzero", rel_in=1, act_b7=1,
                     perp_szi=[], perp_split=0,
                     spot_bals=[(0, 0), (9, 0)], spot_split=1),
        # b7 BTreeMap iterators (calling 0x37c4880 and 0x37c9030)
        vm_base_case(name="b7_btree_all_zero_ok", rel_in=1, act_b7=1,
                     perp_mode="btree", spot_mode="btree",
                     perp_szi=[0, 0], spot_bals=[(0, 0), (0, 0)]),
        vm_base_case(name="b7_btree_perp_nonzero", rel_in=1, act_b7=1,
                     perp_mode="btree", spot_mode="btree",
                     perp_szi=[0, 42]),
        vm_base_case(name="b7_btree_spot_hold_nonzero", rel_in=1, act_b7=1,
                     perp_mode="btree", spot_mode="btree",
                     perp_szi=[0], spot_bals=[(0, 0), (0, 3)]),
        vm_base_case(name="b7_btree_spot_total_nonzero", rel_in=1, act_b7=1,
                     perp_mode="btree", spot_mode="btree",
                     perp_szi=[], spot_bals=[(12, 0)]),
        # All fields together succeeding
        vm_base_case(name="all_fields_ok_child", rel_in=1, act_name_len=20, act_desc_len=40,
                     act_lockup=86400, act_comm=500, act_b5=0, act_b6=1, act_b7=1),
    ]

    # 100 seeded pseudo-random cases across all fields and iterator modes
    rng = lcg(0x115_44AD030)
    for idx in range(100):
        r = lambda: next(rng)
        v_addr = key_u64(0x5000 + idx)
        a_addr = v_addr if (r() % 8 != 0) else key_u64(0x9000 + idx)
        rel_in = [0, 0, 1, 1, 2, (3 << 32) | 1][r() % 6]
        convert = (r() % 5 == 0)
        act_name = None if (r() % 3 == 0) else [0, 2, 3, 25, 50, 51, 100, 101][r() % 8]
        act_desc = None if (r() % 3 == 0) else [0, 9, 10, 80, 250, 251][r() % 6]
        act_lock = None if (r() % 3 == 0) else [0, 20, 86400, 4_000_000, 4_000_001, max_raw][r() % 6]
        act_comm = None if (r() % 3 == 0) else [0, 100, 500, 1_000, 1_001, max_raw][r() % 6]
        act_b5 = None if (r() % 2 == 0) else (r() & 1)
        act_b6 = None if (r() % 2 == 0) else (r() & 1)
        act_b7 = None if (r() % 2 == 0) else (r() & 1)
        pmode = "slice" if (r() & 1) else "btree"
        smode = "slice" if (r() & 1) else "btree"
        np = r() % 5
        perp_szi = [0 if (r() % 4 != 0) else (sgn(r()) % 100) for _ in range(np)]
        ns = r() % 5
        spot_bals = [(0 if (r() % 4 != 0) else (r() % 50), 0 if (r() % 4 != 0) else (r() % 50)) for _ in range(ns)]
        cases.append(vm_base_case(
            name=f"rand_{idx:03d}",
            rel_in=rel_in,
            init_name_len=r() % 40,
            init_desc_len=r() % 100,
            init_comm_bits=bits64((r() % 1000) / 10000.0),
            init_lockup_bits=bits64(float(r() % 100_000)),
            vault_addr=v_addr,
            init_b5=r() & 1,
            init_b6=r() & 1,
            init_b7=r() & 1,
            action_addr=a_addr,
            convert=convert,
            act_name_len=act_name,
            act_desc_len=act_desc,
            act_lockup=act_lock,
            act_comm=act_comm,
            act_b5=act_b5,
            act_b6=act_b6,
            act_b7=act_b7,
            margin_ntl=0 if (r() % 3 != 0) else (r() % 1000 + 1),
            perp_szi=perp_szi,
            spot_bals=spot_bals,
            perp_mode=pmode,
            spot_mode=smode,
            perp_split=(r() % (np + 1)) if np else 0,
            spot_split=(r() % (ns + 1)) if ns else 0,
            user_found=bool(r() & 1),
            once_flag=r() & 1,
        ))
    return cases


def modify_rows(image, patches=None, sink=None):
    rig = ModifyRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for case in modify_cases():
        res = rig.eval_case(case)
        opt = lambda v: "-" if v is None else str(v)
        perp_str = ",".join(str(v) for v in case["perp_szi"]) or "-"
        spot_str = ",".join(f"{t}:{h}" for t, h in case["spot_bals"]) or "-"
        yield "\t".join([
            case["name"],
            str(case["rel_in"]),
            str(case["init_name_len"]),
            str(case["init_desc_len"]),
            "%#018x" % case["init_comm_bits"],
            "%#018x" % case["init_lockup_bits"],
            case["vault_addr"].hex(),
            str(case["init_b5"]),
            str(case["init_b6"]),
            str(case["init_b7"]),
            case["action_addr"].hex(),
            "1" if case["convert"] else "0",
            opt(case["act_name_len"]),
            opt(case["act_desc_len"]),
            opt(case["act_lockup"]),
            opt(case["act_comm"]),
            opt(case["act_b5"]),
            opt(case["act_b6"]),
            opt(case["act_b7"]),
            str(case["margin_ntl"]),
            perp_str,
            spot_str,
            *res,
        ])


VM_CONTROLS = (
    (0x44AD0F8, 0x74, 0x75),  # vault address match (je -> jne)
    (0x44AD132, 0x84, 0x85),  # convert_to_parent bool (je -> jne)
    (0x44AD13D, 0x85, 0x84),  # convert requires rel == 0 (jne -> je)
    (0x44AD1F3, 0x74, 0x75),  # margin_summary_ntl_pos == 0 (je -> jne)
    (0x44AD2AD, 0x65, 0x64),  # name outer limit 101 -> 100
    (0x44AD2E6, 0x32, 0x31),  # name max len 50 -> 49
    (0x44AD2F0, 0x03, 0x04),  # name min len 3 -> 4
    (0x44AD407, 0xFB, 0xFA),  # desc outer limit 251 -> 250
    (0x44AD43D, 0x0A, 0x0B),  # desc min len 10 -> 11
    (0x44AD288, 0x83, 0x87),  # lockup >= MAX_RAW (jae -> ja)
    (0x44AD295, 0x86, 0x82),  # lockup <= 4_000_000 (jbe -> jb)
    (0x44AD50B, 0x83, 0x87),  # comm >= MAX_RAW (jae -> ja)
    (0x44AD518, 0x87, 0x83),  # comm > 1000 (ja -> jae)
    (0x44AD536, 0x75, 0x74),  # allow_deposits != 2 (jne -> je)
    (0x44AD53C, 0x75, 0x74),  # always_close_on_withdraw != 2 (jne -> je)
    (0x44AD568, 0x01, 0x02),  # flag_b7 requires rel as u32 == 1
    (0x44AD639, 0x85, 0x84),  # slice perp szi != 0 (jne -> je)
    (0x44AD709, 0x85, 0x84),  # btree perp szi != 0 (jne -> je)
    (0x44AD7EB, 0x75, 0x74),  # slice spot total|hold != 0 (jne -> je)
    (0x44AD8CB, 0x85, 0x84),  # btree spot total|hold != 0 (jne -> je)
)


# --------------------------------------------------------------------------- runner
def mutate(image, rows_fn, address, original, replacement, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x (got %#x want %#x)" % (
            address, image.blob[image.offset(address)], original))
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, rows_fn(image, {address: replacement})):
            changed += want != got
    except (x.Halt, x.EvidenceError, x.Panicked):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def section(image, name, start, end, header, rows_fn, controls, table_path, unwind_start=None, extra_fdes=()):
    if image.exact_fde(start) != (start, end):
        raise x.EvidenceError("%s FDE moved" % name)
    for es, ee in extra_fdes:
        if image.exact_fde(es) != (es, ee):
            raise x.EvidenceError("%s helper FDE moved: %#x" % (name, es))
    sink = []
    machine_rows = list(rows_fn(image, None, sink))
    seen = set().union(*(m.seen for m in sink))
    results = [mutate(image, rows_fn, *row, machine_rows) for row in controls]
    body = [row.va for row in x.decode_range(image, start, end)]
    reachable = [va for va in body if unwind_start is None or va < unwind_start]
    missed = [hex(va) for va in reachable if va not in seen]
    unwind_insns = [hex(va) for va in body if unwind_start is not None and va >= unwind_start]
    table = header + "\n" + "\n".join(machine_rows) + "\n"
    offset = image.offset(start)
    info = {
        "start": hex(start), "end": hex(end),
        "instructions": len(body),
        "reachable_instructions": len(reachable),
        "executed_reachable": len(reachable) - len(missed),
        "not_executed": missed,
        "unwind_landing_pad_instructions": unwind_insns,
        "body_sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
        "controls": results,
        "rows": {"path": str(table_path.relative_to(ROOT)), "count": len(machine_rows),
                 "sha256": hashlib.sha256(table.encode()).hexdigest()},
    }
    if extra_fdes:
        info["real_callees"] = []
        for es, ee in extra_fdes:
            ebody = [row.va for row in x.decode_range(image, es, ee)]
            emissed = [hex(va) for va in ebody if va not in seen]
            info["real_callees"].append({
                "start": hex(es), "end": hex(ee),
                "instructions": len(ebody),
                "executed": len(ebody) - len(emissed),
                "not_executed": emissed,
            })
    return table, info


EXPECTED_OFFLINE_LOG_EXACT = ['withdraw_gate: 217 rows, 558/622 insns, 17 controls (0x44ab4a0..0x44abfaf)', 'deposit_move_core: 200 rows, 554/606 insns, 16 controls (0x44ae810..0x44af2e1)', 'vault_modify: 148 rows, 473/509 insns, 20 controls (0x44ad030..0x44ad9d4)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    for va, size, want in WG_CONSTANTS + DM_CONSTANTS + VM_CONSTANTS:
        got = int.from_bytes(image.blob[image.offset(va):image.offset(va) + size], "little")
        if got != want:
            raise x.EvidenceError("constant %#x moved: got %#x want %#x" % (va, got, want))

    result = {"target_sha256": x.SHA256, "sections": {}}
    tables = {}
    for name, start, end, header, rows_fn, controls, fname, unwind_start, extra in (
        ("withdraw_gate", WG_START, WG_END, WG_HEADER, withdraw_rows, WG_CONTROLS,
         "withdraw_gate_115.tsv", None, ((DEQ_START, DEQ_END),)),
        ("deposit_move_core", DM_START, DM_END, DM_HEADER, deposit_rows, DM_CONTROLS,
         "deposit_move_core_115.tsv", None,
         ((DEQ_START, DEQ_END), (COND_A_START, COND_A_END), (COND_B_START, COND_B_END), (RATIO_START, RATIO_END))),
        ("vault_modify", VM_START, VM_END, VM_HEADER, modify_rows, VM_CONTROLS,
         "vault_modify_115.tsv", VM_UNWIND_START, ()),
    ):
        path = TESTS / fname
        tables[path], info = section(image, name, start, end, header, rows_fn, controls, path, unwind_start, extra)
        result["sections"][name] = info

    text = json.dumps(result, indent=1) + "\n"
    if write:
        for table_path, table in tables.items():
            table_path.write_text(table)
        RESULT.write_text(text)
    else:
        for table_path, table in tables.items():
            if table_path.read_text() != table:
                raise x.EvidenceError("stored rows differ: %s" % table_path)
        if RESULT.read_text() != text:
            raise x.EvidenceError("stored result differs")
    for name, info in result["sections"].items():
        print("%s: %d rows, %d/%d insns, %d controls (%s..%s)" % (
            name, info["rows"]["count"], info["executed_reachable"], info["reachable_instructions"],
            len(info["controls"]), info["start"], info["end"]))


if __name__ == "__main__":
    main()
