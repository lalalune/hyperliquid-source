#!/usr/bin/env python3
"""Interpret node #115 fee selection 0x54c2af0 and its instantiation 0x54c4510 on fixed cases.

The shared offline interpreter tools/x86_115.py walks the pinned bytes; the binary is never
executed. Real code: the selection body, the state reader 0x3c18260 (slot 0x64e6a50) and the
index lookup 0x3ed25b0. Boundaries are hooks that check their arguments: the SipHash entry
0x4717440 (returns a fixed hash), the fee map lookup 0x4716f00, the sub-account list lookup
0x4716880, the volume row lookup 0x4716cc0, the 14-day window 0x3674670 (returns the case's
lanes), the overflow report slot 0x64e4ea8 and the record vector growth slot 0x64e7988. On the
staked path the slot 0x64e7980 returns the case's staked amount and 0x5b7a610 (0x5b9c890 in the
instantiation) returns an empty vector, leaving status 0x1a2. The twin runs on the same memory
with its argument moved down by 0xb70: its 42 displacements from +0x7c8 upward are 0xb70
larger (verify.py), while today (+0x60) and the volume map (+0x3f0) keep their offsets.

The shared decoder does not model cmpunordsd, cmpltpd, cmpeqpd, cmpneqpd, cmpunordpd, shufps,
movmskps or minpd. Those register forms (and cmppd memory forms) are decoded and executed here;
every site that used one is recorded and must be one of the listed byte patterns.
"""

import hashlib
import math
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FUNCTIONS = {"0x54c2af0": (0x54C2AF0, 0x54C4508, 0x5B7A610, 0), "0x54c4510": (0x54C4510, 0x54C5F28, 0x5B9C890, 0xB70)}
READER, LOOKUP = 0x3C18260, 0x3ED25B0
HASH_FN, FEE_LOOKUP, SUBS_LOOKUP, VOLUME_LOOKUP, WINDOW = 0x4717440, 0x4716F00, 0x4716880, 0x4716CC0, 0x3674670
SLOT_READER, SLOT_REPORT, SLOT_GROW, SLOT_STAKED = 0x64E6A50, 0x64E4EA8, 0x64E7988, 0x64E7980
ONCE_SPOT, ONCE_DEX, DEFAULT_ROW = 0x64FD9A8, 0x64FDAF8, 0x64FD958
MARK_REPORT, MARK_GROW, MARK_STAKED = (x.MARK_BASE + 0x100 * i for i in range(1, 4))

H = x.HEAP_BASE
EXCHANGE = H + 0x1000
TRACKER = EXCHANGE + 0x7D8
USER_AT, OUT = H + 0x6000, H + 0x6100
ENTRIES, CTRL = H + 0x7000, H + 0x8000
FEE_ENTRIES, SUB_LIST, SUB_ROWS, VOLUME_ROWS = H + 0x9000, H + 0xA000, H + 0xA100, H + 0xC000
VIP_AT, MM_AT, STAKE_AT, GROW_AT = H + 0xD000, H + 0xD800, H + 0xE000, H + 0x10000
USED = 0x20000
TODAY = 20_250
K0, K1 = 0x0123456789ABCDEF, 0x0FEDCBA987654321
HASH = 0x5A00_0000_0000_0003   # h2 = 0x2d, first group at bucket 3
BUCKET_MASK = 7
I64_MIN = 1 << 63

BASE = (0.00045, 0.00015, 0.0007, 0.0004)
USER = b"\x11" * 20
NEAR = b"\x11" * 19 + b"\x12"
OTHERS = (b"\x44" * 20, b"\x55" * 20)
VIP_ONE = ((0.0004, 0.00012, 0.0006, 0.0003, 5_000_000_009_999, 0.25),)
VIP_STATE = ((0.0004, 0.00012, 0.0006, 0.0003), 0.0, 0.25)

# (label, index keys, VIP rows, MM rows, stake rows, spot lanes, exchange lane, staked/supply,
#  expected records as (rates, level, factor), expected hook trace prefix)
CASES = [
    ("empty index selects the VIP row", (), VIP_ONE, (), (), (300_000_000, 200_000_000), 0, None,
     [VIP_STATE], "selected"),
    ("one-key index holding the user returns no records", (USER,), VIP_ONE, (), (), (300_000_000, 200_000_000), 0,
     None, [], ()),
    ("one-key index holding a near key selects", (NEAR,), VIP_ONE, (), (), (300_000_000, 200_000_000), 0, None,
     [VIP_STATE], "selected"),
    ("hashed index holding the user returns no records", (OTHERS[0], USER, OTHERS[1]), VIP_ONE, (), (),
     (300_000_000, 200_000_000), 0, None, [], ("hash",)),
    ("hashed index without the user selects", (OTHERS[0], NEAR, OTHERS[1]), VIP_ONE, (), (),
     (300_000_000, 200_000_000), 0, None, [VIP_STATE], "selected"),
    ("one below the floor keeps the default state and emits nothing", (), VIP_ONE, (), (),
     (299_999_999, 200_000_000), 0, None, [], "selected"),
]

# Review vectors: the VIP and MM scans run from the last row, and the stake scan keeps a row
# whose threshold equals the level. A forward first-match scan or an inclusive stop differs.
VIP_TWO = ((0.0004, 0.00012, 0.0006, 0.0003, 0, 0.9), (0.0003, 0.00006, 0.0005, 0.0002, 5_000_000_000_000, 0.5))
MM_TWO = ((0.001, -1e-6), (0.005, -1e-5))
STAKE_THREE = ((10.0, 0.05), (100.0, 0.1), (1000.0, 0.2))
STAKE_NAN = ((10.0, 0.05), (math.nan, 0.07), (100.0, 0.1), (1000.0, 0.2))
# Review vectors (findings 2 and 3 on 88a9e0b58): VIP lanes 1 and 3 above the base keep the
# base; an MM add above the VIP add keeps the VIP add. Replacement would give (4e-4, 2e-4, 6e-4,
# 5e-4) and -1e-4 on lanes 1 and 3.
VIP_MIXED = ((0.0004, 0.0002, 0.0006, 0.0005, 0, 0.9),)
VIP_LOW_ADD = ((0.0004, -0.0002, 0.0006, -0.0002, 0, 0.9),)
MM_ABOVE = ((0.005, -0.0001),)
# Review vectors (finding 1 on 28cbbb0a4): every blend stores cmpunord(current) ? tier :
# minsd(tier, current). VIP lanes 0 and 2 above the base keep the base; a NaN tier rate keeps
# the base (minsd returns its source, the current lane, on an unordered pair); a NaN base lane
# takes the VIP rate or the MM add. The last two need a base other than BASE (field 11).
VIP_ABOVE_EVEN = ((0.0005, 0.0001, 0.0008, 0.0003, 0, 0.9),)
VIP_NAN_EVEN = ((math.nan, 0.0001, math.nan, 0.0003, 0, 0.9),)
BASE_NAN = (math.nan,) * 4
BASE_NAN_ODD = (0.00045, math.nan, 0.0007, math.nan)


def discounted(discount):
    return tuple(rate * (1.0 - discount) if 0.0 < rate else rate for rate in BASE)


SCAN_CASES = [
    ("two VIP rows: the total reaches the last cutoff", (), VIP_TWO, (), (), (300_000_000, 200_000_000), 0, None,
     [((0.0003, 0.00006, 0.0005, 0.0002), 0.0, 0.5)], "selected"),
    ("two VIP rows: one below the last cutoff takes the first", (), VIP_TWO, (), (), (300_000_000, 199_999_999), 0,
     None, [((0.0004, 0.00012, 0.0006, 0.0003), 0.0, 0.9)], "selected"),
    ("two MM rows: lane 0 reaches the last threshold", (), (), MM_TWO, (), (6_000_000, 0), 1_000_000_000, None,
     [((0.00045, -1e-5, 0.0007, -1e-5), 0.0, 1.0)], "selected"),
    ("two MM rows: lane 0 between the thresholds", (), (), MM_TWO, (), (2_000_000, 0), 1_000_000_000, None,
     [((0.00045, -1e-6, 0.0007, -1e-6), 0.0, 1.0)], "selected"),
    ("two MM rows: lane 0 below both keeps the default", (), (), MM_TWO, (), (999_999, 0), 1_000_000_000, None,
     [], "selected"),
    ("stake level equal to a threshold keeps that row", (), (), (), STAKE_THREE, (0, 0), 0, (100, 10_000),
     [(discounted(0.1), 100.0, 1.0)], "staked"),
    ("stake NaN row never stops, level 100", (), (), (), STAKE_NAN, (0, 0), 0, (100, 10_000),
     [(discounted(0.1), 100.0, 1.0)], "staked"),
    ("stake NaN row never stops, level equal to the first threshold", (), (), (), STAKE_NAN, (0, 0), 0, (10, 10_000),
     [(discounted(0.07), 10.0, 1.0)], "staked"),
    ("VIP lanes above the base keep the base", (), VIP_MIXED, (), (), (300_000_000, 200_000_000), 0, None,
     [((0.0004, 0.00015, 0.0006, 0.0004), 0.0, 0.9)], "selected"),
    ("an MM add above the VIP add keeps the VIP add", (), VIP_LOW_ADD, MM_ABOVE, (), (6_000_000, 0), 1_000_000_000,
     None, [((0.0004, -0.0002, 0.0006, -0.0002), 0.0, 0.9)], "selected"),
    ("VIP lanes 0 and 2 above the base keep the base", (), VIP_ABOVE_EVEN, (), (), (300_000_000, 200_000_000), 0,
     None, [((0.00045, 0.0001, 0.0007, 0.0003), 0.0, 0.9)], "selected"),
    ("NaN VIP rates on lanes 0 and 2 keep the base", (), VIP_NAN_EVEN, (), (), (300_000_000, 200_000_000), 0,
     None, [((0.00045, 0.0001, 0.0007, 0.0003), 0.0, 0.9)], "selected"),
    ("NaN base lanes take the VIP rates", (), VIP_TWO[:1], (), (), (300_000_000, 200_000_000), 0, None,
     [((0.0004, 0.00012, 0.0006, 0.0003), 0.0, 0.9)], "selected", BASE_NAN),
    ("NaN base lanes 1 and 3 take the MM add", (), (), MM_ABOVE, (), (6_000_000, 0), 1_000_000_000, None,
     [((0.00045, -0.0001, 0.0007, -0.0001), 0.0, 1.0)], "selected", BASE_NAN_ODD),
]
CASES += SCAN_CASES

# Byte patterns decoded locally (opcode prefix, register-register form, operation).
LOCAL_FORMS = {b"\xf2\x0f\xc2": "cmpsd", b"\x0f\xc6": "shufps", b"\x0f\x50": "movmskps", b"\x66\x0f\x5d": "minpd"}
CMP_PREDICATES = (0, 1, 3, 4)
LOCAL_SITES = {}
SHARED_DECODE = x.decode


def require(condition, label):
    if not condition:
        raise ValueError(label)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def decode_local(read, va):
    raw = bytes(read(va, 8))
    for prefix, op in LOCAL_FORMS.items():
        if raw.startswith(prefix):
            modrm = raw[len(prefix)]
            if modrm >> 6 != 3:
                raise x.EvidenceError("local form needs register operands at %#x" % va)
            size = len(prefix) + 1 + (op in ("cmpsd", "shufps"))
            dst = ("r", modrm >> 3 & 7) if op == "movmskps" else ("x", modrm >> 3 & 7)
            row = x.Insn(va, size, op, dst, ("x", modrm & 7), 16, target=raw[size - 1] if size > len(prefix) + 1 else None)
            if op == "cmpsd" and row.target not in CMP_PREDICATES:
                raise x.EvidenceError("unmodeled scalar predicate at %#x" % va)
            LOCAL_SITES[va] = (raw[:size].hex(), op)
            return row
    row = SHARED_DECODE(read, va)
    if row.op == "cmppd" and row.target not in (2, 5):
        if row.target not in CMP_PREDICATES:
            raise x.EvidenceError("unmodeled packed predicate at %#x" % va)
        LOCAL_SITES[va] = (raw[:row.size].hex(), "cmppd/%d" % row.target)
    return row


def predicate(code, one, two):
    unordered = math.isnan(one) or math.isnan(two)
    return {0: not unordered and one == two, 1: not unordered and one < two,
            3: unordered, 4: unordered or one != two}[code]


class Machine(x.Machine):
    def step_vector(self, row, op):
        if op == "cmpsd":
            left, right = x.to_float(self.low(row.a)), x.to_float(self.low(row.b))
            self.set_low(row.a[1], x.MASK[8] if predicate(row.target, left, right) else 0)
        elif op == "cmppd" and row.target in CMP_PREDICATES:
            left, right, value = self.xmm[row.a[1]], self.vector(row.b), 0
            for shift in (0, 64):
                one, two = x.to_float(left >> shift & x.MASK[8]), x.to_float(right >> shift & x.MASK[8])
                value |= (x.MASK[8] << shift) if predicate(row.target, one, two) else 0
            self.xmm[row.a[1]] = value
        elif op == "shufps":
            left, right = self.xmm[row.a[1]], self.xmm[row.b[1]]
            lane = lambda v, i: v >> (32 * i) & x.MASK[4]  # noqa: E731
            picks = (lane(left, row.target & 3), lane(left, row.target >> 2 & 3),
                     lane(right, row.target >> 4 & 3), lane(right, row.target >> 6 & 3))
            self.xmm[row.a[1]] = sum(v << (32 * i) for i, v in enumerate(picks))
        elif op == "movmskps":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, sum((value >> (32 * i + 31) & 1) << i for i in range(4)))
        elif op == "minpd":
            left, right, value = self.xmm[row.a[1]], self.xmm[row.b[1]], 0
            for shift in (0, 64):
                one, two = left >> shift & x.MASK[8], right >> shift & x.MASK[8]
                value |= (one if x.to_float(one) < x.to_float(two) else two) << shift
            self.xmm[row.a[1]] = value
        else:
            super().step_vector(row, op)


class Run:
    def __init__(self, image, case, fn, patches=None):
        (self.label, self.index, vip, mm, stake, self.lanes, self.exchange_lane, staking,
         self.expected, self.trace_rule) = case[:10]
        base = case[10] if len(case) > 10 else BASE
        self.start, _, self.staked_vector_fn, self.shift = FUNCTIONS[fn]
        self.staking = staking
        self.trace = []
        self.reports = 0
        self.grown = 0
        m = Machine(image, patches)
        m.real = frozenset((READER, LOOKUP))
        mem = m.memory
        mem.reset(USED)
        mem.statics.update({SLOT_READER: READER, SLOT_REPORT: MARK_REPORT, SLOT_GROW: MARK_GROW,
                            SLOT_STAKED: MARK_STAKED, ONCE_SPOT: 0, ONCE_DEX: 0})
        w = mem.write
        mem.put_bytes(EXCHANGE, bytes(0x4100))
        # The instantiation keeps +0x60 (today) and +0x3f0 (volume map) and moves every field
        # from +0x7c8 up by 0xb70, so both read today from the argument base.
        w(EXCHANGE - self.shift + 0x60, 4, TODAY)
        w(EXCHANGE + 0x7C8, 8, 8)
        w(EXCHANGE + 0x7D0, 8, 0)
        for (table, rows, at, fmt) in ((0x7E0, vip, VIP_AT, "<4dQd"), (0x7F8, mm, MM_AT, "<2d"),
                                       (0x810, stake, STAKE_AT, "<2d")):
            w(EXCHANGE + table, 8, at)
            w(EXCHANGE + table + 8, 8, len(rows))
            for i, row in enumerate(rows):
                mem.put_bytes(at + struct.calcsize(fmt) * i, struct.pack(fmt, *row))
        mem.put_bytes(EXCHANGE + 0x840, struct.pack("<4d", *base))
        w(EXCHANGE + 0xFB0, 8, I64_MIN)
        w(EXCHANGE + 0x40A0, 8, I64_MIN)
        # +0x3ca0 index: entries vector (48-byte buckets: hash, key at +8, value at +0x1c),
        # hashbrown control bytes and usize slots below them, SipHash keys.
        mem.put_bytes(ENTRIES, b"".join(struct.pack("<Q", HASH) + key + b"\x99" * 20 for key in self.index))
        w(EXCHANGE + 0x3CA0, 8, len(self.index))
        w(EXCHANGE + 0x3CA8, 8, ENTRIES)
        w(EXCHANGE + 0x3CB0, 8, len(self.index))
        ctrl = bytearray(b"\xff" * (BUCKET_MASK + 1 + 16))
        for i in range(len(self.index)):
            bucket = (HASH + i) & BUCKET_MASK
            ctrl[bucket] = ctrl[bucket + 16] = HASH >> 57
            w(CTRL - 8 * (bucket + 1), 8, i)
        mem.put_bytes(CTRL, bytes(ctrl))
        w(EXCHANGE + 0x3CB8, 8, CTRL)
        w(EXCHANGE + 0x3CC0, 8, BUCKET_MASK)
        w(EXCHANGE + 0x3CC8, 8, 0)
        w(EXCHANGE + 0x3CD0, 8, len(self.index))
        w(EXCHANGE + 0x3CD8, 8, K0)
        w(EXCHANGE + 0x3CE0, 8, K1)
        mem.put_bytes(USER_AT, USER)
        w(OUT, 8, x.POISON)
        mem.put_bytes(VOLUME_ROWS, bytes(0x40))
        m.calls.update({HASH_FN: self.on_hash, FEE_LOOKUP: self.on_fee_lookup, SUBS_LOOKUP: self.on_subs,
                        VOLUME_LOOKUP: self.on_volume, WINDOW: self.on_window,
                        self.staked_vector_fn: self.on_staked_vector})
        m.slots.update({MARK_REPORT: self.on_report, MARK_GROW: self.on_grow, MARK_STAKED: self.on_staked})
        self.m = m

    def key(self, address):
        return self.m.memory.bytes_at(address, 20)

    def on_hash(self, m):
        require((m.regs[x.RDI], m.regs[x.RSI]) == (K0, K1) and self.key(m.regs[x.RDX]) == USER, "hash arguments")
        self.trace.append("hash")
        m.regs[x.RAX] = HASH

    def on_fee_lookup(self, m):
        require(m.regs[x.RDI] == TRACKER + 0xB0, "fee map is tracker +0xb0")
        self.trace.append(("state", self.key(m.regs[x.RSI])))
        m.regs[x.RAX] = 0

    def on_subs(self, m):
        require(m.regs[x.RDI] == EXCHANGE + 0x3C58 and self.key(m.regs[x.RSI]) == USER, "sub-account list key")
        self.trace.append("subs")
        m.regs[x.RAX] = 0

    def on_volume(self, m):
        # `add rax, 0x3f0` is an immediate the instantiation keeps, so its map sits 0xb70 lower.
        require(m.regs[x.RDI] == EXCHANGE - self.shift + 0x3F0 and self.key(m.regs[x.RSI]) == USER, "volume row key")
        self.trace.append("volume")
        m.regs[x.RAX] = VOLUME_ROWS

    def on_window(self, m):
        require(m.regs[x.RDI] == VOLUME_ROWS + 0x20, "spot window of the user's row")
        require(m.regs[x.RSI] & x.MASK[4] == TODAY and m.regs[x.RDX] & x.MASK[4] == 14, "window today and days")
        self.trace.append("window")
        m.regs[x.RAX], m.regs[x.RDX] = self.lanes
        m.keep_rdx = True

    def on_report(self, m):
        self.trace.append("report")
        self.reports += 1

    def on_grow(self, m):
        vector = m.regs[x.RDI]
        cap, ptr, length = (m.memory.read(vector + 8 * i, 8) for i in range(3))
        require(length == cap and self.grown < 4, "growth only when full")
        new = GROW_AT + 0x1000 * self.grown
        if cap:
            m.memory.copy(new, ptr, cap * 0x98)
        m.memory.write(vector, 8, cap * 2 + 4)
        m.memory.write(vector + 8, 8, new)
        self.grown += 1

    def on_staked(self, m):
        require(m.regs[x.RDI] == EXCHANGE + 0xE78 and self.key(m.regs[x.RSI]) == USER, "staked amount key")
        self.trace.append("staked")
        m.regs[x.RAX] = self.staking[0]

    def on_staked_vector(self, m):
        out, closure = m.regs[x.RDI], m.regs[x.RSI]
        status = m.memory.read(closure + 0x30, 8)
        require(m.memory.read(status, 2) == 0x1A2, "status word 0x1a2 before the call")
        self.trace.append("staked vector")
        for i, value in enumerate((0, 8, 0)):
            m.memory.write(out + 8 * i, 8, value)

    def run(self):
        stack = (self.staking[1],) if self.staking else (0,)
        args = {x.RDI: OUT, x.RSI: EXCHANGE - self.shift, x.RDX: USER_AT, x.RCX: TODAY,
                x.R8: self.exchange_lane, x.R9: 1 if self.staking else 0}
        require(self.m.run(self.start, args, stack) == OUT, "returns the output vector")
        mem = self.m.memory
        cap, ptr, length = (mem.read(OUT + 8 * i, 8) for i in range(3))
        require(length <= cap or (cap, ptr, length) == (0, 8, 0), "vector shape")
        records = []
        for i in range(length):
            at = ptr + 0x98 * i
            records.append({"tag": mem.read(at, 1), "word": mem.read(at + 4, 4),
                            "rates": tuple(mem.read(at + 8 + 8 * k, 8) for k in range(4)),
                            "level": mem.read(at + 0x28, 8), "date": mem.read(at + 0x70, 4),
                            "factor": mem.read(at + 0x78, 8), "user": mem.bytes_at(at + 0x80, 20)})
        return {"vector": (cap, ptr, length) if not length else ("cap", length), "records": records,
                "trace": tuple(self.trace), "reports": self.reports}


def expected(case):
    """Records as the Rust model emits them: tag 2, word 0, date 0, user last."""
    return [{"tag": 2, "word": 0, "rates": tuple(map(bits, rates)), "level": bits(level), "date": 0,
             "factor": bits(factor), "user": USER} for rates, level, factor in case[8]]


def run_cases(image, fn, patches=None, cases=None):
    """Returns (result, visited addresses) per case; a stopped run yields ("stopped", reason)."""
    results = []
    old = x.decode
    x.decode = decode_local
    try:
        for case in cases or CASES:
            run = Run(image, case, fn, patches)
            try:
                result = run.run()
            except (x.Halt, ValueError, x.EvidenceError) as error:
                result = ("stopped", str(error))
            results.append((result, frozenset(run.m.seen)))
    finally:
        x.decode = old
    return results


def check_case(case, result):
    label, trace_rule = case[0], case[9]
    require(isinstance(result, dict), "%s: %s" % (label, result))
    require(result["records"] == expected(case), "%s: records %r" % (label, result["records"]))
    if trace_rule in ("selected", "staked"):
        prefix = ("hash",) * (len(case[1]) > 1) + (("state", USER), "subs", "volume", "window")
        middle = ("staked", "staked vector") if trace_rule == "staked" else ()
        require(result["trace"] == prefix + middle + ("subs",), "%s: trace %r" % (label, result["trace"]))
    else:
        require(result["trace"] == trace_rule and result["vector"] == (0, 8, 0), "%s: early return %r" % (label, result))


# (address in 0x54c2af0, original byte, replacement, label): each must change some output.
CONTROLS = [
    (0x54C2B66, 0x74, 0x75, "one-key branch inverted"),
    (0x54C2B6B, 0x74, 0x75, "empty-index branch inverted"),
    (0x54C2BA7, 0x75, 0x74, "lookup result branch inverted"),
    (0x54C2BE7, 0x84, 0x85, "one-key match branch inverted"),
    (0x54C2BBD, 0x08, 0x10, "one-key compare reads the key eight bytes late"),
    (0x54C2B5E, 0xB0, 0xB8, "length read from the control pointer"),
    (0x3ED269D, 0x01, 0x02, "lookup reports a hit as two"),
    (0x3ED2643, 0x08, 0x10, "lookup compares the key eight bytes late"),
    (0x54C327F, 0x72, 0x73, "VIP scan stops on the first row below the total"),
    (0x54C3498, 0x73, 0x72, "MM scan stops on the first row above lane 0"),
    (0x54C3CB0, 0x77, 0x73, "stake first-row test inclusive"),
    (0x54C3CD8, 0x76, 0x72, "stake scan stops on an equal threshold"),
]

# Blend controls with the exact cases each must change. The minsd modrm edits make a lane take
# the tier value (replacement); predicate 3 -> 1 makes cmpunordsd a cmpltsd, which is false for
# a lane compared with itself, so a NaN current lane keeps NaN instead of taking the tier value.
VIP_ABOVE = ("VIP lanes 0 and 2 above the base keep the base", "NaN VIP rates on lanes 0 and 2 keep the base")
BLEND_CONTROLS = [
    (0x54C4382, 0xC8, 0xC9, "VIP lane 0 blend takes the row value (minsd xmm1, xmm1)", VIP_ABOVE),
    (0x54C43EC, 0xC8, 0xC9, "VIP lane 1 blend takes the row value (minsd xmm1, xmm1)",
     ("VIP lanes above the base keep the base",)),
    (0x54C4456, 0xC8, 0xC9, "VIP lane 2 blend takes the row value (minsd xmm1, xmm1)", VIP_ABOVE),
    (0x54C44C0, 0xC8, 0xC9, "VIP lane 3 blend takes the row value (minsd xmm1, xmm1)",
     ("VIP lanes above the base keep the base",)),
    (0x54C34E6, 0xD0, 0xD2, "MM lane 1 blend takes the add (minsd xmm2, xmm2)",
     ("an MM add above the VIP add keeps the VIP add",)),
    (0x54C3522, 0xC8, 0xC9, "MM lane 3 blend takes the add (minsd xmm1, xmm1)",
     ("an MM add above the VIP add keeps the VIP add",)),
    (0x54C4376, 0x03, 0x01, "VIP lane 0 NaN test made cmpltsd", ("NaN base lanes take the VIP rates",)),
    (0x54C43E0, 0x03, 0x01, "VIP lane 1 NaN test made cmpltsd", ("NaN base lanes take the VIP rates",)),
    (0x54C444A, 0x03, 0x01, "VIP lane 2 NaN test made cmpltsd", ("NaN base lanes take the VIP rates",)),
    (0x54C44B4, 0x03, 0x01, "VIP lane 3 NaN test made cmpltsd", ("NaN base lanes take the VIP rates",)),
    (0x54C34EB, 0x03, 0x01, "MM lane 1 NaN test made cmpltsd", ("NaN base lanes 1 and 3 take the MM add",)),
    (0x54C3516, 0x03, 0x01, "MM lane 3 NaN test made cmpltsd", ("NaN base lanes 1 and 3 take the MM add",)),
]


def check(target=None):
    image = x.load_image(target or x.BINARY, SHA)
    summary, seen = {}, {}
    for fn, (start, end, _, _) in FUNCTIONS.items():
        require(image.exact_fde(start) == (start, end), "selection FDE %s" % fn)
        results = run_cases(image, fn)
        for case, (result, _) in zip(CASES, results):
            check_case(case, result)
        summary[fn] = [r for r, _ in results]
        seen[fn] = set().union(*(s for _, s in results))
    require(summary["0x54c2af0"] == summary["0x54c4510"], "instantiation gives the same results")
    gate = x.decode_range(image, 0x54C2B11, 0x54C2BF0)
    reached = sum(row.va in seen["0x54c2af0"] for row in gate)
    require(reached == len(gate), "every gate instruction is interpreted")
    detected = []
    base = summary["0x54c2af0"]
    for address, original, replacement, label in CONTROLS:
        require(image.blob[image.offset(address)] == original, "control byte %#x" % address)
        mutated = [r for r, _ in run_cases(image, "0x54c2af0", {address: replacement})]
        require(mutated != base, "control not detected: " + label)
        detected.append(label)
    for address, original, replacement, label, aimed in BLEND_CONTROLS:
        require(image.blob[image.offset(address)] == original, "control byte %#x" % address)
        mutated = [r for r, _ in run_cases(image, "0x54c2af0", {address: replacement})]
        changed = tuple(case[0] for case, one, two in zip(CASES, base, mutated) if one != two)
        require(changed == aimed, "blend control %s changes %r" % (label, changed))
        detected.append(label)
    digest = hashlib.sha256(repr(base).encode()).hexdigest()
    return {"functions": list(FUNCTIONS), "cases": len(CASES), "gate_instructions": "%d of %d" % (reached, len(gate)),
            "local_sites": len(LOCAL_SITES), "outputs_sha256": digest, "controls_detected": len(detected)}


if __name__ == "__main__":
    print(check())
