#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11358: what #115's account class setter 0x2c767d0 does after its admission checks.

The pinned ELF is read as data and never executed. tools/x86_115.py interprets 0x2c767d0 from its own
bytes, from the entry through the two transition paths (0x2c76d9e and 0x2c771ac) to the reply word.
The admission state (vault collection, perpetual DEX records, token list) is built as in
RE-012-i11358-account-class-setter-admission, with no vault and no deployer match, so every case reaches
a transition. Interpreted here: the portfolio margin thresholds and the sum over the perpetual DEX
records (+0x7c8, count +0x7d0, stride 0x510, factor f64 +0x4e0), the user count +0xb90 and its limit
+0x788, the class write at +0x3c of the row that the index at +0x968 yields, and the one-entry form of
the set at +0x3ca0 (length +0x3cb0, entry pointer +0x3ca8, key at entry +8). Hooks, each checking its
arguments: the open exposure check 0x2c774c0, the volume lookup 0x4716880/0x29dfea0/0x294bcd0, the
account value slot 0x64e7b60, the DEX user lookup 0x4716be0 and the DEX value slot 0x64e6d20, the
saturation report slot 0x64e4ea8, the holdings lookup slot 0x64e6498 with any_open (slot 0x64e7ef8) and
the second holdings predicate (slot 0x64e7190), the row index 0x2b6e540/0x26fe6d0/0x26f6bd0, the hashed
set lookup 0x4717440/0x3ed25b0, and the three calls after the write: 0x2a8cc70, 0x2a88c90, 0x2c37ee0.

    python3 -B research/work-items/RE-012-i11358-account-class-transitions/verify.py [--write]

Prints observations.txt. --write also writes vectors.tsv, which src/hl-node reads in its tests.
"""
import hashlib
import itertools
import math
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-012-i11358-account-class-setter-admission"))
import x86_115 as X  # noqa: E402
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, RSP  # noqa: E402
import verify as adm  # noqa: E402

SHA = adm.SHA
ENTRY = adm.ENTRY
OK = 0x1A2
U, OTHER, EX, OUT, USER, CALLER, CLASS_ROW = adm.U, adm.OTHER, adm.EX, adm.OUT, adm.USER, adm.CALLER, adm.CLASS_ROW
PERP, PERP_INNER = adm.PERP, adm.PERP_INNER

OPEN, VLM_MAP, VLM_ARG, VLM = 0x2C774C0, 0x4716880, 0x29DFEA0, 0x294BCD0
DEX_USER, IDX_HASH, IDX_FIND, IDX_ENTRY = 0x4716BE0, 0x2B6E540, 0x26FE6D0, 0x26F6BD0
SET_HASH, SET_FIND, AFTER_SET, REGISTRY, RECORD = 0x4717440, 0x3ED25B0, 0x2A8CC70, 0x2A88C90, 0x2C37EE0
AV_SLOT, DEX_SLOT, SAT_SLOT, HOLD_SLOT, ANY_SLOT, OTHER_SLOT = (
    0x64E7B60, 0x64E6D20, 0x64E4EA8, 0x64E6498, 0x64E7EF8, 0x64E7190)
NEG_SLOT, UNWRAP_SLOT, LAZY_SLOT = 0x64E00C0, 0x64DF6A0, 0x64DF9F0
LAZY_STATE, LAZY_DEFAULT = 0x64FDAF8, 0x64FDA80
I64_MAX, I64_MIN = (1 << 63) - 1, -(1 << 63)
CAP = 0x147AE147AE147AE  # i64::MAX / 100

VLM_PTR = HEAP_BASE + 0x500
VLM_TOKEN = 0xC0FFEE
HOLD = HEAP_BASE + 0x580
NEW_ROW = HEAP_BASE + 0x600
FOUND = HEAP_BASE + 0x700
DEX_ROWS = HEAP_BASE + 0x800
SET_ENTRY = HEAP_BASE + 0x900


def s64(v):
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >> 63 else v


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


class Panic(Exception):
    pass


def dex_value(raw, factor):
    """One record's term: f64(raw) * factor, non-finite to 0, saturating to i64, |.| capped at CAP."""
    x = float(raw) * factor
    if not math.isfinite(x):
        v = 0
    elif x >= 2.0 ** 63:
        v = I64_MAX
    elif x <= -(2.0 ** 63):
        v = I64_MIN
    else:
        v = int(x)
    if v == I64_MIN:
        raise Panic("negate")
    return max(-CAP, min(CAP, v))


def sat_add(a, b, reports):
    s = a + b
    if s > I64_MAX or s < I64_MIN:
        reports.append("saturated")
        return I64_MAX if s > 0 else I64_MIN
    return s


def model(c):
    """The reconstruction. Returns (reply, payload, class written, user count, calls, reports) or "panic"."""
    mode, cls, flag = c["mode"], c["class"], c["flag"]
    reports = []
    if flag and mode == 4:
        if c["av"] < 0:
            return "panic"
        total = 0
        try:
            for raw, factor in c["dex"]:
                total = sat_add(total, dex_value(raw, factor), reports)
        except Panic:
            return "panic"
        value = sat_add(c["av"], total, reports)
        if c["volume"] < c["min_volume"] and value < c["min_av"]:
            return (0x187, (c["min_volume"] / 100.0, c["min_av"] / 1e6), None, c["count"], (), tuple(reports))
    if flag and cls == 3 and c["open"]:
        return (0x182, None, None, c["count"], (), tuple(reports))
    pm = cls == 4 or (flag and mode == 4)
    if pm:
        if c["open"]:
            return (0x183, None, None, c["count"], (), tuple(reports))
        if flag and mode == 4:
            if c["any_open"]:
                return (0x183, None, None, c["count"], (), tuple(reports))
            if c["count"] >= c["max"]:
                return (0x18B, None, None, c["count"], (), tuple(reports))
        elif c["other"]:
            return (0x183, None, None, c["count"], (), tuple(reports))
    count = c["count"]
    row_class = cls if c["found"] else 0
    if mode == 4:
        count = count + 1 if count + 1 < 1 << 64 else (1 << 64) - 1
    if row_class == 4:
        count = max(count - 1, 0)
    calls = []
    if c["alias"]:
        calls.append("alias")
    if pm:
        calls.append("registry")
    if mode != 1:
        calls.append(f"record{5 if mode == 3 else 6}")
    return (OK, None, mode, count, tuple(calls), tuple(reports))


class Run(adm.Run):
    def __init__(self, image):
        super().__init__(image)
        m = self.m
        m.step = lambda row: X.Machine.step(m, row)  # run through the transitions
        for slot, hook in ((AV_SLOT, self.av), (DEX_SLOT, self.dex_slot), (SAT_SLOT, self.sat),
                           (HOLD_SLOT, self.hold), (ANY_SLOT, self.any_open), (OTHER_SLOT, self.other),
                           (NEG_SLOT, self.neg), (UNWRAP_SLOT, self.unwrap), (LAZY_SLOT, self.lazy)):
            fake = 0xC0DE1000 + slot - 0x64DF000
            m.memory.statics[slot] = fake
            m.slots[fake] = hook
        m.memory.statics[LAZY_STATE] = 0
        m.calls.update({OPEN: self.open, VLM_MAP: self.vlm_map, VLM_ARG: self.vlm_arg, VLM: self.vlm,
                        DEX_USER: self.dex_user, IDX_HASH: self.idx_hash, IDX_FIND: self.idx_find,
                        IDX_ENTRY: self.idx_entry, SET_HASH: self.set_hash, SET_FIND: self.set_find,
                        AFTER_SET: self.after_set, REGISTRY: self.registry, RECORD: self.record})

    def acct(self, addr, what):
        require(self.m.memory.bytes_at(addr, 20) == U, what + " account")

    # hooks -----------------------------------------------------------
    def open(self, m):
        ctx = m.regs[RDI]
        mem = m.memory
        require([mem.read(ctx + 8 * i, 8) for i in range(4)] == [EX + 0x7C0, EX + 0x3AC0, EX + 0x3CE8, USER],
                "open check context")
        require(mem.read(ctx + 0x20, 8) == CLASS_ROW, "open check row")
        self.trace.append("open")
        m.regs[RAX] = int(self.case["open"])

    def vlm_map(self, m):
        require(m.regs[RDI] == EX + 0x3C58, "volume map")
        require(m.memory.bytes_at(m.regs[RSI], 20) == adm.C, "volume map key is the caller")
        self.trace.append("vlm_map")
        m.regs[RAX] = VLM_PTR

    def vlm_arg(self, m):
        mem = m.memory
        require(mem.read(mem.read(m.regs[RDI], 8), 8) == EX and m.regs[RSI] & 0xFFFFFFFF == 0, "volume argument")
        require(m.memory.bytes_at(m.regs[RDX], 20) == adm.C, "volume argument key is the caller")
        m.regs[RAX] = VLM_TOKEN

    def vlm(self, m):
        require(m.regs[RDI] == VLM_PTR and m.regs[RSI] == VLM_TOKEN, "volume call")
        require(m.memory.read(m.regs[RDX], 8) == EX, "volume exchange")
        self.trace.append("vlm")
        m.regs[RAX] = self.case["volume"]

    def av(self, m):
        require(m.regs[RDI] == EX + 0x80 and m.regs[RDX] == EX + 0x3AD8, "account value arguments")
        self.acct(m.regs[RSI], "account value")
        self.trace.append("av")
        m.regs[RAX] = self.case["av"] & X.MASK[8]

    def dex_user(self, m):
        i = (m.regs[RDI] - PERP - 0x60) // 0x510
        require(m.regs[RDI] == PERP + 0x510 * i + 0x60 and 0 <= i < len(self.case["dex"]), "DEX user map")
        self.acct(m.regs[RSI], "DEX user")
        self.dex_i = i
        m.regs[RAX] = DEX_ROWS + 0x10 * i if i % 2 == 0 else 0  # odd records use the lazy default

    def dex_slot(self, m):
        i = self.dex_i
        rec = PERP + 0x510 * i
        mem = m.memory
        want = DEX_ROWS + 0x10 * i if i % 2 == 0 else LAZY_DEFAULT
        require(m.regs[RSI] == want and m.regs[RDX] & 0xFFFFFFFF == 1 and m.regs[RCX] & 0xFFFFFFFF == 1,
                "DEX value arguments")
        require(m.regs[R9] == rec + 0x148 and mem.read(m.regs[RSP], 8) == rec, "DEX value record")
        self.trace.append("dex")
        mem.write(m.regs[RDI], 8, self.case["dex"][i][0] & X.MASK[8])

    def sat(self, m):
        require(m.regs[RDI] & 0xFFFFFFFF == 0, "saturation report")
        self.reports.append("saturated")

    def neg(self, m):
        raise X.Panicked("negate")

    def unwrap(self, m):
        raise X.Panicked("unwrap")

    def lazy(self, m):
        raise SystemExit("FAIL: the lazy default was initialised")

    def hold(self, m):
        require(m.regs[RDI] == EX + 0x670, "holdings map")
        self.acct(m.regs[RSI], "holdings")
        self.trace.append("hold")
        m.regs[RAX] = HOLD

    def any_open(self, m):
        require(m.regs[RDI] == HOLD, "any_open holdings")
        self.trace.append("any_open")
        m.regs[RAX] = int(self.case["any_open"])

    def other(self, m):
        require(m.regs[RDI] == HOLD, "second predicate holdings")
        self.trace.append("other")
        m.regs[RAX] = int(self.case["other"])

    def idx_hash(self, m):
        require((m.regs[RDI], m.regs[RSI]) == (0x9A0A, 0x9A8A), "index hash keys")
        self.acct(m.regs[RDX], "index hash")
        m.regs[RAX] = 0x4A54

    def idx_find(self, m):
        mem = m.memory
        require(m.regs[RDI] == EX + 0x980 and m.regs[RSI] == 0x4A54, "index find")
        probe = m.regs[RDX]
        self.acct(mem.read(probe, 8), "index probe")
        require(mem.read(probe + 8, 8) == 0x970A and mem.read(probe + 16, 8) == 0x978A, "index probe table")
        m.regs[RAX] = FOUND if self.case["found"] else 0

    def idx_entry(self, m):
        mem = m.memory
        e = m.regs[RDI]
        require(mem.read(e + 8, 8) == EX + 0x968, "entry map")
        if self.case["found"]:
            # tag 0, the bucket, then the table and the hash
            require(mem.read(e, 8) == 0 and mem.read(e + 16, 8) == FOUND, "occupied entry")
            require(mem.read(e + 0x18, 8) == EX + 0x980 and mem.read(e + 0x20, 8) == 0x4A54, "occupied entry table")
            row = CLASS_ROW
        else:
            # the table (nonzero), the hash, then the key
            require(mem.read(e, 8) == EX + 0x980 and mem.read(e + 16, 8) == 0x4A54, "vacant entry")
            self.acct(e + 0x18, "vacant entry key")
            row = NEW_ROW
            mem.write(NEW_ROW + 0x3C, 1, 0)
        self.trace.append("entry")
        self.row_used = row
        m.regs[RAX] = row

    def set_hash(self, m):
        require((m.regs[RDI], m.regs[RSI]) == (0x3CD8A, 0x3CE0A), "set hash keys")
        self.acct(m.regs[RDX], "set hash")
        m.regs[RAX] = 0x5E7

    def set_find(self, m):
        require(m.regs[RDI] == EX + 0x3CA0 and m.regs[RSI] == 0x5E7, "set find")
        self.acct(m.regs[RDX], "set find")
        self.trace.append("set_find")
        m.regs[RAX] = int(self.case["alias"])

    def after_set(self, m):
        require(m.regs[RDI] == EX + 0x3F0, "alias call state")
        self.acct(m.regs[RSI], "alias call")
        self.calls.append("alias")

    def registry(self, m):
        require(m.regs[RDI] == EX, "registry call state")
        self.acct(m.regs[RSI], "registry call")
        self.calls.append("registry")

    def record(self, m):
        require(m.regs[RDI] == EX, "record state")
        self.acct(m.regs[RSI], "record")
        require(m.regs[RDX] & 0xFFFFFFFF == self.case["mode"], "record mode")
        self.calls.append(f"record{m.regs[RCX] & 0xFFFFFFFF}")

    # state -----------------------------------------------------------
    def run(self, case):
        self.case, self.trace, self.calls, self.reports, self.row_used = case, [], [], [], None
        self.iter_items, self.outcome_out = [], None
        m = self.m
        mem = m.memory
        mem.reset(adm.USED)
        self.zero(EX, 0x4000)
        mem.put_bytes(USER, U)
        mem.put_bytes(CALLER, adm.C)
        self.zero(CLASS_ROW, 0x60)
        self.zero(NEW_ROW, 0x60)
        mem.write(CLASS_ROW + 0x3C, 1, case["class"])
        mem.write(EX + 0xA18, 8, 4)  # ring vault form, no vault
        mem.write(EX + 0xB0, 8, adm.TOKENS)
        mem.write(EX + 0xB8, 8, 1)
        self.zero(adm.TOKENS, 0x158)
        mem.write(EX + 0x6C8, 8, 1)
        mem.write(EX + 0x6D0, 8, adm.RING)
        mem.write(EX + 0x6D8, 8, 0)
        mem.write(EX + 0x6E0, 8, 0)
        mem.write(EX + 0x7C8, 8, PERP)
        mem.write(EX + 0x7D0, 8, len(case["dex"]))
        for i, (_, factor) in enumerate(case["dex"]):
            rec, inner = PERP + 0x510 * i, PERP_INNER + 0x100 * i
            self.zero(rec, 0x510)
            self.zero(inner, 0x100)
            mem.write(rec + 0x4A0, 8, inner)
            mem.put_bytes(inner + 0x70, OTHER)
            mem.put_bytes(rec + 0x4E0, struct.pack("<d", factor))
        mem.write(EX + 0x790, 8, case["min_volume"])
        mem.write(EX + 0x798, 8, case["min_av"] & X.MASK[8])
        mem.write(EX + 0x788, 8, case["max"])
        mem.write(EX + 0xB90, 8, case["count"])
        mem.write(EX + 0x9A0, 8, 0x9A0A)
        mem.write(EX + 0x9A8, 8, 0x9A8A)
        mem.write(EX + 0x970, 8, 0x970A)
        mem.write(EX + 0x978, 8, 0x978A)
        shape = case["set"]
        mem.write(EX + 0x3CD8, 8, 0x3CD8A)
        mem.write(EX + 0x3CE0, 8, 0x3CE0A)
        if shape == "empty":
            mem.write(EX + 0x3CB0, 8, 0)
        elif shape in ("one", "one-other"):
            mem.write(EX + 0x3CB0, 8, 1)
            mem.write(EX + 0x3CA8, 8, SET_ENTRY)
            self.zero(SET_ENTRY, 0x20)
            mem.put_bytes(SET_ENTRY + 8, U if shape == "one" else OTHER)
        else:
            mem.write(EX + 0x3CB0, 8, 2)
        args = {RDI: OUT, RSI: EX, RDX: USER, RCX: CALLER, R8: case["mode"], R9: case["flag"]}
        try:
            m.run(ENTRY, args)
        except X.Panicked:
            return "panic"
        require(m.regs[RAX] == OUT, "return value is the out pointer")
        reply = mem.read(OUT, 2)
        payload = None
        if reply == 0x187:
            payload = struct.unpack("<dd", mem.bytes_at(OUT + 8, 16))
        written = None
        if self.row_used is not None:
            written = mem.read(self.row_used + 0x3C, 1)
        else:
            require(mem.read(CLASS_ROW + 0x3C, 1) == case["class"], "class unchanged without a write")
        return (reply, payload, written, mem.read(EX + 0xB90, 8), tuple(self.calls), tuple(self.reports))


def base(**kw):
    c = dict(vault=False, outcome=False, open=False, any_open=False, other=False, count=0, max=10, volume=0, min_volume=0, av=0,
             dex=[], min_av=0, found=True, set="empty")
    c.update(kw)
    c["alias"] = c["set"] in ("one", "hashed-hit")
    return c


def cases():
    paths = [(mode, cls, 1) for mode in (1, 3, 4) for cls in range(5) if cls != mode]
    paths += [(3, 0, 0), (3, 2, 0)]
    out = []
    for (mode, cls, flag), open_, any_, other, (count, mx), found, shape in itertools.product(
            paths, (False, True), (False, True), (False, True), ((0, 1), (1, 1), (2, 5), ((1 << 64) - 1, 1 << 63)),
            (True, False), ("empty", "one", "one-other", "hashed-hit", "hashed-miss")):
        if not found and cls != 0:
            continue  # a vacant index entry comes with the default row of class 0
        out.append(base(mode=mode, **{"class": cls}, flag=flag, open=open_, any_open=any_, other=other,
                        count=count, max=mx, found=found, set=shape))
    # The thresholds, for every class from which mode 4 is reached.
    f = float
    threshold_sets = [
        dict(volume=99, min_volume=100, av=5, min_av=6),
        dict(volume=100, min_volume=100, av=5, min_av=6),
        dict(volume=99, min_volume=100, av=6, min_av=6),
        dict(volume=(1 << 64) - 1, min_volume=(1 << 63) + 1, av=0, min_av=1),
        dict(volume=0, min_volume=1, av=0, dex=[(3, f(2)), (7, f(1))], min_av=13),
        dict(volume=0, min_volume=1, av=0, dex=[(3, f(2)), (7, f(1))], min_av=14),
        dict(volume=0, min_volume=1, av=10, dex=[(-4, f(1)), (5, 0.5)], min_av=8),
        dict(volume=0, min_volume=1, av=10, dex=[(-4, f(1)), (5, 0.5)], min_av=9),
        dict(volume=0, min_volume=1, av=0, dex=[(1, math.inf), (1, math.nan), (2, f(3))], min_av=6),
        dict(volume=0, min_volume=1, av=0, dex=[(1, math.inf), (1, math.nan), (2, f(3))], min_av=7),
        dict(volume=0, min_volume=1, av=0, dex=[(I64_MAX, f(1))], min_av=CAP),
        dict(volume=0, min_volume=1, av=0, dex=[(I64_MAX, f(1))], min_av=CAP + 1),
        dict(volume=0, min_volume=1, av=0, dex=[(-5, 1e300)], min_av=-CAP),
        dict(volume=0, min_volume=1, av=0, dex=[(-5, 1e300)], min_av=-CAP + 1),
        dict(volume=0, min_volume=1, av=0, dex=[(-(2 ** 60), f(1))], min_av=-CAP),
        dict(volume=0, min_volume=1, av=0, dex=[(-(2 ** 60), f(1))], min_av=-CAP + 1),
        dict(volume=0, min_volume=1, av=I64_MAX, dex=[(1, f(1))], min_av=I64_MAX),
        dict(volume=0, min_volume=1, av=I64_MAX - 2, dex=[(1, f(2)), (1, f(2))], min_av=I64_MAX),
        dict(volume=0, min_volume=1, av=0, dex=[(2 ** 62, f(4))], min_av=0),
        dict(volume=0, min_volume=1, av=0, dex=[(-(2 ** 62), f(2))], min_av=0),
        dict(volume=0, min_volume=1, av=0, dex=[(-(2 ** 62), f(1.99))], min_av=0),
        dict(volume=0, min_volume=12345, av=-1, min_av=1),
        dict(volume=0, min_volume=1234567, av=0, min_av=987654321),
    ]
    for cls, t in itertools.product((0, 1, 2, 3), threshold_sets):
        out.append(base(mode=4, **{"class": cls}, flag=1, **t))
    return out


def key(result):
    if result == "panic":
        return "panic"
    reply, payload, written, count, calls, reports = result
    p = "-" if payload is None else ",".join(repr(x) for x in payload)
    w = "-" if written is None else str(written)
    return "\t".join([f"{reply:#x}", p, w, str(count), ",".join(calls) or "-", ",".join(reports) or "-"])


def main():
    image = X.load_image(X.BINARY, SHA)
    start, end = image.exact_fde(ENTRY)
    runner = Run(image)
    lines = [f"target {SHA}", f"fde {start:#x}..{end:#x} ({end - start} bytes)"]
    header = ("mode\tclass\tflag\topen\tany_open\tother\tcount\tmax\tvolume\tmin_volume\tav\tdex\tmin_av\tfound\t"
              "alias\treply\tpayload\twritten\tcount_after\tcalls\treports")
    vectors = [header]
    counts, traces = {}, set()
    all_cases = cases()
    for case in all_cases:
        got = runner.run(case)
        want = model(case)
        require(got == want, f"case {case}: target {got!r}, model {want!r}")
        k = got if got == "panic" else f"{got[0]:#x}"
        counts[k] = counts.get(k, 0) + 1
        traces.add(tuple(runner.trace))
        dex = ";".join(f"{raw}:{factor!r}" for raw, factor in case["dex"]) or "-"
        row = [case["mode"], case["class"], case["flag"], int(case["open"]), int(case["any_open"]),
               int(case["other"]), case["count"], case["max"], case["volume"], case["min_volume"], case["av"], dex,
               case["min_av"], int(case["found"]), int(case["alias"])]
        vectors.append("\t".join(map(str, row)) + "\t" + key(got))
    vectors = [vectors[0]] + sorted(set(vectors[1:]))
    lines.append(f"cases {len(all_cases)}, all equal to the model")
    lines += [f"  result {k}: {counts[k]}" for k in sorted(counts)]
    lines.append(f"distinct hook traces {len(traces)}")
    lines.append(f"instructions reached {len(runner.m.seen)}")
    lines.append(f"vector rows {len(vectors) - 1}")
    controls = [
        (0x2C76DA9, 0x03, "portfolio margin mode 4 -> 3 (cmp bpl,4)"),
        (0x2C77187, 0x02, "unified account class 3 -> 2 (cmp ebx,3)"),
        (0x2C771AE, 0x03, "portfolio margin class 4 -> 3 (cmp ecx,4)"),
        (0x2C77198, 0x83, "open exposure reply 0x182 -> 0x183"),
        (0x2C77218, 0x8C, "user limit reply 0x18b -> 0x18c"),
        (0x2C77138, 0x88, "threshold reply 0x187 -> 0x188"),
        (0x2C77105, 0x7C, "account value test jge -> jl"),
        (0x2C770F9, 0x72, "volume test jae -> jb"),
        (0x2C773EF, 0x03, "record skipped for mode 1 -> 3"),
        (0x2C77401, 0x04, "record argument mode 3 -> 4"),
        (0x2C773FB, 0x07, "record argument 5 -> 7"),
        (0x2C77324, 0xC8, "user count increment -> decrement (inc rax -> dec rax)"),
        (0x2C76FF9, 0xAF, "upper clamp i64::MAX/100 low byte 0xae -> 0xaf"),
        (0x2C76F5D, 0x7E, "non-finite test jg -> jle"),
        (0x2C77375, 0x02, "one-entry set length 1 -> 2"),
    ]
    for va, byte, name in controls:
        orig = image.blob[image.offset(va)]
        require(orig != byte, f"control {name} changes nothing")
        runner.m.patches = {va: byte}
        runner.m.cache.clear()
        detected = False
        for case in all_cases:
            try:
                got = runner.run(case)
            except (X.Halt, SystemExit):
                detected = True
                break
            if got != model(case):
                detected = True
                break
        runner.m.patches = {}
        runner.m.cache.clear()
        require(detected, f"control not detected: {name}")
        lines.append(f"control detected: {name} (byte {orig:#04x} at {va:#x} -> {byte:#04x})")
    sys.stdout.write("\n".join(lines) + "\n")
    text = "\n".join(vectors) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(text)
    else:
        require((HERE / "vectors.tsv").read_text() == text, "vectors.tsv differs; run with --write")
    print("vectors sha256", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
