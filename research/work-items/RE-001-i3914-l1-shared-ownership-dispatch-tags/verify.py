"""RE-001 #3914: node #115 sweep valuation dispatcher 0x2c32960, all five tags interpreted on target bytes.

The node binary is never executed. tools/x86_115.py interprets the dispatcher's own instructions from the pinned ELF;
every call it makes (map lookups, valuation helpers, the collector, panics, the overflow diagnostic) is served by a hook
that checks the arguments the target passes and returns a fixture value. Tags 0, 1 and 4 were opaque in the earlier
sweep-selection packet; tags 2 and 3 re-check the tag2-zero and tag3-net packets against executed bytes.

    python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-dispatch-tags/verify.py [--write]

--write regenerates records.json and src/l1-shared/tests/sweep_valuation_vectors.tsv.
"""
import hashlib
import json
import math
import random
import struct
import sys
from pathlib import Path

import capstone
import numpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402
from x86_115 import (R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, HEAP_BASE, Halt, Machine, Panicked,  # noqa: E402
                     load_image)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2c32960, 0x2c3323d
LANDING = 0x2c331e2                    # [LANDING, END) is reached only by unwinding
TABLE = 0x60a778
ARMS = [0x2c3298b, 0x2c32dc7, 0x2c32cb4, 0x2c32d7b, 0x2c32be0]
SLOTS = {                               # name: (R_X86_64_RELATIVE slot, its addend)
    "value": (0x64e6d20, 0x3beb980), "diag": (0x64e4ea8, 0x4524e40), "neg": (0x64e00c0, 0x1681de0),
    "unwrap": (0x64df6a0, 0x1680c30), "none": (0x64df830, 0x1680c10), "tag1": (0x64e7b60, 0x3bf4cb0),
    "t2_lookup": (0x64e7b50, 0x3c3bf50), "t2_rate": (0x64e78d0, 0x3bf61d0), "t2_scale": (0x64e71b8, 0x434f790),
    "t3_lookup": (0x64e6498, 0x369a210), "t3_net": (0x64e7b58, 0x36931e0), "dealloc": (0x64df4a0, 0x635de30),
    "once": (0x64df9f0, 0x5c87d50),
}
LOOKUP, ERRDROP, COLLECT = 0x4716be0, 0x44e0810, 0x23659e0
ONCE_STATE, DEFAULT = 0x64fdaf8, 0x64fda80
LOCATIONS = {0x6493650: "neg", 0x644d660: "signed add", 0x644d5f0: "unsigned add", 0x6432f58: "tag1/tag4 unwrap",
             0x644d6c0: "tag2 unwrap", 0x648b990: "clearinghouse 0 unwrap", 0x64768d8: "tag2 row", 0x648c4c0: "once"}
F64 = {0x459808: -2.0 ** 63, 0x459360: 2.0 ** 63, 0x458e50: 2.0 ** 63 - 1024}
LIMIT = 0x147ae147ae147ae               # i64::MAX / 100
BYPASS = 0x28f5c28f5c28f5c              # u64::MAX / 100
CAP16 = 10 ** 16
HYPE = 0x45505948
MIN, MAX, UMAX = -(1 << 63), (1 << 63) - 1, (1 << 64) - 1
M64 = UMAX
VECTORS = ROOT / "src/l1-shared/tests/sweep_valuation_vectors.tsv"

CTX = HEAP_BASE + 0x1000
KEY = HEAP_BASE + 0x100
ROWS = HEAP_BASE + 0x6000               # tag-2 metadata rows (stride 0x158)
NAME = HEAP_BASE + 0x200
VEC = HEAP_BASE + 0x8000
DEX0 = HEAP_BASE + 0x40000
DEX = 0x510
USED = 0x80000
HOOKBASE = 0xC0DE0000


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def s64(x):
    x &= M64
    return x - (1 << 64) if x >> 63 else x


def f2b(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


# ---------------------------------------------------------------------------------------------- model (independent)

class Panic(Exception):
    def __init__(self, site):
        super().__init__(site)
        self.site = site


def to_i64(x):
    """The f64 -> i64 step shared by tags 0 and 4: non-finite gives 0, finite values saturate."""
    if not math.isfinite(x):
        return 0
    if x >= 2.0 ** 63:
        return MAX
    if x < -2.0 ** 63:
        return MIN
    return int(x)


def scaled(value, rate):
    n = to_i64(float(value) * rate)
    if n == MIN:
        raise Panic("neg")
    return max(-LIMIT, min(LIMIT, n))


def tag0(rows):
    acc, diags = 0, 0
    for _present, value, rate in rows:
        total = acc + scaled(value, rate)
        if not MIN <= total <= MAX:
            diags += 1
            total = MAX if total > 0 else MIN
        acc = total
    return acc & M64, diags


def tag1(h):
    if s64(h) < 0:
        raise Panic("unwrap")
    return h, 0


def tag4(values, rate):
    acc, diags = 0, 0
    for v in values:
        c = v if v > BYPASS else max(scaled(v, rate), 0)
        acc += c
        if acc > UMAX:
            diags += 1
            acc = UMAX
    if acc >> 63:
        raise Panic("unwrap")
    return acc, diags


def tag2(mode, index, flag_a, payload, rate, flag_c, scaled_v, length, row_kind, row_name):
    if mode != 1:
        return 0, 0
    sel = payload if flag_a & 1 else 0
    if index == 0:
        return sel // 100, 0
    if rate == 0:
        return 0, 0
    res = scaled_v if flag_c & 1 else 0
    if index != 1:
        if index >= length:
            raise Panic("none")
        if not (row_kind == 4 and row_name == HYPE):
            return min(res, CAP16), 0
    if s64(res) < 0:
        raise Panic("unwrap")
    return res, 0


def tag3(net):
    return net, 0


# ---------------------------------------------------------------------------------------------- target facts

def facts(image):
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    require(image.exact_fde(START) == (START, END), "FDE extent")
    body = bytes(blob[image.offset(START):image.offset(START) + END - START])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, START))
    require(sum(i.size for i in insns) == len(body), "disassembly covers the FDE")
    table = [TABLE + struct.unpack_from("<i", blob, image.offset(TABLE) + 4 * t)[0] for t in range(5)]
    require(table == ARMS, "dispatch table")
    relative = image.relative()
    for name, (slot, target) in SLOTS.items():
        require(relative.get(slot) == target, "slot " + name)
    for va, value in F64.items():
        require(struct.unpack_from("<d", blob, image.offset(va))[0] == value, "f64 constant %#x" % va)
    require(struct.unpack_from("<I", blob, image.offset(0x459f10))[0] == HYPE, "HYPE word")
    for va in (0x5f21ca, 0x7d3212, 0x60ebfa):
        require(bytes(blob[image.offset(va):image.offset(va) + 43]) == b"called `Result::unwrap()` on an `Err` value",
                "unwrap message %#x" % va)
    locations = {hex(a): "%s:%d:%d" % image.location(a, relative) for a in LOCATIONS}
    text_va, text = image.text_bytes()
    arr = numpy.frombuffer(text, dtype=numpy.uint8)
    callers = []
    for opcode in (0xE8, 0xE9):           # call rel32 and jmp rel32 (tail call)
        at = numpy.nonzero(arr[:-5] == opcode)[0]
        disp = (arr[at + 1].astype(numpy.int64) | arr[at + 2].astype(numpy.int64) << 8
                | arr[at + 3].astype(numpy.int64) << 16 | arr[at + 4].astype(numpy.int64) << 24)
        disp = numpy.where(disp >= 1 << 31, disp - (1 << 32), disp)
        hits = at[(text_va + at + 5 + disp) == START]
        callers += [(int(text_va + a), "call" if opcode == 0xE8 else "jmp") for a in hits]
    # keep only sites that decode as that instruction inside a known FDE
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    real = []
    for site, kind in sorted(callers):
        try:
            lo, hi = image.fde(site)
        except x86_115.EvidenceError:
            continue
        code = bytes(blob[image.offset(lo):image.offset(lo) + hi - lo])
        if any(i.address == site and i.mnemonic == kind for i in md.disasm(code, lo)):
            real.append(site)
    callers = real
    require(not [s for s, v in relative.items() if v == START], "no RELATIVE slot names the dispatcher")
    return dict(target_sha256=SHA, fde=[hex(START), hex(END)], size=END - START, body_sha256=digest(body),
                instructions=len(insns), unwinding_only=[hex(LANDING), hex(END)],
                instructions_before_landing=sum(1 for i in insns if i.address < LANDING),
                dispatch_table=hex(TABLE), arms=[hex(a) for a in ARMS],
                slots={k: [hex(s), hex(t)] for k, (s, t) in SLOTS.items()},
                direct_calls=dict(lookup=hex(LOOKUP), error_drop=hex(ERRDROP), collect=hex(COLLECT)),
                statics=dict(once_state=hex(ONCE_STATE), default_value=hex(DEFAULT)),
                f64_constants={hex(k): v for k, v in F64.items()}, locations=locations,
                rel32_callers=[dict(site=hex(c), fde=hex(image.fde(c)[0])) for c in callers]), body, insns


# ---------------------------------------------------------------------------------------------- emulation

class Harness:
    def __init__(self, image, patches=None, statics=None):
        self.m = m = Machine(image, patches)
        self.events = []
        self.case = None
        for i, (name, (slot, _)) in enumerate(SLOTS.items()):
            hook = HOOKBASE + 0x100 * i
            m.memory.statics[slot] = hook
            m.slots[hook] = getattr(self, "h_" + name)
        m.calls[LOOKUP] = self.h_lookup
        m.calls[ERRDROP] = self.h_errdrop
        m.calls[COLLECT] = self.h_collect
        for va, value in (statics or {}).items():
            m.memory.statics[va] = value
        self.extra = statics or {}

    # helpers --------------------------------------------------------------------------------------------
    def rd(self, a, n=8):
        return self.m.memory.read(a, n)

    def wr(self, a, v, n=8):
        self.m.memory.write(a, n, v)

    def key_at(self, a):
        require(self.m.memory.bytes_at(a, 20) == self.case["key"], "key bytes passed on")

    def ret(self, v, rdx=None):
        self.m.regs[RAX] = v & M64
        if rdx is not None:
            self.m.regs[RDX] = rdx & M64
            self.m.keep_rdx = True

    # hooks ----------------------------------------------------------------------------------------------
    def h_lookup(self, m):
        i = (m.regs[RDI] - DEX0 - 0x60) // DEX
        require(m.regs[RDI] == DEX0 + i * DEX + 0x60 and i == self.next_dex, "lookup map of clearinghouse in order")
        self.key_at(m.regs[RSI])
        self.next_dex += 1
        present = self.case["rows"][i][0]
        self.ret(self.value_ptr(i) if present else 0)

    def value_ptr(self, i):
        return HEAP_BASE + 0x30000 + 0x40 * i

    def h_value(self, m):
        i = self.next_dex - 1
        present, value, _ = self.case["rows"][i]
        r = m.regs
        require(r[RSI] == (self.value_ptr(i) if present else DEFAULT), "valuation input or default")
        require((r[RDX], r[RCX], r[R9]) == (1, 1, DEX0 + i * DEX + 0x148), "valuation arguments")
        require(self.rd(r[RSP]) == DEX0 + i * DEX, "stack argument clearinghouse (calli pushes nothing here)")
        self.wr(r[RDI], value & M64)
        self.events.append("value")

    def h_once(self, m):
        r = m.regs
        require((r[RDI], r[RSI] & 0xFF, r[RCX], r[R8]) == (ONCE_STATE, 1, 0x648c498, 0x648c4c0), "Once::call args")
        require(self.rd(self.rd(r[RDX])) == DEFAULT, "Once closure captures the default slot")
        self.events.append("once")

    def h_diag(self, m):
        self.events.append(("diag", m.regs[RDI] & 0xFFFFFFFF, LOCATIONS.get(m.regs[RSI], hex(m.regs[RSI]))))

    def h_neg(self, m):
        require(m.regs[RDI] == 0x6493650, "neg Location")
        raise Panicked("neg")

    def h_unwrap(self, m):
        self.events.append(("unwrap", LOCATIONS.get(m.regs[R8], hex(m.regs[R8])), m.regs[RSI] & 0xFF))
        raise Panicked("unwrap")

    def h_none(self, m):
        require(m.regs[RDI] == 0x64768d8, "row Location")
        raise Panicked("none")

    def h_tag1(self, m):
        r = m.regs
        require((r[RDI], r[RDX]) == (CTX + 0x80, CTX + 0x3ad8), "tag1 arguments")
        self.key_at(r[RSI])
        self.ret(self.case["h"])

    def h_t2_lookup(self, m):
        c, r = self.case, m.regs
        require((r[RDI], r[RDX]) == (CTX + 0xd88, 1), "tag2 lookup arguments")
        self.key_at(r[RSI])
        self.ret(c["flag_a"], c["payload"])

    def h_t2_rate(self, m):
        c, r = self.case, m.regs
        require((r[RDI], r[RSI], r[RDX]) == (CTX + 0x80, c["index"], CTX + 0x3ad8), "tag2 rate arguments")
        self.ret(c["rate"])

    def h_t2_scale(self, m):
        c, r = self.case, m.regs
        sel = c["payload"] if c["flag_a"] & 1 else 0
        require((r[RDI], r[RSI], r[RDX], r[RCX], r[R8]) == (sel, c["index"], c["rate"], 0, CTX + 0x90),
                "tag2 scale arguments")
        self.ret(c["flag_c"], c["scaled"])

    def h_t3_lookup(self, m):
        require(m.regs[RDI] == CTX + 0x670, "tag3 lookup map")
        self.key_at(m.regs[RSI])
        self.ret(0x7E57_0000)

    def h_t3_net(self, m):
        r = m.regs
        require((r[RDI], r[RSI], r[RDX], r[RCX]) == (0x7E57_0000, CTX + 0x6c8, CTX + 0x80, CTX + 0x3ad8),
                "tag3 net arguments")
        self.ret(self.case["net"])

    def h_errdrop(self, m):
        require(self.rd(m.regs[RDI], 2) == 0x156, "dropped error value 0x156")
        self.events.append("errdrop")

    def h_collect(self, m):
        c, r = self.case, m.regs
        words = [self.rd(r[RSI] + 8 * k) for k in range(11)]
        require(words[:9] == iter_words(c), "collector iterator state")
        self.key_at(words[9])
        require([self.rd(words[10] + 8 * k) for k in range(3)] == [DEX0, CTX + 0x80, CTX + 0x670], "closure captures")
        vals = c["values"]
        for k, v in enumerate(vals):
            self.wr(VEC + 8 * k, v)
        cap = c["cap"]
        self.wr(r[RDI], cap)
        self.wr(r[RDI] + 8, VEC)
        self.wr(r[RDI] + 16, len(vals))

    def h_dealloc(self, m):
        r = m.regs
        require((r[RDI], r[RSI], r[RDX] & 0xFFFFFFFF) == (VEC, 8 * self.case["cap"], 0), "dealloc arguments")
        self.events.append("dealloc")

    # one run --------------------------------------------------------------------------------------------
    def run(self, tag, case):
        m = self.m
        m.memory.reset(USED)
        self.case, self.events, self.next_dex = case, [], 0
        m.memory.put_bytes(KEY, case["key"])
        m.memory.statics[ONCE_STATE] = case.get("once", 0)
        if tag in (0, 4):
            rows = case.get("rows") or [(0, 0, case.get("rate0", 1.0))]
            self.wr(CTX + 0x7c8, DEX0)
            self.wr(CTX + 0x7d0, case["n"])
            for i, (_p, _v, rate) in enumerate(rows):
                self.wr(DEX0 + i * DEX + 0x4e0, f2b(rate))
        if tag == 4:
            for k, off in enumerate((0xa18, 0xa20, 0xa28, 0xa30)):
                self.wr(CTX + off, case["coll"][k])
        if tag == 2:
            self.wr(CTX + 0x80, case["mode"], 4)
            self.wr(CTX + 0x88, case["index"])
            self.wr(CTX + 0xb0, ROWS)
            self.wr(CTX + 0xb8, case["length"])
            self.wr(NAME, case["row_name"], 4)
            if case["index"] < case["length"] and case["index"] < 8:
                row = ROWS + case["index"] * 0x158
                self.wr(row + 0x38, NAME)
                self.wr(row + 0x40, case["row_kind"])
        try:
            out = ("ok", m.run(START, {RDI: CTX, RSI: tag, RDX: KEY}))
        except Panicked as p:
            out = ("panic", str(p))
        diags = [e for e in self.events if isinstance(e, tuple) and e[0] == "diag"]
        return out, self.events, diags


def iter_words(c):
    a18, ptr, a28, a30 = c["coll"]
    if a18 == 1 << 63:
        f = 1 if ptr else 0
        return [f, 0, ptr, a28, f, 0, ptr, a28, a30 if ptr else 0]
    cap, head, length = a18, a28, a30
    if length == 0:
        b, e, second = 0, 0, 0
    else:
        phys = head - (cap if head >= cap else 0)
        room = cap - phys
        if length > room:
            b, e, second = phys, cap, length - room
        else:
            b, e, second = phys, phys + length, 0
    return [2, ptr + b * 0xd0, ptr + e * 0xd0, ptr, ptr + second * 0xd0, 0, ptr + e * 0xd0, ptr, second]


# ---------------------------------------------------------------------------------------------- vectors

def gen(rng):
    key = lambda: bytes(rng.randrange(256) for _ in range(20))
    edge_i = [0, 1, -1, 99, 100, LIMIT - 1, LIMIT, LIMIT + 1, -LIMIT, -LIMIT - 1, MAX, MIN, MIN + 1, 1 << 53, -(1 << 53)]
    rates = [1.0, 0.0, -0.0, 0.5, 1e-6, 2.0, 100.0, -1.0, -100.0, 1e300, -1e300, math.inf, -math.inf, math.nan,
             5e-324, 1.0000000000000002]
    cases = []
    # tag 0
    cases.append((0, dict(key=key(), n=0, rows=[])))
    for v in edge_i:
        for r in rates:
            cases.append((0, dict(key=key(), n=1, rows=[(rng.randrange(2), v, r)])))
    for _ in range(300):
        n = rng.randrange(1, 7)
        rows = [(rng.randrange(2), rng.choice(edge_i + [rng.randrange(MIN, MAX)] * 4),
                 rng.choice(rates + [rng.uniform(-3, 3)] * 4)) for _ in range(n)]
        cases.append((0, dict(key=key(), n=n, rows=rows, once=rng.choice([0, 0, 0, 1]))))
    for n, sign in ((100, 1), (101, 1), (102, -1), (103, 1), (101, -1)):
        rows = [(1, sign * LIMIT, 1.0)] * n
        cases.append((0, dict(key=key(), n=n, rows=rows)))
    cases.append((0, dict(key=key(), n=103, rows=[(1, LIMIT, 1.0)] * 101 + [(0, -LIMIT, 1.0)] * 2)))
    # tag 1
    for h in [0, 1, MAX, 1 << 63, UMAX, 12345] + [rng.randrange(1 << 64) for _ in range(60)]:
        cases.append((1, dict(key=key(), h=h)))
    # tag 2
    for _ in range(400):
        length = rng.randrange(0, 6)
        cases.append((2, dict(key=key(), mode=rng.choice([1, 1, 1, 0, 2]), index=rng.choice([0, 0, 1, 1, 2, 3, 4, 5, 7]),
                              flag_a=rng.choice([0, 1, 2, 3]), payload=rng.choice([0, 1, 99, 100, 101, 199, UMAX, rng.randrange(1 << 64)]),
                              rate=rng.choice([0, 0, 1, rng.randrange(1 << 64)]), flag_c=rng.choice([0, 1, 2, 3]),
                              scaled=rng.choice([0, 1, CAP16 - 1, CAP16, CAP16 + 1, MAX, 1 << 63, UMAX, rng.randrange(1 << 64)]),
                              length=length, row_kind=rng.choice([4, 4, 3, 5]),
                              row_name=rng.choice([HYPE, HYPE, HYPE + 1, 0x44505948]))))
    # tag 3
    for net in [0, 1, UMAX, 1 << 63, MAX] + [rng.randrange(1 << 64) for _ in range(30)]:
        cases.append((3, dict(key=key(), net=net)))
    # tag 4
    edge_u = [0, 1, 99, 100, BYPASS - 1, BYPASS, BYPASS + 1, LIMIT, LIMIT + 1, MAX, 1 << 63, UMAX, 1 << 53]
    def coll(rng, length):
        if rng.random() < 0.3:
            root = rng.choice([0, HEAP_BASE + 0x50000])
            return [1 << 63, root, rng.randrange(0, 4), rng.randrange(0, 50)]
        cap = rng.randrange(max(length, 1), length + 9)
        return [cap, HEAP_BASE + 0x60000, rng.randrange(0, 2 * cap), length if length <= cap else cap]
    cases.append((4, dict(key=key(), n=0, rows=[(0, 0, 1.0)], coll=[4, HEAP_BASE + 0x60000, 0, 0], values=[], cap=0)))
    for v in edge_u:
        for r in rates:
            cases.append((4, dict(key=key(), n=1, rows=[(0, 0, r)], coll=coll(rng, rng.randrange(0, 9)),
                                  values=[v], cap=1)))
    for _ in range(300):
        k = rng.randrange(0, 7)
        vals = [rng.choice(edge_u + [rng.randrange(1 << 64), rng.randrange(1 << 40)] * 3) for _ in range(k)]
        cases.append((4, dict(key=key(), n=rng.randrange(1, 4), rows=None,
                              rate0=rng.choice(rates + [rng.uniform(0, 3)] * 3),
                              coll=coll(rng, rng.randrange(0, 12)), values=vals,
                              cap=0 if k == 0 and rng.random() < 0.5 else k + rng.randrange(0, 3))))
    for case in cases:
        if case[0] == 4 and case[1]["rows"] is None:
            case[1]["rows"] = [(0, 0, case[1]["rate0"])]
    return cases


def expect(tag, c):
    try:
        if tag == 0:
            v, d = tag0(c["rows"])
        elif tag == 1:
            v, d = tag1(c["h"])
        elif tag == 2:
            v, d = tag2(c["mode"], c["index"], c["flag_a"], c["payload"], c["rate"], c["flag_c"], c["scaled"],
                        c["length"], c["row_kind"], c["row_name"])
        elif tag == 3:
            v, d = tag3(c["net"])
        else:
            if c["n"] == 0:
                raise Panic("unwrap")
            v, d = tag4(c["values"], c["rows"][0][2])
        return ("ok", v), d
    except Panic as p:
        return ("panic", p.site), None


def run_all(h, cases):
    out = []
    for tag, c in cases:
        got, events, diags = h.run(tag, c)
        out.append((got, events, diags))
    return out


def check(cases, results):
    for (tag, c), (got, events, diags) in zip(cases, results):
        want, d = expect(tag, c)
        require(got == want, "tag %d disagrees: got %r want %r case %r" % (tag, got, want, {k: v for k, v in c.items() if k != "rows"}))
        if d is not None:
            require(len(diags) == d, "diagnostic count tag %d" % tag)
            require(all(x[1] == 0 for x in diags), "diagnostic edi 0")
            require(all(x[2] == {0: "signed add", 4: "unsigned add"}[tag] for x in diags), "diagnostic Location")
        if tag == 0:
            calls = sum(1 for e in events if e == "value")
            onces = sum(1 for e in events if e == "once")
            if got[0] == "ok":
                require(calls == c["n"] and onces == (c["n"] if c.get("once") else 0), "tag0 per-row calls")
        if tag == 4 and c["n"]:
            require(events.count("errdrop") == 2, "two error drops")
            if got[0] == "ok":
                require(events.count("dealloc") == (1 if c["cap"] else 0), "vector freed iff capacity")
        if got == ("panic", "unwrap"):
            loc = [e for e in events if isinstance(e, tuple) and e[0] == "unwrap"][-1]
            want_loc = {0: None, 1: "tag1/tag4 unwrap", 2: "tag2 unwrap", 4: "tag1/tag4 unwrap"}[tag]
            if tag == 4 and c["n"] == 0:
                want_loc = "clearinghouse 0 unwrap"
            require(loc[1] == want_loc and loc[2] == 0x2b, "unwrap Location and message length")


def tsv(cases, results):
    lines = []
    for (tag, c), (got, _e, diags) in zip(cases, results):
        res = "%d" % got[1] if got[0] == "ok" else "panic:" + got[1]
        if tag == 0:
            inp = ",".join("%d:%016x" % (v, f2b(r)) for _p, v, r in c["rows"])
        elif tag == 1:
            inp = "%d" % c["h"]
        elif tag == 4:
            inp = "%d;%016x;%s" % (c["n"], f2b(c["rows"][0][2]), ",".join("%d" % v for v in c["values"]))
        else:
            continue
        lines.append("%d\t%s\t%s\t%s\n" % (tag, inp, res, len(diags) if got[0] == "ok" else "-"))
    return "".join(lines).encode()


MUTANTS = [  # (label, va, original bytes, replacement bytes)
    ("tag0 jo -> jno at 0x2c32b10", 0x2c32b10, "0f80", "0f81"),
    ("tag0 upper clamp value low byte 0xae -> 0xad at 0x2c32b02", 0x2c32b02, "ae", "ad"),
    ("tag0 i64::MIN je -> jne at 0x2c32abd", 0x2c32abd, "0f84", "0f85"),
    ("tag0 non-finite jg -> jmp at 0x2c32a44", 0x2c32a44, "7f", "eb"),
    ("tag1 jns -> js at 0x2c32dfa", 0x2c32dfa, "0f89", "0f88"),
    ("tag2 index==1 -> index==2 at 0x2c32d46", 0x2c32d46, "01", "02"),
    ("tag2 cap low byte 0x00 -> 0x01 at 0x2c33127", 0x2c33127, "00", "01"),
    ("tag4 max(0) jg -> jmp at 0x2c33044", 0x2c33044, "7f", "eb"),
    ("tag4 bypass low byte 0x5c -> 0x5b at 0x2c32f46", 0x2c32f46, "5c", "5b"),
    ("tag4 carry jb -> jae at 0x2c3304f", 0x2c3304f, "72", "73"),
    ("tag4 final js -> jns at 0x2c330d6", 0x2c330d6, "0f88", "0f89"),
]


EXPECTED_OFFLINE_EXACT = ['target 0x2c32960 0x2c3323d b41372b433fcdd8f1dea0efe6ca533b0172b987c6fa6283bbecf138aa6a94ccf instructions 466', 'rel32 callers 0x24e602e(0x24e5f90) 0x24e6047(0x24e5f90) 0x24e605c(0x24e5f90) 0x24e6071(0x24e5f90) 0x24e6086(0x24e5f90)', 'vectors 1557 model agreement all', '  tag0 ok                456', '  tag0 panic:neg         91', '  tag1 ok                37', '  tag1 panic:unwrap      29', '  tag2 ok                341', '  tag2 panic:none        53', '  tag2 panic:unwrap      6', '  tag3 ok                35', '  tag4 ok                317', '  tag4 panic:neg         19', '  tag4 panic:unwrap      173', "executed 430 of 443 non-unwinding instructions; missed ['0x2c32aa2', '0x2c32b2e', '0x2c330a4', '0x2c3315f', '0x2c331b2', '0x2c331b4', '0x2c331bb', '0x2c331c2', '0x2c331c9', '0x2c331d0', '0x2c331d5', '0x2c331da', '0x2c331e0']", 'mutants caught 12 of 12', '  tag0 jo -> jno at 0x2c32b10                          5', '  tag0 upper clamp value low byte 0xae -> 0xad at 0x2c32b02 142', '  tag0 i64::MIN je -> jne at 0x2c32abd                 212', '  tag0 non-finite jg -> jmp at 0x2c32a44               387', '  tag1 jns -> js at 0x2c32dfa                          66', '  tag2 index==1 -> index==2 at 0x2c32d46               20', '  tag2 cap low byte 0x00 -> 0x01 at 0x2c33127          1', '  tag4 max(0) jg -> jmp at 0x2c33044                   21', '  tag4 bypass low byte 0x5c -> 0x5b at 0x2c32f46       36', '  tag4 carry jb -> jae at 0x2c3304f                    47', '  tag4 final js -> jns at 0x2c330d6                    489', '  dispatch table tags 0 and 4 swapped                  933']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    write = "--write" in sys.argv
    image = load_image()
    record, body, insns = facts(image)
    cases = gen(random.Random(3914))
    h = Harness(image)
    results = run_all(h, cases)
    check(cases, results)
    seen = h.m.seen
    reachable = [i.address for i in insns if i.address < LANDING]
    missed = [hex(a) for a in reachable if a not in seen]
    counts = {}
    for (tag, _), (got, _e, _d) in zip(cases, results):
        key = "tag%d %s" % (tag, got[0] if got[0] == "ok" else "panic:" + got[1])
        counts[key] = counts.get(key, 0) + 1
    caught = []
    base = [r[0] for r in results]
    for label, va, old, new in MUTANTS:
        off = image.offset(va)
        require(bytes(image.blob[off:off + len(old) // 2]).hex() == old, "mutant base bytes: " + label)
        patches = {va + k: b for k, b in enumerate(bytes.fromhex(new))}
        hm = Harness(image, patches=patches)
        changed = 0
        for (tag, c), want in zip(cases, base):
            try:
                got = hm.run(tag, c)[0]
            except (Exception, SystemExit) as e:  # a hook refusing the arguments counts as a change
                got = ("halt", str(e)[:40])
            changed += got != want
        require(changed > 0, "mutant survived: " + label)
        caught.append(dict(mutant=label, changed_vectors=changed))
    # dispatch-table control: swap the targets of tags 0 and 4 (data, not code)
    swap = {TABLE: (ARMS[4] - TABLE) & 0xFFFFFFFF, TABLE + 16: (ARMS[0] - TABLE) & 0xFFFFFFFF}
    hm = Harness(image, statics=swap)
    changed = 0
    for (tag, c), want in zip(cases, base):
        try:
            got = hm.run(tag, c)[0]
        except (Exception, SystemExit) as e:  # a hook refusing the arguments counts as a change
            got = ("halt", str(e)[:40])
        changed += got != want
    require(changed > 0, "table swap survived")
    caught.append(dict(mutant="dispatch table tags 0 and 4 swapped", changed_vectors=changed))
    data = tsv(cases, results)
    record.update(vectors=dict(count=len(cases), outcomes=dict(sorted(counts.items())),
                               rust_replayed=sum(1 for t, _ in cases if t in (0, 1, 4)),
                               file=VECTORS.relative_to(ROOT).as_posix(), file_sha256=digest(data)),
                  executed=dict(reachable_without_unwinding=len(reachable), executed=len(reachable) - len(missed),
                                not_executed=missed),
                  mutation_controls=caught)
    out = (json.dumps(record, indent=1) + "\n").encode()
    for path, blob in ((HERE / "records.json", out), (VECTORS, data)):
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, "drift in %s" % path.relative_to(ROOT))
    print("target", hex(START), hex(END), record["body_sha256"], "instructions", record["instructions"])
    print("rel32 callers", " ".join("%s(%s)" % (c["site"], c["fde"]) for c in record["rel32_callers"]))
    print("vectors", len(cases), "model agreement all")
    for k, v in sorted(counts.items()):
        print("  %-22s %d" % (k, v))
    print("executed", len(reachable) - len(missed), "of", len(reachable), "non-unwinding instructions; missed", missed)
    print("mutants caught", len(caught), "of", len(caught))
    for c in caught:
        print("  %-52s %d" % (c["mutant"], c["changed_vectors"]))


if __name__ == "__main__":
    main()
