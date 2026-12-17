#!/usr/bin/env python3
"""RE-010 #3914: trace the decoded AgentTracker from both JSON Exchange forms into exchange layouts A and B.

Static evidence read from the #115 ELF bytes with the shared decoder in tools/x86_115.py (paths) and
capstone (whole-function census). Nothing is executed. The script

1. checks the digest, 13 exact FDE extents and the memcpy, conversion and materializer slots;
2. walks ten explicit paths (every conditional branch on a path has a stated outcome) with word-level
   symbolic moves, and derives where each of the 45 tracker words (0x168 bytes) goes at every hop:
   map form 0x1d81d5f -> rsp+0x2de0 -> rsp+0x3fd0 -> Exchange visit_map output +0x1fd0
   -> 0x1f2bd40 output +0x1fd0; sequence form 0x1f2c2fd -> rsp+0x5c30 -> rsp+0x5458 (= rsp+0x3488
   + 0x1fd0) -> 0x1f2bd40 output +0x1fd0; AbciStateDe box (0x27a8 bytes) +0x1fd0; conversion 0x3c2e860
   -> exchange layout A (0x42c8 bytes, materializer 0x3c13610) +0x3af0; upgrade 0x548ce30 -> layout B
   (0x4e38 bytes) +0x4660;
3. takes a census of every instruction in the deserializers that addresses the saved tracker slots, the
   output-pointer slot rsp+0x88, and rbx/rbp in 0x1f2bd40;
4. lists the direct callers of the deserializers and conversions and the users of the two slots;
5. compares everything with the claims below and with facts.json, and checks that each of ten one-byte
   patches of the analysed code breaks a claim.

    python3 verify.py            derive, compare and run the patch controls
    python3 verify.py --write    rewrite facts.json
"""
import hashlib
import json
import pathlib
import struct
import sys

import capstone
import numpy as np
from capstone import x86 as cx

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORDS = 45                       # AgentTracker: 0x168 bytes, five 0x48-byte maps
MEMCPY_SLOT, ALLOC_SLOT, DEALLOC_SLOT = 0x64DF508, 0x64DF480, 0x64DF4A0
CONVERT_SLOT, MATERIALIZE_SLOT = 0x64E9630, 0x64E73A0
TRACKER_DE, VISIT_MAP, EXCHANGE_DE, ABCI_DE = 0x1ED1180, 0x1D7F620, 0x1F2BD40, 0x1F3D760
MATERIALIZE, CONVERT, UPGRADE, UPGRADE_CALLER = 0x3C13610, 0x3C2E860, 0x548CE30, 0x5A6BFB0
FDES = {  # start: exact FDE end
    TRACKER_DE: 0x1ED3F0E, VISIT_MAP: 0x1D9243F, EXCHANGE_DE: 0x1F2F2AE, ABCI_DE: 0x1F3DFA3,
    MATERIALIZE: 0x3C136ED, CONVERT: 0x3C2F45B, UPGRADE: 0x548D8BD, UPGRADE_CALLER: 0x5A6C8EC,
    0x2CC1120: 0x2CC971B, 0x5480950: 0x548168C, 0x5481900: 0x548263C, 0x1D74270: 0x1D743E0,
    0x55EA030: 0x55F3D4C,
}
NAMES = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + ["r%d" % n for n in range(8, 16)]
VOLATILE = (0, 1, 2, 6, 7, 8, 9, 10, 11)
ARGS = (7, 6, 2, 1, 8, 9)

# name: (function, start, {jcc va: "taken" | "fall"}, stop). Direct jmps are followed; every jcc met on
# the walk must have a stated outcome. `start` follows the call that produced the source value.
PATHS = {
    "map save": (VISIT_MAP, 0x1D81D64, {0x1D81D81: "fall"}, 0x1D81DBA),
    "map present": (VISIT_MAP, 0x1D833CB, {0x1D833D3: "taken"}, 0x1D85CE4),
    "map final": (VISIT_MAP, 0x1D9039F, {}, 0x1D90435),
    "exchange map tail": (EXCHANGE_DE, 0x1F2BE40, {0x1F2BE45: "taken", 0x1F2BEAF: "taken", 0x1F2BF8F: "fall",
                                                   0x1F2C1B7: "fall"}, 0x1F2C1DE),
    "sequence save": (EXCHANGE_DE, 0x1F2C302, {0x1F2C315: "fall"}, 0x1F2C342),
    "sequence final": (EXCHANGE_DE, 0x1F2E5CA, {0x1F2EECE: "fall", 0x1F2C132: "taken", 0x1F2C170: "taken",
                                                0x1F2C1B7: "fall"}, 0x1F2C1DE),
    "abci box (map)": (ABCI_DE, 0x1F3D9DB, {0x1F3D9EA: "fall", 0x1F3DA14: "fall"}, 0x1F3DA2D),
    "abci box (sequence)": (ABCI_DE, 0x1F3DADD, {0x1F3DAE5: "taken", 0x1F3DB23: "fall"}, 0x1F3DB42),
    "materialize": (MATERIALIZE, 0x3C13656, {0x3C13679: "fall"}, 0x3C136A2),
    "convert": (CONVERT, 0x3C2E89E, {}, 0x3C2EC74),
    "upgrade": (UPGRADE, 0x548CE9B, {0x548D83D: "fall"}, 0x548D86B),
}
# Calls on a path whose pointer arguments may reach the tracked words by design (the value's producer).
PRODUCERS = {0x3C13665: "conversion 0x3c2e860 fills the stack buffer passed in rdi"}
# Stack ranges whose every reference is listed by the census: function -> [(lo, hi)]
CENSUS = {VISIT_MAP: [(0x2DE0, 0x2F48), (0x3FD0, 0x4138), (0x88, 0x90)], EXCHANGE_DE: [(0x5C30, 0x5D98)]}
PATCHES = [
    (0x1D81D8C + 4, 0xF0, 0xF8, "map save memcpy destination rsp+0x2df0 -> rsp+0x2df8"),
    (0x1D85CC9 + 4, 0xD0, 0xD8, "presence copy destination rsp+0x3fd0 -> rsp+0x3fd8"),
    (0x1D9041E + 4, 0xD0, 0xD8, "visit_map output field +0x1fd0 -> +0x1fd8"),
    (0x1F2C1BD + 3, 0x10, 0x18, "Exchange result suffix rbx+0x10 -> rbx+0x18"),
    (0x1F2C302 + 4, 0x20, 0x28, "sequence save word 0 from rsp+0xc20 -> rsp+0xc28"),
    (0x1F2E63F + 4, 0x58, 0x50, "sequence field copy rsp+0x5458 -> rsp+0x5450"),
    (0x1F3D9F8 + 4, 0xD0, 0xD8, "box copy source rsp+0x27d0 -> rsp+0x27d8"),
    (0x3C2EC57 + 3, 0xF0, 0xF8, "layout A field +0x3af0 -> +0x3af8"),
    (0x548D094 + 4, 0x80, 0x88, "upgrade copy rsp+0x5d80 -> rsp+0x5d88"),
    (0x548D83F + 4, 0x20, 0x28, "layout B image rsp+0x1720 -> rsp+0x1728"),
]


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


class Code:
    def __init__(self, image, patches=None):
        self.image, self.blob = image, bytearray(image.blob)
        for va, value in (patches or {}).items():
            self.blob[image.offset(va)] = value

    def read(self, va, count):
        at = self.image.offset(va)
        return bytes(self.blob[at:at + count])


def mem(op):
    require(op[0] == "m" and op[2] is None, "plain memory operand")
    return op[1], op[4]


class Flow:
    """Word-granular symbolic moves. A register holds a symbol (str) or a pointer (region, displacement)."""

    def __init__(self):
        self.regs, self.xmm, self.store = {4: ("rsp", 0)}, {}, {}
        self.calls = []

    def reg(self, n):
        return self.regs.get(n, "in:%s" % NAMES[n])

    @staticmethod
    def pointer(value):
        return value if isinstance(value, tuple) else ("*" + value, 0)

    def where(self, op):
        base, disp = mem(op)
        if base is None:
            return ("abs", disp)
        if base == 4:
            return ("rsp", disp)
        region, offset = self.pointer(self.reg(base))
        return (region, offset + disp)

    def load(self, place, word=0):
        key = (place[0], place[1] + 8 * word)
        if key in self.store:
            return self.store[key]
        if place[0] == "abs":
            return "const:%#x" % key[1]
        return "at:%s+%#x" % key

    def write(self, place, width, values, va):
        """Store `values` (8-byte words) or, when None, mark every overlapped word unknown."""
        region, lo = place
        hi = lo + width
        for key in [k for k in self.store if k[0] == region and k[1] < hi and k[1] + 8 > lo]:
            del self.store[key]
        if values is not None and lo % 8 == 0 and width == 8 * len(values):
            for i, value in enumerate(values):
                self.store[(region, lo + 8 * i)] = value
            return
        for word in range(lo - lo % 8, hi, 8):
            self.store[(region, word)] = "clobbered@%#x" % va

    def memcpy(self, va):
        dst, src, size = self.reg(7), self.reg(6), self.reg(2)
        require(size.startswith("imm:"), "memcpy size at %#x" % va)
        count = int(size[4:], 16)
        dst, src = self.pointer(dst), self.pointer(src)
        if count % 8 or dst[1] % 8 or src[1] % 8:
            self.write(dst, count, None, va)
        else:
            self.write(dst, count, [self.load(src, i) for i in range(count // 8)], va)
        self.regs[0] = dst

    def call(self, r, label):
        self.calls.append((r.va, label, {NAMES[g]: self.reg(g) for g in ARGS}))
        for g in VOLATILE:
            self.regs[g] = "ret:%s@%#x:%s" % (label, r.va, NAMES[g])

    def step(self, r):
        a, b = r.a, r.b
        if r.op == "call":
            self.call(r, "%#x" % r.target)
            return
        if r.op == "calli":
            target = self.reg(a[1]) if a[0] == "r" else "const:%#x" % mem(a)[1]
            if target == "const:%#x" % MEMCPY_SLOT:
                pointers = {NAMES[g]: self.reg(g) for g in (7, 6)}
                self.calls.append((r.va, "memcpy", pointers))
                self.memcpy(r.va)
                for g in VOLATILE:
                    if g != 0:
                        self.regs[g] = "ret:memcpy@%#x:%s" % (r.va, NAMES[g])
                return
            self.call(r, target.replace("const:", "*"))
            return
        if r.op in ("cmp", "test", "jcc", "jmp", "push", "pop"):
            return
        if r.op == "movx":
            if a[0] == "x" and b[0] == "m":
                place = self.where(b)
                self.xmm[a[1]] = (self.load(place, 0), self.load(place, 1))
            elif a[0] == "m" and b[0] == "x":
                self.write(self.where(a), 16, list(self.xmm.get(b[1], ("x?", "x?"))), r.va)
            elif a[0] == "x" and b[0] == "x":
                self.xmm[a[1]] = self.xmm.get(b[1], ("x?", "x?"))
            return
        if r.op in ("movsd", "movq") and (a[0] == "x" or b[0] == "x"):
            if a[0] == "x":
                low = self.load(self.where(b)) if b[0] == "m" else (self.reg(b[1]) if b[0] == "r" else "x?")
                self.xmm[a[1]] = (low, "imm:0x0")
            elif a[0] == "m":
                self.write(self.where(a), 8, [self.xmm.get(b[1], ("x?", "x?"))[0]], r.va)
            else:
                self.regs[a[1]] = self.xmm.get(b[1], ("x?", "x?"))[0]
            return
        if r.op == "xorps" and a == b:
            self.xmm[a[1]] = ("imm:0x0", "imm:0x0")
            return
        if r.op == "lea":
            self.regs[a[1]] = self.where(b)
            return
        if r.op in ("mov", "movzx"):
            if b[0] == "i":
                value = "imm:%#x" % (b[1] & ((1 << 64) - 1))
            elif b[0] == "r":
                value = self.reg(b[1])
            else:
                value = self.load(self.where(b))
            if r.width < 8 and not (r.width == 4 and a[0] == "r" and b[0] == "i"):
                value = "w%d:%s" % (r.width, value)
            if a[0] == "r":
                self.regs[a[1]] = value
            else:
                self.write(self.where(a), r.width, [value] if r.width == 8 else None, r.va)
            return
        if a and a[0] == "m":                   # any other store: the bytes become unknown
            self.write(self.where(a), r.width or 8, None, r.va)
            return
        if a and a[0] == "r" and r.op in ("add", "sub") and b and b[0] == "i" and r.width == 8:
            region, offset = self.pointer(self.reg(a[1]))     # pointer arithmetic keeps the base
            self.regs[a[1]] = (region, offset + (b[1] if r.op == "add" else -b[1]))
            return
        if a and a[0] == "r":
            self.regs[a[1]] = "imm:0x0" if (r.op == "xor" and a == b) else "%s@%#x" % (r.op, r.va)


def walk(code, start, decisions, stop, flow):
    """Run `flow` along one explicit path; returns the visited conditional branches."""
    va, seen, steps = start, [], 0
    while va != stop:
        r = x.decode(code.read, va)
        steps += 1
        require(steps < 20000, "path from %#x does not reach %#x" % (start, stop))
        require(r.op not in ("ret", "jmpi"), "path leaves at %#x" % va)
        flow.step(r)
        if r.op == "jcc":
            require(va in decisions, "unstated branch at %#x" % va)
            taken = decisions[va] == "taken"
            seen.append(["%#x" % va, decisions[va], "%#x" % r.target])
            va = r.target if taken else r.next
        elif r.op == "jmp":
            require(r.target is not None, "indirect jump at %#x" % va)
            va = r.target
        else:
            va = r.next
    require(sorted("%#x" % v for v in decisions) == sorted(b[0] for b in seen), "every stated branch is met")
    return seen


def words(flow, region, base):
    return [flow.load((region, base), i) for i in range(WORDS)]


def sym(region, base):
    return ["at:%s+%#x" % (region, base + 8 * i) for i in range(WORDS)]


def match(values, expected):
    bad = [i for i, (v, e) in enumerate(zip(values, expected)) if v != e]
    return dict(words=len(values), mismatched=bad[:5], all=not bad)


def hops(code):
    out = {}

    def run(name, seed=None):
        function, start, decisions, stop = PATHS[name]
        flow = Flow()
        if seed:
            seed(flow)
        branches = walk(code, start, decisions, stop, flow)
        return flow, dict(function="%#x" % function, start="%#x" % start, stop="%#x" % stop, branches=branches)

    def tracked_calls(flow, ranges):
        """Calls that receive a pointer into a tracked byte range (excluding memcpy and stated producers)."""
        hits = []
        for va, label, pointers in flow.calls:
            if label == "memcpy" or va in PRODUCERS:
                continue
            for name, value in pointers.items():
                if not isinstance(value, tuple):
                    continue
                region, offset = value
                if any(region == r and lo <= offset < hi for r, lo, hi in ranges):
                    hits.append(["%#x" % va, label, name, region, "%#x" % offset])
        return hits

    flow, info = run("map save")
    info.update(dst="rsp+0x2de0", src="decoder output rsp+0x1508",
                check=match(words(flow, "rsp", 0x2DE0), sym("rsp", 0x1508)),
                into_calls=tracked_calls(flow, [("rsp", 0x2DE0, 0x2F48)]))
    out["map save"] = info
    flow, info = run("map present")
    info.update(dst="rsp+0x3fd0", src="rsp+0x2de0", check=match(words(flow, "rsp", 0x3FD0), sym("rsp", 0x2DE0)),
                into_calls=tracked_calls(flow, [("rsp", 0x2DE0, 0x2F48), ("rsp", 0x3FD0, 0x4138)]))
    out["map present"] = info
    flow, info = run("map final")
    info.update(dst="[rsp+0x88]+0x1fd0", src="rsp+0x3fd0",
                check=match(words(flow, "*at:rsp+0x88", 0x1FD0), sym("rsp", 0x3FD0)),
                into_calls=tracked_calls(flow, [("rsp", 0x3FD0, 0x4138), ("*at:rsp+0x88", 0x1FD0, 0x2138)]))
    out["map final"] = info
    flow, info = run("exchange map tail")
    info.update(dst="rbx+0x1fd0", src="visit_map output rsp+0x3488 +0x1fd0",
                check=match(words(flow, "*in:rbx", 0x1FD0), sym("rsp", 0x3488 + 0x1FD0)),
                head=[flow.load(("*in:rbx", 0)), flow.load(("*in:rbx", 8))], rax=flow.reg(0),
                into_calls=tracked_calls(flow, [("rsp", 0x3488, 0x3488 + 0x27A8), ("*in:rbx", 0, 0x27A8)]))
    out["exchange map tail"] = info
    flow, info = run("sequence save")
    info.update(dst="rsp+0x5c30", src="decoder output rsp+0xc20",
                check=match(words(flow, "rsp", 0x5C30), sym("rsp", 0xC20)),
                into_calls=tracked_calls(flow, [("rsp", 0x5C30, 0x5D98)]))
    out["sequence save"] = info
    flow, info = run("sequence final")
    info.update(dst="rbx+0x1fd0", src="rsp+0x5c30", check=match(words(flow, "*in:rbx", 0x1FD0), sym("rsp", 0x5C30)),
                assembled=match(words(flow, "rsp", 0x3488 + 0x1FD0), sym("rsp", 0x5C30)), rax=flow.reg(0),
                into_calls=tracked_calls(flow, [("rsp", 0x5C30, 0x5D98), ("rsp", 0x3488, 0x3488 + 0x27A8),
                                                ("*in:rbx", 0, 0x27A8)]))
    out["sequence final"] = info
    for name, alloc in (("abci box (map)", 0x1F3DA0B), ("abci box (sequence)", 0x1F3DB1A)):
        flow, info = run(name)
        box = "*ret:*%#x@%#x:rax" % (ALLOC_SLOT, alloc)
        allocs = [c for c in flow.calls if c[1] == "*%#x" % ALLOC_SLOT]
        info.update(dst="box+0x1fd0", src="0x1f2bd40 output rsp+0x27d0 +0x1fd0", alloc="%#x" % alloc,
                    check=match(words(flow, box, 0x1FD0), sym("rsp", 0x27D0 + 0x1FD0)),
                    allocations=["%#x" % c[0] for c in allocs],
                    into_calls=tracked_calls(flow, [("rsp", 0x27D0, 0x27D0 + 0x27A8)]))
        out[name] = info
    flow, info = run("materialize")
    box = "*ret:*%#x@0x3c13670:rax" % ALLOC_SLOT
    conversion = [c for c in flow.calls if c[0] == 0x3C13665]
    info.update(dst="A box+0x3af0", src="conversion output rsp+0x3af0",
                check=match(words(flow, box, 0x3AF0), sym("rsp", 0x3AF0)), rax=flow.reg(0),
                conversion=[[label, {k: str(p[k]) for k in ("rdi", "rsi")}] for _, label, p in conversion],
                into_calls=tracked_calls(flow, [("rsp", 0x3AF0, 0x3C58)]))
    out["materialize"] = info
    flow, info = run("convert")
    info.update(dst="rdi+0x3af0", src="rsi+0x1fd0", check=match(words(flow, "*in:rdi", 0x3AF0), sym("*in:rsi", 0x1FD0)),
                into_calls=tracked_calls(flow, [("*in:rsi", 0x1FD0, 0x2138), ("*in:rdi", 0x3AF0, 0x3C58)]))
    out["convert"] = info
    flow, info = run("upgrade")
    box = "*ret:*%#x@0x548d834:rax" % ALLOC_SLOT
    info.update(dst="B box+0x4660", src="A box (rdi)+0x3af0", check=match(words(flow, box, 0x4660), sym("*in:rdi", 0x3AF0)),
                image=match(words(flow, "rsp", 0x1720 + 0x4660), sym("*in:rdi", 0x3AF0)), rax=flow.reg(0),
                into_calls=tracked_calls(flow, [("*in:rdi", 0x3AF0, 0x3C58), ("rsp", 0x5D80, 0x5EE8)]))
    out["upgrade"] = info
    return out


def sizes(code):
    """Immediate sizes and arguments at the allocation, copy and release sites of the boxes."""
    rows = {}
    for name, va in (("abci box alloc (map)", 0x1F3DA06), ("abci box alloc (sequence)", 0x1F3DB15),
                     ("A alloc", 0x3C1366B), ("A copy", 0x3C1367E), ("De release", 0x3C1368F),
                     ("B alloc", 0x548D82F), ("B copy", 0x548D847), ("A release", 0x548D858),
                     ("De copy (map)", 0x1F3DA1A), ("Exchange child copy", 0x1F2BE6A)):
        r = x.decode(code.read, va)
        rows[name] = ["%#x" % va, r.op, NAMES[r.a[1]], "%#x" % r.b[1]]
    return rows


def windows(code):
    """Call sites whose arguments carry the boxes between the hops."""
    out = {}
    for name, va in (("visit_map call", 0x1F2BE3B), ("map tracker call", 0x1D81D5F),
                     ("sequence tracker call", 0x1F2C2FD), ("exchange call (map)", 0x1F3D9D6),
                     ("exchange call (sequence)", 0x1F3DAD8), ("materializer call", 0x2CC19EA),
                     ("conversion call", 0x3C13665), ("upgrade call", 0x5A6C0AA)):
        r = x.decode(code.read, va)
        out[name] = ["%#x" % va, r.op, "%#x" % r.target if r.op == "call" else "slot %#x" % mem(r.a)[1]]
    prev = {"visit_map rdi": 0x1F2BE30, "map tracker rdi": 0x1D81D54, "sequence tracker rdi": 0x1F2C2F5,
            "exchange rdi (map)": 0x1F3D9CB, "exchange rdi (sequence)": 0x1F3DAD0, "materializer rdi": 0x2CC19E4,
            "upgrade rdi": 0x5A6C0A4, "upgrade rsi": 0x5A6C0A7, "output pointer saved": 0x1D7F67C,
            "exchange output rbx": 0x1F2BD72, "sequence niche rbp": 0x1F2C035, "sequence niche r12": 0x1F2C01B}
    for name, va in prev.items():
        r = x.decode(code.read, va)
        operand = lambda o: (NAMES[o[1]] if o[0] == "r" else ("[%s%+#x]" % (NAMES[o[1]] if o[1] is not None else "abs", o[4])
                                                             if o[0] == "m" else "%#x" % (o[1] & ((1 << 64) - 1))))
        out[name] = ["%#x" % va, r.op, operand(r.a), operand(r.b)]
    return out


def labels(code):
    """The field name, the missing/duplicate arms of the map form, the form dispatch and the element index."""
    def show(va):
        r = x.decode(code.read, va)
        out = [r.op if r.op != "jcc" else {4: "je", 5: "jne"}.get(r.cc, "jcc%d" % r.cc)]
        for o in (r.a, r.b):
            if o is None:
                continue
            if o[0] == "r":
                out.append(NAMES[o[1]])
            elif o[0] == "m":
                out.append("[abs %#x]" % o[4] if o[1] is None else "[%s%+#x]" % (NAMES[o[1]], o[4]))
            else:
                out.append("%#x" % (o[1] & ((1 << 64) - 1)))
        if r.target is not None:
            out.append("%#x" % r.target)
        return out
    sites = {
        "absent name": 0x1D833D9, "absent length": 0x1D833E8, "absent template": 0x1D83419, "absent call": 0x1D834AD,
        "duplicate check": 0x1D804A0, "duplicate name": 0x1D88BF0, "duplicate length": 0x1D88BFF,
        "duplicate template": 0x1D88C30, "duplicate call": 0x1D88CE3,
        "sequence opener": 0x1F2BDF1, "sequence branch": 0x1F2BDF4, "map opener": 0x1F2BDFA, "map branch": 0x1F2BDFD,
        "element 3 missing branch": 0x1F2C2EF, "element 3 missing length": 0x1F2C37B, "element 3 missing call": 0x1F2C380,
    }
    out = {name: ["%#x" % va] + show(va) for name, va in sites.items()}
    blob = code.read
    out["names 0x5d4807"] = blob(0x5D4807, 37).decode()
    out["template 0x4325c4"] = blob(0x4325C4, 20).hex()
    out["template 0x43351a"] = blob(0x43351A, 22).hex()
    return out


def sweep(image, start, end):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    data = image.blob[image.offset(start):image.offset(end)]
    rows = list(cs.disasm(bytes(data), start))
    require(rows and rows[-1].address + rows[-1].size == end, "linear sweep %#x..%#x is complete" % (start, end))
    return rows


UNWIND_RESUME, CLEANUP_PANIC_SLOT = 0x63F0A50, 0x64DF4C0
MAP_FINAL_LOAD = 0x1D9039F          # mov r12, [rsp+0x88] on the success tail of 0x1d7f620


def terminals(rows, site, goal=None):
    """Every way control leaves the function from `site` (direct jumps followed, calls fall through),
    plus "goal" when `goal` is reachable. Over-approximates the paths, so a missing "goal" is sound."""
    index = {ins.address: n for n, ins in enumerate(rows)}
    seen, todo, kinds = set(), [site], set()
    while todo:
        va = todo.pop()
        if va in seen:
            continue
        seen.add(va)
        if va == goal:
            kinds.add("goal")
            continue
        if va not in index:
            kinds.add("leaves %#x" % va)
            continue
        ins = rows[index[va]]
        nxt = ins.address + ins.size
        if ins.mnemonic == "ret":
            kinds.add("ret")
        elif ins.mnemonic == "ud2":
            kinds.add("ud2")
        elif ins.mnemonic == "call" and ins.op_str == "%#x" % UNWIND_RESUME:
            kinds.add("_Unwind_Resume")
        elif ins.mnemonic == "call" and ins.operands[0].type == cx.X86_OP_MEM and \
                ins.operands[0].mem.base == cx.X86_REG_RIP and nxt + ins.operands[0].mem.disp == CLEANUP_PANIC_SLOT:
            kinds.add("call [%#x]" % CLEANUP_PANIC_SLOT)
        elif ins.mnemonic == "jmp" and ins.operands[0].type != cx.X86_OP_IMM:
            kinds.add("indirect jump %#x" % va)
        elif ins.mnemonic == "jmp":
            todo.append(ins.operands[0].imm)
        elif ins.mnemonic.startswith("j"):
            todo += [ins.operands[0].imm, nxt]
        else:
            todo.append(nxt)
    return sorted(kinds)


def census(image):
    """References to the saved tracker slots and the output-pointer slot, and rbx/rbp writers."""
    out = {}
    for function, ranges in CENSUS.items():
        rows = sweep(image, function, FDES[function])
        hits, pointer_slot = [], []
        for n, ins in enumerate(rows):
            for op in ins.operands:
                if op.type != cx.X86_OP_MEM or op.mem.base != cx.X86_REG_RSP or op.mem.index:
                    continue
                lo = op.mem.disp
                hi = lo + (op.size if ins.mnemonic != "lea" else 1)
                if not any(lo < h and hi > l for l, h in ranges):
                    continue
                row = ["%#x" % ins.address, ins.mnemonic, ins.op_str]
                if ins.mnemonic == "lea":     # the call that receives the slot address
                    row.append(next((c.op_str for c in rows[n + 1:n + 5] if c.mnemonic == "call"), None))
                (pointer_slot if lo == 0x88 else hits).append(row)
        out["%#x" % function] = hits
        if pointer_slot:
            stores = [r for r in pointer_slot if r[2].startswith(("qword ptr [rsp + 0x88]", "dword ptr [rsp + 0x88]"))]
            out["%#x rsp+0x88" % function] = dict(
                references=len(pointer_slot), qword_stores=[r[:3] for r in stores if r[2].startswith("qword")],
                dword_stores=[[r[0], terminals(rows, int(r[0], 16), MAP_FINAL_LOAD)] for r in stores
                              if r[2].startswith("dword")],
                other=sorted({"%s %s" % (r[1], r[2].split(",")[0]) for r in pointer_slot if r not in stores
                              and not r[2].endswith("[rsp + 0x88]")}),
                loads=sum(1 for r in pointer_slot if r[2].endswith("[rsp + 0x88]")))
    rows = sweep(image, EXCHANGE_DE, FDES[EXCHANGE_DE])
    writers = []
    for ins in rows:
        if ins.mnemonic in ("push", "cmp", "test", "call") or ins.mnemonic.startswith("j"):
            continue
        written = [ins.reg_name(r) for r in ins.regs_access()[1]]
        if any(r in ("rbx", "ebx", "bx", "bl", "rbp", "ebp", "bp", "bpl") for r in written):
            row = ["%#x" % ins.address, ins.mnemonic, ins.op_str]
            if ins.op_str == "rbx, rax":
                row.append(terminals(rows, ins.address))
            writers.append(row)
    out["%#x rbx/rbp writers" % EXCHANGE_DE] = writers
    # Drops of a saved tracker cannot reach the copies that consume it; the saves do reach them.
    flow = {}
    for function, drops, consumers, links in (
            (VISIT_MAP, (0x1D87201, 0x1D923AB, 0x1D8E44F, 0x1D91598), (0x1D85CC9, 0x1D9041E),
             ((0x1D81DA2, 0x1D833CB), (0x1D85CDE, MAP_FINAL_LOAD))),
            (EXCHANGE_DE, (0x1F2C662, 0x1F2F1A2), (0x1F2E63F,), ((0x1F2C332, 0x1F2E5CA),))):
        rows = sweep(image, function, FDES[function])
        flow["%#x drops" % function] = [["%#x" % d, "%#x" % c, terminals(rows, d, c)] for d in drops for c in consumers]
        flow["%#x links" % function] = [["%#x" % a, "%#x" % b, "goal" in terminals(rows, a, b)] for a, b in links]
    out["reachability"] = flow
    return out


CLAIMED_CENSUS_SLOTS = {
    "0x1d7f620": [
        ["0x1d7f6ba", "mov", "qword ptr [rsp + 0x2de0], rax"], ["0x1d80498", "cmp", "qword ptr [rsp + 0x2de0], rax"],
        ["0x1d81d8c", "lea", "rdi, [rsp + 0x2df0]", "qword ptr [rip + 0x475d766]"],
        ["0x1d81da2", "mov", "qword ptr [rsp + 0x2de0], r12"], ["0x1d81daa", "mov", "qword ptr [rsp + 0x2de8], r14"],
        ["0x1d833cb", "cmp", "qword ptr [rsp + 0x2de0], r13"],
        ["0x1d85cc9", "lea", "rdi, [rsp + 0x3fd0]", "qword ptr [rip + 0x4759824]"],
        ["0x1d85cd1", "lea", "rsi, [rsp + 0x2de0]", "qword ptr [rip + 0x4759824]"],
        ["0x1d871f2", "cmp", "qword ptr [rsp + 0x2de0], r13"], ["0x1d87201", "lea", "rdi, [rsp + 0x2de0]", "0x1daf500"],
        ["0x1d8e44f", "lea", "rdi, [rsp + 0x3fd0]", "0x1daf500"], ["0x1d90426", "lea", "rsi, [rsp + 0x3fd0]", "rbx"],
        ["0x1d91598", "lea", "rdi, [rsp + 0x3fd0]", "0x1daf500"], ["0x1d9239a", "cmp", "qword ptr [rsp + 0x2de0], rax"],
        ["0x1d923ab", "lea", "rdi, [rsp + 0x2de0]", "0x1daf500"]],
    "0x1f2bd40": [
        ["0x1f2c31f", "lea", "rdi, [rsp + 0x5c40]", "qword ptr [rip + 0x45b31d6]"],
        ["0x1f2c332", "mov", "qword ptr [rsp + 0x5c30], r13"], ["0x1f2c33a", "mov", "qword ptr [rsp + 0x5c38], r15"],
        ["0x1f2c662", "lea", "rdi, [rsp + 0x5c30]", "0x1daf500"], ["0x1f2e647", "lea", "rsi, [rsp + 0x5c30]", "rbp"],
        ["0x1f2f1a2", "lea", "rdi, [rsp + 0x5c30]", "0x1daf500"]],
}


def rel32_sites(text, base, target, prefix):
    """Offsets of `prefix` + rel32 whose rip-relative destination is `target` (vectorized over .text)."""
    sites = []
    for k in range(4):
        n = (len(text) - k) // 4
        disp = np.frombuffer(text, dtype="<i4", count=n, offset=k).astype(np.int64)
        pos = np.arange(n, dtype=np.int64) * 4 + k
        for j in np.nonzero(pos + base + 4 + disp == target)[0]:
            p = int(pos[j])
            if p >= len(prefix) and text[p - len(prefix):p] == prefix:
                sites.append(base + p - len(prefix))
    return sorted(sites)


def xrefs(image):
    """Direct rel32 calls to the functions and `call [rip+slot]` uses of the slots, boundary-checked."""
    base, text = image.text_bytes()
    out = {}
    for target in (VISIT_MAP, TRACKER_DE, EXCHANGE_DE, UPGRADE, CONVERT, MATERIALIZE):
        out["call %#x" % target] = rel32_sites(text, base, target, b"\xe8")
    for slot in (CONVERT_SLOT, MATERIALIZE_SLOT):
        out["call [%#x]" % slot] = rel32_sites(text, base, slot, b"\xff\x15")
    checked = {}
    for name, sites in out.items():
        rows = []
        for site in sites:
            start, _ = image.fde(site)
            if any(ins.address == site for ins in sweep_until(image, start, site)):
                rows.append(["%#x" % site, "%#x" % start])
        checked[name] = rows
    return checked


def sweep_until(image, start, stop):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    data = image.blob[image.offset(start):image.offset(stop) + 16]
    for ins in cs.disasm(bytes(data), start):
        if ins.address > stop:
            break
        yield ins


def slots(image):
    rel = image.relative()
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    names = {}
    for slot, kind, addend, index in image.relocations():
        if slot == MEMCPY_SLOT and kind == 6:
            name = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * index)[0]
            end = image.blob.index(b"\0", dynstr["offset"] + name)
            names["%#x" % slot] = image.blob[dynstr["offset"] + name:end].decode()
    for slot in (CONVERT_SLOT, MATERIALIZE_SLOT, ALLOC_SLOT, DEALLOC_SLOT):
        names["%#x" % slot] = "%#x" % rel.get(slot, 0)
    return names


def analyse(image, patches=None):
    code = Code(image, patches)
    return dict(hops=hops(code), sizes=sizes(code), windows=windows(code), labels=labels(code))


def expectations(facts):
    hop = facts["hops"]
    ok = lambda name: hop[name]["check"]["all"] and not hop[name]["into_calls"]
    yield "map save", ok("map save")
    yield "map present", ok("map present") and hop["map present"]["branches"] == [["0x1d833d3", "taken", "0x1d85cc9"]]
    yield "map final", ok("map final")
    yield "exchange map tail", ok("exchange map tail") and hop["exchange map tail"]["head"] == [
        "at:rsp+0x3488", "at:rsp+0x3490"] and hop["exchange map tail"]["rax"] == "in:rbx"
    yield "sequence save", ok("sequence save")
    yield "sequence final", (ok("sequence final") and hop["sequence final"]["assembled"]["all"]
                             and hop["sequence final"]["rax"] == "in:rbx")
    yield "abci boxes", ok("abci box (map)") and ok("abci box (sequence)")
    yield "materialize", (ok("materialize") and hop["materialize"]["rax"] == "ret:*%#x@0x3c13670:rax" % ALLOC_SLOT
                          and hop["materialize"]["conversion"] == [
                              ["*%#x" % CONVERT_SLOT, {"rdi": "('rsp', 0)", "rsi": "in:rdi"}]])
    yield "convert", ok("convert")
    yield "upgrade", (ok("upgrade") and hop["upgrade"]["image"]["all"]
                      and hop["upgrade"]["rax"] == "ret:*%#x@0x548d834:rax" % ALLOC_SLOT)
    yield "sizes", facts["sizes"] == {
        "abci box alloc (map)": ["0x1f3da06", "mov", "rdi", "0x27a8"],
        "abci box alloc (sequence)": ["0x1f3db15", "mov", "rdi", "0x27a8"],
        "A alloc": ["0x3c1366b", "mov", "rdi", "0x42c8"], "A copy": ["0x3c1367e", "mov", "rdx", "0x42c8"],
        "De release": ["0x3c1368f", "mov", "rsi", "0x27a8"], "B alloc": ["0x548d82f", "mov", "rdi", "0x4e38"],
        "B copy": ["0x548d847", "mov", "rdx", "0x4e38"], "A release": ["0x548d858", "mov", "rsi", "0x42c8"],
        "De copy (map)": ["0x1f3da1a", "mov", "rdx", "0x27a8"],
        "Exchange child copy": ["0x1f2be6a", "mov", "rdx", "0x27a8"]}
    lab = facts["labels"]
    yield "labels", (lab["names 0x5d4807"] == "locusperp_dexsspot_booksagent_tracker"
                     and lab["template 0x4325c4"] == b"\x0fmissing field `\xc0\x01`\x00".hex()
                     and lab["template 0x43351a"] == b"\x11duplicate field `\xc0\x01`\x00".hex()
                     and lab["absent name"][1:] == ["lea", "rax", "[abs 0x5d481f]"]
                     and lab["absent length"][1:] == ["mov", "[rsp+0x958]", "0xd"]
                     and lab["absent template"][1:] == ["lea", "rdi", "[abs 0x4325c4]"]
                     and lab["absent call"][1:] == ["call", "0x2e31fb0"]
                     and lab["duplicate check"][1:] == ["jne", "0x1d88bf0"]
                     and lab["duplicate name"][1:] == ["lea", "rax", "[abs 0x5d481f]"]
                     and lab["duplicate length"][1:] == ["mov", "[rsp+0x958]", "0xd"]
                     and lab["duplicate template"][1:] == ["lea", "rdi", "[abs 0x43351a]"]
                     and lab["duplicate call"][1:] == ["call", "0x2e31fb0"]
                     and lab["sequence opener"][1:] == ["cmp", "rdi", "0x5b"]
                     and lab["sequence branch"][1:] == ["je", "0x1f2bed9"]
                     and lab["map opener"][1:] == ["cmp", "rdi", "0x7b"]
                     and lab["map branch"][1:] == ["jne", "0x1f2c3d7"]
                     and lab["element 3 missing branch"][1:] == ["jne", "0x1f2c36d"]
                     and lab["element 3 missing length"][1:] == ["mov", "rdi", "0x3"]
                     and lab["element 3 missing call"][1:] == ["call", "0x2cf1300"])
    w = facts["windows"]
    yield "windows", (w["visit_map call"][2] == "%#x" % VISIT_MAP and w["map tracker call"][2] == "%#x" % TRACKER_DE
                      and w["sequence tracker call"][2] == "%#x" % TRACKER_DE
                      and w["exchange call (map)"][2] == w["exchange call (sequence)"][2] == "%#x" % EXCHANGE_DE
                      and w["materializer call"][2] == "slot %#x" % MATERIALIZE_SLOT
                      and w["conversion call"][2] == "slot %#x" % CONVERT_SLOT
                      and w["upgrade call"][2] == "%#x" % UPGRADE
                      and w["visit_map rdi"][3] == "[rsp+0x3488]" and w["map tracker rdi"][3] == "[rsp+0x1508]"
                      and w["sequence tracker rdi"][3] == "[rsp+0xc20]"
                      and w["exchange rdi (map)"][3] == w["exchange rdi (sequence)"][3] == "[rsp+0x27d0]"
                      and w["materializer rdi"][2:] == ["rdi", "r15"] and w["upgrade rdi"][2:] == ["rdi", "r15"]
                      and w["upgrade rsi"][2:] == ["rsi", "r12"] and w["output pointer saved"][2:] == ["[rsp+0x88]", "rdi"]
                      and w["exchange output rbx"][2:] == ["rbx", "rdi"]
                      and w["sequence niche r12"][3] == "0x8000000000000001"
                      and w["sequence niche rbp"][2:] == ["rbp", "[r12-0x1]"])


CLAIMED_CALLERS = {
    "call %#x" % VISIT_MAP: [["0x1f2be3b", "0x1f2bd40"]],
    "call %#x" % TRACKER_DE: [["0x1d81d5f", "0x1d7f620"], ["0x1f2c2fd", "0x1f2bd40"]],
    "call %#x" % EXCHANGE_DE: [["0x1f3d9d6", "0x1f3d760"], ["0x1f3dad8", "0x1f3d760"]],
    "call %#x" % UPGRADE: [["0x5a6c0aa", "0x5a6bfb0"]],
    "call %#x" % CONVERT: [], "call %#x" % MATERIALIZE: [],
    "call [%#x]" % CONVERT_SLOT: [["0x3c13665", "0x3c13610"]],
    "call [%#x]" % MATERIALIZE_SLOT: [["0x2add95b", "0x2adce40"], ["0x2cc19ea", "0x2cc1120"], ["0x3c135c2", "0x3c13520"],
                                       ["0x5646ba2", "0x56467d0"]],
}


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
    names = slots(image)
    require(names == {"%#x" % MEMCPY_SLOT: "memcpy", "%#x" % CONVERT_SLOT: "%#x" % CONVERT,
                      "%#x" % MATERIALIZE_SLOT: "%#x" % MATERIALIZE, "%#x" % ALLOC_SLOT: "0x6355830",
                      "%#x" % DEALLOC_SLOT: "0x635de30"}, "slot relocations %s" % names)
    facts = analyse(image)
    failed = [name for name, ok in expectations(facts) if not ok]
    require(not failed, "expectations not met: %s" % failed)
    callers = xrefs(image)
    require(callers == CLAIMED_CALLERS, "caller census %s" % callers)
    counted = census(image)
    require({k: counted[k] for k in CLAIMED_CENSUS_SLOTS} == CLAIMED_CENSUS_SLOTS, "slot census %s" % counted)
    pointer_slot = counted["0x1d7f620 rsp+0x88"]
    require(pointer_slot["qword_stores"] == [["0x1d7f67c", "mov", "qword ptr [rsp + 0x88], rdi"]],
            "the entry store is the only 8-byte writer of rsp+0x88")
    require(len(pointer_slot["dword_stores"]) == 13 and all(set(k) <= {"ret", "_Unwind_Resume"}
                                                            for _, k in pointer_slot["dword_stores"]),
            "no 4-byte reuse of rsp+0x88 reaches the success tail %#x" % MAP_FINAL_LOAD)
    reach = counted["reachability"]
    require(all("goal" not in k for name, rows in reach.items() if name.endswith("drops") for _, _, k in rows),
            "a drop of a saved tracker reaches a consuming copy")
    require(all(ok for name, rows in reach.items() if name.endswith("links") for _, _, ok in rows),
            "each save reaches its consumer")
    pads = [w for w in counted["0x1f2bd40 rbx/rbp writers"] if len(w) == 4]
    require(pads and all(set(w[3]) <= {"_Unwind_Resume", "call [%#x]" % CLEANUP_PANIC_SLOT} for w in pads),
            "every later rbx writer only unwinds")
    require([w[:3] for w in counted["0x1f2bd40 rbx/rbp writers"] if len(w) == 3] == [
        ["0x1f2bd72", "mov", "rbx, rdi"], ["0x1f2c035", "lea", "rbp, [r12 - 1]"], ["0x1f2c1e5", "pop", "rbx"],
        ["0x1f2c1ee", "pop", "rbp"], ["0x1f2e5da", "mov", "rbp, qword ptr [rip + 0x45b0f27]"]], "rbx/rbp writers")
    controls = []
    for va, before, after, what in PATCHES:
        require(image.blob[image.offset(va)] == before, "patch site %#x (%s)" % (va, what))
        try:
            patched = analyse(image, {va: after})
            broken = [name for name, ok in expectations(patched) if not ok]
        except (SystemExit, x.EvidenceError) as err:
            broken = ["halt: %s" % err]
        require(broken, "patch control not detected: " + what)
        controls.append(dict(va="%#x" % va, bytes="%02x->%02x" % (before, after), what=what, broken=broken))
    result = dict(target=TARGET, slots=names, facts=facts, callers=callers, census=counted, patch_controls=controls)
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "facts.json").write_text(text)
    require((HERE / "facts.json").read_text() == text, "facts.json differs from the derived facts")
    print("verified: %d hops x %d words, %d caller sets, %d slot references, %d unwind-only rbx writers, "
          "%d patch controls detected" % (len(facts["hops"]), WORDS, len(callers),
                                          sum(len(v) for v in CLAIMED_CENSUS_SLOTS.values()), len(pads), len(controls)))


if __name__ == "__main__":
    main()
