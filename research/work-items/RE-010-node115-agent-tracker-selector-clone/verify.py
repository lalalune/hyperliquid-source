#!/usr/bin/env python3
"""RE-010 #3914: the selector 0x5a6bfb0 gives 0x548ce30 a fresh layout-A box whose AgentTracker words are
the five per-map results that 0x55ea030 computes from the selector's own box (rdi) +0x3af0..+0x3c58.

Static evidence from the #115 ELF bytes. Paths use the restore-link engine (Flow and walk in
RE-010-node115-agent-tracker-restore-link/verify.py, pinned by digest) on the shared decoder tools/x86_115.py.
The census and reaching-definition scans use capstone on the same (optionally patched) bytes. Nothing is executed.

1. checks the digest, ten exact FDE extents, the memcpy, allocator and selector slots;
2. walks five explicit paths (every conditional branch on a path has a stated outcome):
   selector head 0x5a6c01b..0x5a6c0aa; 0x55ea030 entry 0x55ea09b..0x55ea100; the five per-map calls and the
   tracker image 0x55ed62b..0x55edaa8; the output copy 0x55f1fd8..0x55f2045; the zero-length arm of the
   first per-map callee 0x4ed0f7e..0x4ed1023;
3. builds the capstone CFG of 0x55ea030 (no indirect jumps) and derives the slot writers, address escapes,
   reaching definitions and the instructions on every path from the tracker image to the output copy;
4. lists the direct callers of 0x55ea030 and the callers of the selector slot;
5. compares everything with the claims below and with facts.json, and checks that each of fifteen one-byte
   patches of the analysed code breaks a claim (the two receive controls must break "receives").

    python3 verify.py            derive, compare and run the patch controls
    python3 verify.py --write    rewrite facts.json
"""
import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

import capstone
from capstone import x86 as cx

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENGINE = ROOT / "research" / "work-items" / "RE-010-node115-agent-tracker-restore-link" / "verify.py"
ENGINE_SHA256 = "99663a9db0c4d5b19f72dd5355a60cdf92a420d819c2761d3ffd4cd5f9ed3cff"


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


require(hashlib.sha256(ENGINE.read_bytes()).hexdigest() == ENGINE_SHA256,
        "restore-link engine %s changed; review this packet against it" % ENGINE)
_spec = importlib.util.spec_from_file_location("restore_link_engine", ENGINE)
rl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rl)
x = rl.x

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORDS, MAP_WORDS = 45, 9                 # AgentTracker: 0x168 bytes = five 0x48-byte maps
MEMCPY_SLOT, ALLOC_SLOT, SELECTOR_SLOT = 0x64DF508, 0x64DF480, 0x64E7440
SELECTOR, CLONE, UPGRADE = 0x5A6BFB0, 0x55EA030, 0x548CE30
MAP_CALLEES = (0x4ED0F70, 0x4ED16E0, 0x4ED0BD0, 0x4ED25D0, 0x4ED1CA0)
FDES = {SELECTOR: 0x5A6C8EC, CLONE: 0x55F3D4C, UPGRADE: 0x548D8BD, 0x4ED0F70: 0x4ED118C, 0x4ED16E0: 0x4ED1899,
        0x4ED0BD0: 0x4ED0D99, 0x4ED25D0: 0x4ED2789, 0x4ED1CA0: 0x4ED1E59, 0x2CB6500: 0x2CBBBDF, 0x2AEAEF0: 0x2AF0654}
MAP_CALLS = (0x55ED7D5, 0x55ED7E9, 0x55ED84D, 0x55ED8B1, 0x55ED915)     # in 0x55ea030, field order
IMAGE_LO, IMAGE_HI = 0x1350, 0x1350 + 8 * WORDS                          # tracker image in 0x55ea030's frame
ASSEMBLED, COPY = 0x55EDAA8, 0x55F202F                                   # image complete / output copy starts
SAVE_OUT, SAVE_IN = 0x5B8, 0x8                                           # rdi and rsi save slots of 0x55ea030
OUT_SEED = "at:rsp+%#x" % SAVE_OUT

# name: (function, start, {jcc va: "taken" | "fall"}, stop)
PATHS = {
    "selector head": (SELECTOR, 0x5A6C01B, {0x5A6C06B: "fall"}, 0x5A6C0AA),
    "clone entry": (CLONE, 0x55EA09B, {0x55EA0E6: "taken"}, 0x55EA100),
    "tracker calls": (CLONE, 0x55ED62B, {}, ASSEMBLED),
    "tracker copy": (CLONE, 0x55F1FD8, {}, 0x55F2045),
    "map 0 empty arm": (0x4ED0F70, 0x4ED0F7E, {0x4ED0FE2: "fall"}, 0x4ED1023),
}
# (va, before, after, what[, expectation that must break]): each must break at least one claim
PATCHES = [
    (0x5A6C055 + 2, 0xDE, 0xEE, "selector passes rbp instead of rbx as 0x55ea030 rsi"),
    (0x5A6C04D + 4, 0xB0, 0xB8, "0x55ea030 context rdx rsp+0x2b0 -> rsp+0x2b8"),
    (0x5A6C074 + 4, 0x40, 0x48, "A' box copy source rsp+0x1240 -> rsp+0x1248"),
    (0x55EA0F8 + 4, 0xB8, 0xC0, "output save rsp+0x5b8 -> rsp+0x5c0"),
    (0x55EA29F + 4, 0x08, 0x10, "input save rsp+0x8 -> rsp+0x10"),
    (0x55ED62B + 4, 0x08, 0x10, "input reload rsp+0x8 -> rsp+0x10"),
    (0x55ED7C9 + 3, 0xF0, 0xF8, "map 0 argument rbx+0x3af0 -> rbx+0x3af8"),
    (0x55ED906 + 3, 0x10, 0x18, "map 4 argument rbx+0x3c10 -> rbx+0x3c18"),
    (0x55ED988 + 4, 0x50, 0x58, "map 0 image store rsp+0x1350 -> rsp+0x1358"),
    (0x55F202F + 3, 0xF0, 0xF8, "output field r14+0x3af0 -> r14+0x3af8"),
    (0x55F2036 + 4, 0x50, 0x58, "output copy source rsp+0x1350 -> rsp+0x1358"),
    (0x55F203E + 1, 0x68, 0x60, "output copy size 0x168 -> 0x160"),
    (0x4ED1017 + 4, 0x38, 0x40, "map 0 empty arm hasher copy rsi+0x38 -> rsi+0x40"),
    # review of 9fcbf4d04a, finding 4 (S1): positive controls for the receive checks
    (0x5A6C07C + 3, 0x85, 0x8D, "A' box copies call slot 0x64df510, not memcpy (they receive rsp+0x1240)",
     "receives"),
    (0x55ED7EE + 1, 0x8B, 0x8D, "map 1 staging word load -> lea (stores the frame address rsp+0x22e0)", "receives"),
]


class Flow(rl.Flow):
    """The restore-link Flow plus calls whose output words are named at their rdi (`produce`: va -> words)."""

    def __init__(self, produce=None):
        super().__init__()
        self.produce = produce or {}
        self.frame_stores = []

    def write(self, place, width, values, va):
        # a stored frame address is the only way a word in memory can point into a tracked stack range
        for k, value in enumerate(values or ()):
            if isinstance(value, tuple) and value[0] == "rsp":
                self.frame_stores.append(["%#x" % va, str((place[0], place[1] + 8 * k)), str(value)])
        super().write(place, width, values, va)

    def call(self, r, label):
        out = self.reg(7)
        super().call(r, label)
        if r.va in self.produce:
            count = self.produce[r.va]
            self.write(self.pointer(out), 8 * count, ["ret:%s@%#x:w%d" % (label, r.va, k) for k in range(count)], r.va)


def run(code, name, produce=None, seed=None):
    function, start, decisions, stop = PATHS[name]
    flow = Flow(produce)
    if seed:
        seed(flow)
    branches = rl.walk(code, start, decisions, stop, flow)
    return flow, dict(function="%#x" % function, start="%#x" % start, stop="%#x" % stop, branches=branches,
                      frame_stores=flow.frame_stores)


def pointers_into(flow, ranges, skip=(), after=0):
    """Calls (not memcpy, not `skip`, at or after `after` on a straight path) whose argument registers point
    into one of `ranges`."""
    hits = []
    for va, label, pointers in flow.calls:
        if label == "memcpy" or va in skip or va < after:
            continue
        for reg, value in pointers.items():
            if isinstance(value, tuple) and any(value[0] == region and lo <= value[1] < hi for region, lo, hi in ranges):
                hits.append(["%#x" % va, label, reg, value[0], "%#x" % value[1]])
    return hits


def words(flow, region, base, count=WORDS):
    return [flow.load((region, base), i) for i in range(count)]


def match(values, expected):
    bad = [i for i, (v, e) in enumerate(zip(values, expected)) if v != e]
    return dict(words=len(values), mismatched=bad[:5], all=not bad and len(values) == len(expected))


def hops(code):
    out = {}
    flow, info = run(code, "selector head")
    box = "*ret:*%#x@0x5a6c062:rax" % ALLOC_SLOT
    clone_call = [[label, {k: str(v) for k, v in p.items() if k in ("rdi", "rsi", "rdx")}]
                  for va, label, p in flow.calls if va == 0x5A6C058]
    info.update(clone_call=clone_call, rdi=str(flow.reg(7)), rsi=str(flow.reg(6)),
                box=match(words(flow, box, 0, 0x42C8 // 8), ["at:rsp+%#x" % (0x1240 + 8 * i) for i in range(0x42C8 // 8)]),
                tracker=match(words(flow, box, 0x3AF0), ["at:rsp+%#x" % (0x1240 + 0x3AF0 + 8 * i) for i in range(WORDS)]),
                into_calls=pointers_into(flow, [("rsp", 0x1240, 0x1240 + 0x42C8)], skip=(0x5A6C02B, 0x5A6C040, 0x5A6C058)))
    out["selector head"] = info

    flow, info = run(code, "clone entry")
    info.update(saved_out=flow.load(("rsp", SAVE_OUT)), r15=flow.reg(15), r13=flow.reg(13))
    out["clone entry"] = info

    produce = {va: MAP_WORDS for va in MAP_CALLS}

    def seed_rbp(f):       # the census shows rbp's only reaching definition at 0x55ed688 loads the memcpy slot
        f.regs[5] = "const:%#x" % MEMCPY_SLOT
    flow, info = run(code, "tracker calls", produce=produce, seed=seed_rbp)
    calls = {va: (label, p) for va, label, p in flow.calls}
    info.update(
        rbx=flow.reg(3), rbp=flow.reg(5),
        copies_out=[["%#x" % va, str(p["rdi"]), str(p["rsi"])] for va, label, p in flow.calls if label == "memcpy"],
        map_calls=[["%#x" % va, calls[va][0], str(calls[va][1]["rdi"]), str(calls[va][1]["rsi"])] for va in MAP_CALLS],
        image=match(words(flow, "rsp", IMAGE_LO),
                    ["ret:%#x@%#x:w%d" % (MAP_CALLEES[k // MAP_WORDS], MAP_CALLS[k // MAP_WORDS], k % MAP_WORDS)
                     for k in range(WORDS)]),
        into_calls=pointers_into(flow, [("rsp", IMAGE_LO, IMAGE_HI), ("rsp", 0x50, 0x98), ("rsp", 0xA10, 0xA58),
                                        ("rsp", 0x5C0, 0x608), ("rsp", 0xD80, 0xDC8), ("rsp", 0x22A0, 0x22E8)],
                                 skip=MAP_CALLS, after=MAP_CALLS[0]),
        calls_after=[["%#x" % va, label] for va, label, p in flow.calls if va >= MAP_CALLS[0]])
    out["tracker calls"] = info

    def seed(f):
        f.regs[14] = OUT_SEED
    flow, info = run(code, "tracker copy", seed=seed)
    copies = [[("%#x" % va), {k: str(v) for k, v in p.items()}] for va, label, p in flow.calls if label == "memcpy"]
    info.update(copies=copies,
                field=match(words(flow, "*" + OUT_SEED, 0x3AF0), ["at:rsp+%#x" % (IMAGE_LO + 8 * i) for i in range(WORDS)]),
                next_word=flow.load(("*" + OUT_SEED, 0x3AF0 + 8 * WORDS)))
    out["tracker copy"] = info

    flow, info = run(code, "map 0 empty arm")
    result = words(flow, "*in:rdi", 0, MAP_WORDS)
    info.update(result=result, rax=flow.reg(0), next_word=flow.load(("*in:rdi", 8 * MAP_WORDS)),
                calls=[["%#x" % va, label, str(p["rdi"]), str(p["rsi"])] for va, label, p in flow.calls])
    out["map 0 empty arm"] = info
    return out


class Cfg:
    """Capstone sweep and CFG of one FDE over (possibly patched) bytes."""

    def __init__(self, code, start, end):
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        cs.detail = True
        self.start, self.end = start, end
        self.rows = list(cs.disasm(code.read(start, end - start), start))
        require(self.rows and self.rows[-1].address + self.rows[-1].size == end, "sweep %#x..%#x" % (start, end))
        self.index = {ins.address: n for n, ins in enumerate(self.rows)}
        self.succ, self.pred, self.indirect = {}, {}, []
        for ins in self.rows:
            nxt, m = ins.address + ins.size, ins.mnemonic
            if m in ("ret", "ud2") or (m == "call" and ins.op_str == "%#x" % rl.UNWIND_RESUME):
                succ = []
            elif m == "jmp":
                if ins.operands[0].type != cx.X86_OP_IMM:
                    self.indirect.append(ins.address)
                    succ = []
                else:
                    succ = [ins.operands[0].imm]
            elif m.startswith("j"):
                succ = [ins.operands[0].imm, nxt]
            else:
                succ = [nxt]
            self.succ[ins.address] = succ
            for t in succ:
                self.pred.setdefault(t, []).append(ins.address)

    def ins(self, va):
        return self.rows[self.index[va]]

    def forward(self, src, stop):
        seen, todo = set(), [src]
        while todo:
            va = todo.pop()
            if va in seen or va not in self.index:
                continue
            seen.add(va)
            if va != stop:
                todo += self.succ[va]
        return seen

    def backward(self, dst):
        seen, todo = set(), [dst]
        while todo:
            va = todo.pop()
            if va in seen:
                continue
            seen.add(va)
            todo += self.pred.get(va, [])
        return seen

    def reaching(self, use, is_def):
        """Definitions that reach `use` with no intervening definition; True if a path from entry has none."""
        defs, seen, todo, entry = set(), set(), list(self.pred.get(use, [])), False
        while todo:
            va = todo.pop()
            if va in seen:
                continue
            seen.add(va)
            if is_def(self.ins(va)):
                defs.add(va)
                continue
            entry |= va == self.start
            todo += self.pred.get(va, [])
        return sorted(defs), entry


FULL = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi", "ebp": "rbp"}


def full(name):
    if name in FULL:
        return FULL[name]
    for r in ("r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
        if name.startswith(r) and name[len(r):] in ("", "d", "w", "b"):
            return r
    return name


def writes_reg(reg):
    volatile = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")

    def test(ins):
        if ins.mnemonic in ("cmp", "test") or ins.mnemonic.startswith("j"):
            return False
        if ins.mnemonic == "call":
            return reg in volatile
        return reg in [full(ins.reg_name(r)) for r in ins.regs_access()[1]]
    return test


def stack_ops(ins):
    for op in ins.operands:
        if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RSP and op.mem.index == 0:
            yield op


def stores(ins, lo, hi):
    if ins.mnemonic in ("cmp", "test", "lea", "call", "push", "pop") or ins.mnemonic.startswith("j"):
        return False
    return any(op.access & capstone.CS_AC_WRITE and op.mem.disp < hi and op.mem.disp + op.size > lo
               for op in stack_ops(ins))


def escapes(ins, lo, hi):
    return ins.mnemonic == "lea" and any(lo <= op.mem.disp < hi for op in stack_ops(ins))


def values(g, va, reg, depth=0):
    """Reaching values of a 64-bit register at `va`: ("rsp", d) for `lea reg, [rsp+d]`, ("slot", s) for a
    rip-relative load, ("imm", v), or ("other", def va). `mov reg, reg2` is followed."""
    defs, entry = g.reaching(va, writes_reg(reg))
    out = {("entry", reg)} if entry else set()
    for d in defs:
        ins = g.ins(d)
        ops = ins.operands
        if ins.mnemonic == "lea" and ops[1].mem.base == cx.X86_REG_RSP and ops[1].mem.index == 0:
            out.add(("rsp", ops[1].mem.disp))
        elif ins.mnemonic == "mov" and ops[1].type == cx.X86_OP_MEM and ops[1].mem.base == cx.X86_REG_RIP:
            out.add(("slot", ins.address + ins.size + ops[1].mem.disp))
        elif ins.mnemonic == "mov" and ops[1].type == cx.X86_OP_IMM:
            out.add(("imm", ops[1].imm))
        elif ins.mnemonic == "mov" and ops[1].type == cx.X86_OP_REG and ops[1].size == 8 and depth < 4:
            out |= values(g, d, full(ins.reg_name(ops[1].reg)), depth + 1)
        else:
            out.add(("other", d))
    return out


def memcpy_windows(g, region):
    """Every call on `region`: memcpy calls get the stack windows [rdi, rdi+rdx) they may write (from the
    reaching values of rdi and rdx); register calls whose target is not a single resolved slot are listed."""
    windows, unresolved = [], []
    for va in sorted(region):
        ins = g.ins(va)
        if ins.mnemonic != "call":
            continue
        op = ins.operands[0]
        if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RIP:
            targets = {("slot", ins.address + ins.size + op.mem.disp)}
        elif op.type == cx.X86_OP_REG:
            targets = values(g, va, full(ins.reg_name(op.reg)))
        else:
            targets = {("direct", op.imm)} if op.type == cx.X86_OP_IMM else {("other", va)}
        if any(kind == "slot" and value == MEMCPY_SLOT for kind, value in targets):
            if targets != {("slot", MEMCPY_SLOT)}:
                unresolved.append(["%#x" % va, sorted(map(str, targets))])
                continue
            dst, size = values(g, va, "rdi"), values(g, va, "rdx")
            stack = sorted(d for kind, d in dst if kind == "rsp")
            sizes = sorted(v for kind, v in size if kind == "imm")
            windows.append(["%#x" % va, ["%#x" % d for d in stack], ["%#x" % s for s in sizes],
                            sorted(str(v) for v in dst if v[0] != "rsp"),
                            len(sizes) == len(size)])
        elif op.type == cx.X86_OP_REG and not all(kind == "slot" for kind, _ in targets):
            unresolved.append(["%#x" % va, sorted(map(str, targets))])
    return windows, unresolved


def census(code):
    g = Cfg(code, CLONE, FDES[CLONE])
    out = {"indirect jumps": ["%#x" % v for v in g.indirect]}
    for name, (lo, hi) in (("rsp+0x5b8", (SAVE_OUT, SAVE_OUT + 8)), ("rsp+0x8", (SAVE_IN, SAVE_IN + 8))):
        out[name] = dict(writers=[["%#x" % i.address, i.mnemonic, i.op_str] for i in g.rows if stores(i, lo, hi)],
                         escapes=[["%#x" % i.address, i.op_str] for i in g.rows if escapes(i, lo, hi)])
    reach = {}
    for va, reg in ((0x55EA0F8, "r13"), (0x55EA29F, "r15"), (COPY, "r14"), (0x55F2043, "rbx"), (0x55ED688, "rbp")):
        defs, entry = g.reaching(va, writes_reg(reg))
        loads = [g.ins(d).address + g.ins(d).size + g.ins(d).operands[1].mem.disp for d in defs
                 if g.ins(d).operands[1].type == cx.X86_OP_MEM and g.ins(d).operands[1].mem.base == cx.X86_REG_RIP]
        reach["%s at %#x" % (reg, va)] = dict(defs=[["%#x" % d, g.ins(d).mnemonic, g.ins(d).op_str] for d in defs],
                                              entry=entry, rip_slots=["%#x" % s for s in loads])
    out["reaching"] = reach
    between = g.forward(ASSEMBLED, COPY) & g.backward(COPY)
    windows, unresolved = memcpy_windows(g, between)
    leas = sorted({op.mem.disp for v in between if g.ins(v).mnemonic == "lea" for op in stack_ops(g.ins(v))})
    out["image to copy"] = dict(
        instructions=len(between), reaches_copy=COPY in between,
        image_stores=["%#x" % v for v in sorted(between) if stores(g.ins(v), IMAGE_LO, IMAGE_HI)],
        image_escapes=["%#x" % v for v in sorted(between) if escapes(g.ins(v), IMAGE_LO, IMAGE_HI)],
        rsp_copies=["%#x" % v for v in sorted(between) if g.ins(v).mnemonic in ("mov", "lea")
                    and g.ins(v).op_str.endswith(", rsp")],
        stack_leas_below_image=["%#x" % d for d in leas if d < IMAGE_LO][-3:],
        stack_leas_from_image=["%#x" % d for d in leas if d >= IMAGE_LO][:3],
        memcpy_windows=windows, unresolved_calls=unresolved)
    out["image references"] = [["%#x" % i.address, i.mnemonic, i.op_str] for i in g.rows
                               if stores(i, IMAGE_LO, IMAGE_HI) or escapes(i, IMAGE_LO, IMAGE_HI)
                               or any(op.mem.disp < IMAGE_HI and op.mem.disp + op.size > IMAGE_LO for op in stack_ops(i)
                                      if i.mnemonic != "lea")]
    return out


def selector_callers(image):
    base, text = image.text_bytes()
    out = {"call %#x" % CLONE: rl.rel32_sites(text, base, CLONE, b"\xe8"),
           "call %#x" % UPGRADE: rl.rel32_sites(text, base, UPGRADE, b"\xe8"),
           "call [%#x]" % SELECTOR_SLOT: rl.rel32_sites(text, base, SELECTOR_SLOT, b"\xff\x15")}
    checked = {}
    for name, sites in out.items():
        rows = []
        for site in sites:
            start, _ = image.fde(site)
            if any(ins.address == site for ins in rl.sweep_until(image, start, site)):
                rows.append(["%#x" % site, "%#x" % start])
        checked[name] = rows
    return checked


def slots(image):
    rel = image.relative()
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    names = {}
    for slot, kind, addend, index in image.relocations():
        if slot == MEMCPY_SLOT and kind == 6:
            name = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * index)[0]
            end = image.blob.index(b"\0", dynstr["offset"] + name)
            names["%#x" % slot] = image.blob[dynstr["offset"] + name:end].decode()
    for slot in (ALLOC_SLOT, SELECTOR_SLOT):
        names["%#x" % slot] = "%#x" % rel.get(slot, 0)
    return names


def analyse(image, patches=None):
    code = rl.Code(image, patches)
    return dict(hops=hops(code), census=census(code))


SELECTOR_BOX = "*ret:*%#x@0x5a6c062:rax" % ALLOC_SLOT
RX = lambda va, text: [va, "mov", text]                                        # noqa: E731


def expectations(facts):
    h, c = facts["hops"], facts["census"]
    s = h["selector head"]
    yield "selector head", (s["clone_call"] == [["%#x" % CLONE, {"rdi": "('rsp', 4672)", "rsi": "in:rdi",
                                                                "rdx": "('rsp', 688)"}]]
                            and s["rdi"] == SELECTOR_BOX[1:] and s["rsi"] == "('rsp', 4672)"
                            and s["box"]["all"] and s["tracker"]["all"]
                            and s["branches"] == [["0x5a6c06b", "fall", "0x5a6c696"]])
    e = h["clone entry"]
    yield "clone entry", (e["saved_out"] == "in:rdi" and e["r15"] == "in:rsi" and e["r13"] == "in:rdi"
                          and e["branches"] == [["0x55ea0e6", "taken", "0x55ea0f8"]])
    t = h["tracker calls"]
    yield "tracker calls", (t["rbx"] == "at:rsp+0x8" and t["rbp"] == "const:%#x" % MEMCPY_SLOT and t["image"]["all"]
                            and not t["branches"]
                            and t["copies_out"] == [["0x55ed688", "('rsp', 15840)", "('rsp', 8864)"],
                                                    ["0x55ed69f", "('rsp', 22816)", "('rsp', 1472)"],
                                                    ["0x55ed6b6", "('rsp', 23720)", "('rsp', 4944)"],
                                                    ["0x55ed6cd", "('rsp', 24664)", "('rsp', 3456)"]]
                            and t["map_calls"] == [["%#x" % MAP_CALLS[k], "%#x" % MAP_CALLEES[k],
                                                    str(("rsp", 0x50 if k == 0 else 0x22A0)),
                                                    str(("*at:rsp+0x8", 0x3AF0 + 0x48 * k))] for k in range(5)])
    # no call other than the stated producers receives the A' copy, the image or a staging buffer in an argument
    # register, no word stored on any walk is a frame address (so none can reach those ranges by reference),
    # and after the first per-map call the walk calls only the five per-map callees
    yield "receives", (not s["into_calls"] and not t["into_calls"]
                       and not any(h[name]["frame_stores"] for name in PATHS)
                       and t["calls_after"] == [["%#x" % MAP_CALLS[k], "%#x" % MAP_CALLEES[k]] for k in range(5)])
    p = h["tracker copy"]
    yield "tracker copy", (p["field"]["all"] and not p["branches"] and p["next_word"] != "at:rsp+%#x" % IMAGE_HI
                           and p["copies"] == [
                               ["0x55f1fef", {"rdi": OUT_SEED, "rsi": "('rsp', 5888)"}],
                               ["0x55f2043", {"rdi": str(("*" + OUT_SEED, 0x3AF0)), "rsi": "('rsp', 4944)"}]])
    m = h["map 0 empty arm"]
    yield "map 0 empty arm", (m["result"] == ["imm:0x0", "imm:0x8", "imm:0x0", "at:rsp+0x8", "at:rsp+0x10",
                                              "at:rsp+0x18", "at:rsp+0x20", "at:*in:rsi+0x38", "at:*in:rsi+0x40"]
                              and m["calls"] == [["0x4ed0fc0", "0x4ecf350", "('rsp', 8)", "('*in:rsi', 24)"]]
                              and m["rax"] == "in:rdi" and m["next_word"] == "at:*in:rdi+0x48"
                              and m["branches"] == [["0x4ed0fe2", "fall", "0x4ed1032"]])
    yield "save slots", (c["rsp+0x5b8"] == dict(writers=[["0x55ea0f8", "mov", "qword ptr [rsp + 0x5b8], r13"]], escapes=[])
                         and c["rsp+0x8"] == dict(writers=[["0x55ea29f", "mov", "qword ptr [rsp + 8], r15"]], escapes=[])
                         and not c["indirect jumps"])
    r = {k: (v["defs"], v["entry"]) for k, v in c["reaching"].items()}
    rbp = c["reaching"]["rbp at 0x55ed688"]
    yield "reaching", (r["r13 at 0x55ea0f8"] == ([["0x55ea0a1", "mov", "r13, rdi"]], False)
                       and r["r15 at 0x55ea29f"] == ([["0x55ea09e", "mov", "r15, rsi"]], False)
                       and r["r14 at 0x55f202f"] == ([["0x55eeac1", "mov", "r14, qword ptr [rsp + 0x5b8]"],
                                                      ["0x55eeb0f", "mov", "r14, qword ptr [rsp + 0x5b8]"]], False)
                       and r["rbx at 0x55f2043"] == ([["0x55f1fe8", "mov", "rbx, qword ptr [rip + 0xeed519]"]], False)
                       and c["reaching"]["rbx at 0x55f2043"]["rip_slots"] == ["%#x" % MEMCPY_SLOT]
                       and rbp["defs"] and not rbp["entry"] and len(rbp["rip_slots"]) == len(rbp["defs"])
                       and set(rbp["rip_slots"]) == {"%#x" % MEMCPY_SLOT}
                       and all(d[1] == "mov" and d[2].startswith("rbp, qword ptr [rip") for d in rbp["defs"]))
    b = c["image to copy"]

    def clear(w):          # every stack destination with every size lies wholly below or above the image
        return not w[1] or (w[4] and all(int(d, 16) + int(s, 16) <= IMAGE_LO or int(d, 16) >= IMAGE_HI
                                         for d in w[1] for s in w[2]))
    yield "image to copy", (b["reaches_copy"] and b["instructions"] > 1000 and not b["image_stores"]
                            and not b["image_escapes"] and not b["rsp_copies"] and not b["unresolved_calls"]
                            and all(clear(w) for w in b["memcpy_windows"]))


CLAIMED_CALLERS = {
    "call %#x" % CLONE: [["0x5a6c058", "0x5a6bfb0"]],
    "call %#x" % UPGRADE: [["0x5a6c0aa", "0x5a6bfb0"]],
    "call [%#x]" % SELECTOR_SLOT: [["0x2aec3ef", "0x2aeaef0"], ["0x2cb7a0f", "0x2cb6500"]],
}


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
    names = slots(image)
    require(names == {"%#x" % MEMCPY_SLOT: "memcpy", "%#x" % ALLOC_SLOT: "0x6355830",
                      "%#x" % SELECTOR_SLOT: "%#x" % SELECTOR}, "slot relocations %s" % names)
    facts = analyse(image)
    failed = [name for name, ok in expectations(facts) if not ok]
    require(not failed, "expectations not met: %s" % failed)
    callers = selector_callers(image)
    require(callers == CLAIMED_CALLERS, "caller census %s" % callers)
    controls = []
    for va, before, after, what, *must in PATCHES:
        require(image.blob[image.offset(va)] == before, "patch site %#x (%s)" % (va, what))
        try:
            broken = [name for name, ok in expectations(analyse(image, {va: after})) if not ok]
        except (SystemExit, x.EvidenceError, KeyError) as err:
            broken = ["halt: %s" % err]
        require(broken and all(name in broken for name in must), "patch control not detected: " + what)
        control = dict(va="%#x" % va, bytes="%02x->%02x" % (before, after), what=what, broken=broken)
        if must:
            control["must_break"] = must
        controls.append(control)
    result = dict(target=TARGET, engine_sha256=ENGINE_SHA256, slots=names, facts=facts, callers=callers,
                  patch_controls=controls)
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "facts.json").write_text(text)
    require((HERE / "facts.json").read_text() == text, "facts.json differs from the derived facts")
    b = facts["census"]["image to copy"]
    print("verified: %d paths, %d tracker words in 5 maps, %d instructions from image to copy with no image "
          "writer, %d memcpy windows clear, %d caller sets, %d patch controls detected"
          % (len(facts["hops"]), WORDS, b["instructions"], len(b["memcpy_windows"]), len(callers), len(controls)))


if __name__ == "__main__":
    main()
