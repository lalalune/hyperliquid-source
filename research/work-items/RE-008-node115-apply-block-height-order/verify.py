#!/usr/bin/env python3
"""RE-008 #3928: when node #115's block apply advances the live record's height and consensus_time.

Static only. The ELF is read and authenticated; every fact is re-derived from its bytes, FDE extents, LSDA call-site
rows and decoded instructions, and the begin step's record writes are interpreted with the shared x86 interpreter
tools/x86_115.py. The binary is never executed. `Image` (ELF, FDE, LSDA and relocation views) and `REG64` come from the
landed packet RE-008-node115-link-staking-second-write-exits/verify.py (imported, not copied).

Every check has a name. The semantic checks run first and the witness rows last, so a control that mutates a
witnessed instruction is still caught by the semantic check it targets. Each control must be rejected by its own check.

    python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py            # check vs records.json
    python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py --write    # rewrite records.json
"""

import argparse
import ast
import copy
import importlib.util
import json
import struct
import sys
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py"
spec = importlib.util.spec_from_file_location("link_staking_exits", SOURCE)
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP  # noqa: E402

RECORDS = HERE / "records.json"
ELF = ROOT / "artifacts/node/115/hl-node"

APPLY = 0x5A04E40      # block apply body, apply(out, engine, block)
BEGIN = 0x5483850      # begin step (layout A), begin(out, &engine.record_slot, &block_time, round, flag)
DISPATCH = 0x54897E0   # action dispatch; its call 0x5489ea6 is the first edge to the link-staking writer
LAYOUT_A = 0x5A07EC0   # layout-A step, called by apply after the dispatch
VEC_38 = 0x5B785D0     # builds the 24-byte value apply copies to out+0x18
BRIDGE = 0x56185E0     # forwards the caller's output buffer into APPLY
SERIAL = 0x59EC200     # serial apply wrapper (called by the write wrapper 0x4fcac10)
RAYON = 0x5443930      # rayon job closure that also calls BRIDGE
WRITE = 0x4FCAC10      # write wrapper: holds the runner lock, passes engine = runner+0x6b0
SLOT_CALLEE = 0x5486610  # called by apply at 0x5a052ed, between begin and the dispatch, with the record slot

BEGIN_CALL, DISPATCH_CALL = 0x5A04FE9, 0x5A055B0
CHAIN_EDGE = 0x5489EA6
HEIGHT_STORE = 0x54838E5
BEGIN_STOP = 0x5483903  # first instruction after begin's record stores (the stop-height test)
SLOT = 0x450            # engine+0x450 = runner+0xb00 holds the record pointer
HEIGHT_TIME = ((0x28, 0x30), (0x60, 0x78))  # record height and the current / previous 12-byte time
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
TRACKED = ("ENG", "REC", "ENV", "OUT", "DOUT")
NONWRITING = {"cmp", "test", "bt", "ucomiss", "ucomisd", "comiss", "comisd", "nop", "lea", "call", "jmp", "push",
              "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "ptest"}
NORETURN = {L.UNWIND_RESUME, *L.PANIC, *L.NOUNWIND, *L.ALLOC_FAIL}

# (va, mnemonic, operands) as Capstone prints them. These rows are byte anchors; each semantic claim is a named check.
WITNESS = [
    (0x5A04E54, "mov", "r12, rsi"),
    (0x5A04E57, "mov", "qword ptr [rsp + 0x1b0], rdi"),
    (0x5A04F5F, "lea", "rax, [r12 + 0x450]"),
    (0x5A04F67, "mov", "qword ptr [rsp + 0xe8], rax"),
    (0x5A04FDE, "lea", "rsi, [r12 + 0x450]"),
    (BEGIN_CALL, "call", "0x5483850"),
    (0x5A055A0, "lea", "rdi, [rsp + 0x160]"),
    (0x5A055A8, "mov", "rsi, qword ptr [rsp + 0xe8]"),
    (DISPATCH_CALL, "call", "0x54897e0"),
    (0x5A055DE, "mov", "rax, qword ptr [r12 + 0x450]"),
    (0x5A055E6, "mov", "rax, qword ptr [rax + 0x28]"),
    (0x5A05581, "lea", "rdi, [rsp + 0x260]"),
    (0x5A05591, "call", "0x5b785d0"),
    (0x5A06001, "mov", "rax, qword ptr [rsp + 0x1b0]"),
    (0x5A06020, "mov", "rcx, qword ptr [rsp + 0x270]"),
    (0x5A06028, "mov", "qword ptr [rax + 0x28], rcx"),
    (0x5A0602C, "movups", "xmm0, xmmword ptr [rsp + 0x260]"),
    (0x5A06034, "movups", "xmmword ptr [rax + 0x18], xmm0"),
    (0x5A06050, "movups", "xmm3, xmmword ptr [rsp + 0x190]"),
    (0x5A06064, "movups", "xmmword ptr [rax + 0x60], xmm3"),
    (0x5A06068, "mov", "rcx, qword ptr [rsp + 0x1a0]"),
    (0x5A06070, "mov", "qword ptr [rax + 0x70], rcx"),
    (0x5A057A7, "mov", "r14, qword ptr [rsp + 0x1a0]"),
    (0x5A057B4, "mov", "r13, qword ptr [rsp + 0x198]"),
    (0x5A058C9, "mov", "rdi, r13"),
    (0x5A058D0, "mov", "r8, qword ptr [rdi]"),
    (0x5A058D7, "mov", "r8, qword ptr [rdi + 0x68]"),
    (0x5A058E0, "mov", "r8, qword ptr [rdi + 0xd0]"),
    (0x5A058EC, "mov", "r8, qword ptr [rdi + 0x138]"),
    (0x5A058FC, "add", "rdi, 0x1a0"),
    (0x5B785E4, "mov", "r15, rdi"),
    (0x5B786CB, "mov", "qword ptr [r15], 0"),
    (0x5B786D2, "mov", "qword ptr [r15 + 8], 8"),
    (0x5B786DF, "mov", "qword ptr [r15 + 0x10], 0"),
    (0x5A07ED4, "mov", "rbx, rdi"),
    (0x5A083E6, "movups", "xmm0, xmmword ptr [rsp + 0x108]"),
    (0x5A083EE, "movups", "xmmword ptr [rbx + 0x60], xmm0"),
    (0x5A084FE, "movups", "xmm0, xmmword ptr [rsp + 0x108]"),
    (0x5A08506, "movups", "xmmword ptr [rbx + 0x60], xmm0"),
    (0x59EC24F, "mov", "rax, qword ptr [rcx + 0x30]"),
    (0x59EC253, "mov", "qword ptr [rsp + 0xc0], rax"),
    (0x59EC27F, "mov", "r13, qword ptr [rcx + 0x50]"),
    (0x59EC29B, "lea", "rdi, [rsp + 0x2c0]"),
    (0x59EC2A8, "call", "0x56185e0"),
    (0x59ED077, "mov", "rax, qword ptr [rsp + 0x2d8]"),
    (0x59ED084, "mov", "rdi, qword ptr [rsp + 0x2e0]"),
    (0x59ED08C, "imul", "rsi, rax, 0x38"),
    (0x59ED0F8, "mov", "r14, qword ptr [rsp + 0x328]"),
    (0x59ED100, "mov", "r12, qword ptr [rsp + 0x330]"),
    (0x59ED116, "lea", "r15, [rdi + 0x68]"),
    (0x59ED127, "mov", "rax, qword ptr [rsp + 0x320]"),
    (0x59ED134, "imul", "rsi, rax, 0x68"),
    (0x59ECC4D, "mov", "r13, qword ptr [rsp + 0xc0]"),
    (0x59ECC63, "lea", "r12, [r13 + 8]"),
    (0x59ECC67, "lea", "rbp, [rsp + 0x48]"),
    (0x59ECD28, "mov", "rcx, qword ptr [r12 + 0x70]"),
    (0x59ECD2D, "mov", "qword ptr [rbp + 0x70], rcx"),
    (0x59ECD72, "movups", "xmmword ptr [rbp], xmm0"),
    (0x59ECD76, "mov", "rcx, r13"),
    (0x59ECD79, "movabs", "r13, 0x8000000000000000"),
    (0x59ECD83, "mov", "qword ptr [rcx], r13"),
    (0x5618630, "call", "0x5a04e40"),
    (0x54439AD, "call", "0x56185e0"),
    (0x4FC48AA, "mov", "rax, qword ptr [r14 + 0xb00]"),
    (0x4FC48BD, "mov", "r15, qword ptr [rax + 0x28]"),
    (0x4FC48D2, "mov", "ecx, dword ptr [rax + 0x68]"),
    (0x4FC48D9, "mov", "rax, qword ptr [rax + 0x60]"),
    (0x5A052E5, "mov", "rsi, qword ptr [rsp + 0xe8]"),
    (0x5A052ED, "call", "0x5486610"),
    (0x548661C, "mov", "r14, rsi"),
    (0x5486659, "mov", "qword ptr [rsp + 0x38], r14"),
    (0x5486663, "lea", "r15, [rsp + 0x20]"),
    (0x548666B, "call", "0x564b5f0"),
    (0x54866AC, "mov", "qword ptr [rsp + 0x60], r14"),
    (0x54866B6, "lea", "rsi, [rsp + 0x40]"),
    (0x54866BE, "call", "0x5961480"),
    (0x54897FB, "mov", "r12, qword ptr [rsi]"),
    (CHAIN_EDGE, "call", "0x5605ee0"),
]


class CheckFailed(ValueError):
    def __init__(self, check, msg):
        super().__init__(f"[{check}] {msg}")
        self.check = check


def require(cond, check, msg):
    if not cond:
        raise CheckFailed(check, msg)


def h(v):
    return f"{v:#x}"


def norm(name):
    return L.REG64.get(name, name)


# ------------------------------------------------------------------------------------------------ control-flow graph
class CFG:
    """Instruction-level CFG of one FDE: fall-through, direct jumps and branches, and call -> landing-pad edges from
    the LSDA call-site table. Calls fall through unless the target is a known non-returning function (panic,
    allocation failure, _Unwind_Resume). ret, ud2, hlt and jumps that leave the FDE end a path."""

    def __init__(self, img, fn):
        f = img.func(fn)
        require(img.decoded_to_end(fn), "cfg", f"linear decode stops early in {fn:#x}")
        ins = img.insns(fn)
        self.fn, self.img = fn, img
        self.ins = {i.address: i for i in ins}
        order = [i.address for i in ins]
        rows = img.lsda_rows(f) or []
        self.succ = {a: [] for a in order}
        self.exits = set()
        for k, i in enumerate(ins):
            a, m = i.address, i.mnemonic
            nxt = order[k + 1] if k + 1 < len(order) else None
            if m in ("ret", "ud2", "hlt", "int3"):
                self.exits.add(a)
                continue
            if m == "jmp":
                t = img.control_target(i)
                require(t[0] != "reg", "cfg", f"indirect jmp at {a:#x}")
                if t[0] == "direct" and f["start"] <= t[1] < f["end"]:
                    require(t[1] in self.ins, "cfg", f"jmp into an instruction at {a:#x}")
                    self.succ[a].append(t[1])
                else:
                    self.exits.add(a)
                continue
            if m.startswith("j") or m.startswith("loop"):
                t = img.control_target(i)
                require(t[0] == "direct" and t[1] in self.ins, "cfg", f"branch at {a:#x} leaves the FDE")
                self.succ[a].append(t[1])
            noreturn = m == "call" and img.control_target(i)[:2] in {("direct", t) for t in NORETURN}
            if nxt is not None and not noreturn:
                self.succ[a].append(nxt)
            if m == "call":
                for st, en, lp, _, _ in rows:
                    if lp and st <= a + i.size - 1 < en:
                        require(lp in self.ins, "cfg", f"landing pad {lp:#x} is not an instruction")
                        self.succ[a].append(lp)
        self.pred = {a: [] for a in order}
        for a, ss in self.succ.items():
            for s in ss:
                self.pred[s].append(a)

    def reach(self, start, avoid=frozenset()):
        if start in avoid:
            return set()
        seen, todo = {start}, deque([start])
        while todo:
            for s in self.succ[todo.popleft()]:
                if s not in seen and s not in avoid:
                    seen.add(s)
                    todo.append(s)
        return seen

    def coreach(self, end):
        seen, todo = {end}, deque([end])
        while todo:
            for p in self.pred[todo.popleft()]:
                if p not in seen:
                    seen.add(p)
                    todo.append(p)
        return seen

    def dominates(self, a, b):
        return b in self.reach(self.fn) and b not in self.reach(self.fn, {a})

    def on_cycle(self, a):
        return any(a in self.reach(s) for s in self.succ[a])

    def between(self, a, b):
        """Instructions on some path from a to b (both excluded)."""
        return (self.reach(a) & self.coreach(b)) - {a, b}

    def call_target(self, a):
        i = self.ins.get(a)
        if i is None or i.mnemonic != "call":
            return None
        t = self.img.control_target(i)
        return t[1] if t[0] == "direct" else None


def writes(i):
    out = {norm(i.reg_name(r)) for r in i.regs_access()[1]}
    if i.mnemonic == "call":
        out |= set(CALLER_SAVED)
    return out - {"rflags", "rip"}


def reaching_defs(cfg, reg, at):
    """Instructions whose write of `reg` reaches `at` ('entry' if some path from the FDE entry has none)."""
    found, seen, todo = set(), set(), deque(cfg.pred[at])
    if at == cfg.fn:
        found.add("entry")
    while todo:
        p = todo.popleft()
        if p in seen:
            continue
        seen.add(p)
        if reg in writes(cfg.ins[p]):
            found.add(p)
            continue
        if p == cfg.fn:
            found.add("entry")
        todo.extend(cfg.pred[p])
    return found


# ------------------------------------------------------------------------------------------------ register flow
def is_store(i):
    ops = i.operands
    return bool(ops) and ops[0].type == X86_OP_MEM and i.mnemonic not in NONWRITING


class Flow:
    """Forward abstract interpretation over the CFG. A register or a spilled stack word holds (kind, offset): ENG =
    engine (runner+0x6b0), REC = the record that [engine+0x450] points to, ENV = the serial wrapper's argument, OUT /
    DOUT = output buffers, SP = the entry stack pointer. Loading [ENG+0x450] gives REC+0 and loading [ENV+0x50] gives
    ENG+0. Unknown values are dropped. Stack words survive calls (their addresses are not checked to escape)."""

    def __init__(self, cfg, entry):
        self.cfg = cfg
        init = ({"rsp": ("SP", 0), **entry}, {})
        self.state = {cfg.fn: init}
        todo = deque([cfg.fn])
        while todo:
            a = todo.popleft()
            out = self.step(cfg.ins[a], self.state[a])
            for s in cfg.succ[a]:
                old = self.state.get(s)
                new = out if old is None else self.join(old, out)
                if new != old:
                    self.state[s] = new
                    todo.append(s)

    @staticmethod
    def join(a, b):
        return ({k: v for k, v in a[0].items() if b[0].get(k) == v}, {k: v for k, v in a[1].items() if b[1].get(k) == v})

    @staticmethod
    def addr(regs, i, op):
        m = op.mem
        if m.base in (0, X86_REG_RIP) or m.index != 0:
            return None
        v = regs.get(norm(i.reg_name(m.base)))
        return None if v is None else (v[0], v[1] + m.disp)

    @staticmethod
    def load(stack, a):
        if a is None:
            return None
        if a[0] == "SP":
            return stack.get(a[1])
        if a == ("ENG", SLOT):
            return ("REC", 0)
        if a == ("ENV", 0x50):
            return ("ENG", 0)
        return None

    def step(self, i, st):
        regs, stack = dict(st[0]), dict(st[1])
        m, ops = i.mnemonic, i.operands
        if is_store(i):
            a = self.addr(regs, i, ops[0])
            if a is not None and a[0] == "SP":
                if m == "mov" and ops[1].type == X86_OP_REG and ops[0].size == 8:
                    v = regs.get(norm(i.reg_name(ops[1].reg)))
                    for k in [k for k in stack if a[1] - 8 < k < a[1] + 8]:
                        del stack[k]
                    if v is not None:
                        stack[a[1]] = v
                else:
                    for k in [k for k in stack if a[1] - 8 < k < a[1] + max(ops[0].size, 1)]:
                        del stack[k]
        if m == "push":
            sp = regs.get("rsp")
            src = ops[0]
            val = regs.get(norm(i.reg_name(src.reg))) if src.type == X86_OP_REG else None
            if sp is not None:
                stack.pop(sp[1] - 8, None)
                if val is not None:
                    stack[sp[1] - 8] = val
                regs["rsp"] = (sp[0], sp[1] - 8)
            return regs, stack
        if m == "pop" and ops[0].type == X86_OP_REG:
            sp = regs.get("rsp")
            dst = norm(i.reg_name(ops[0].reg))
            val = stack.get(sp[1]) if sp is not None else None
            regs.pop(dst, None)
            if val is not None:
                regs[dst] = val
            if sp is not None:
                regs["rsp"] = (sp[0], sp[1] + 8)
            return regs, stack
        new, dst = None, None
        if len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].size == 8:
            dst = norm(i.reg_name(ops[0].reg))
            if m == "mov" and ops[1].type == X86_OP_REG and ops[1].size == 8:
                new = regs.get(norm(i.reg_name(ops[1].reg)))
            elif m == "mov" and ops[1].type == X86_OP_MEM:
                new = self.load(stack, self.addr(regs, i, ops[1]))
            elif m == "lea":
                new = self.addr(regs, i, ops[1])
            elif m in ("add", "sub") and ops[1].type == X86_OP_IMM:
                v = regs.get(dst)
                d = ops[1].imm if m == "add" else -ops[1].imm
                new = None if v is None else (v[0], v[1] + d)
        for r in writes(i):
            if r == "rsp" and m == "call":
                continue
            regs.pop(r, None)
        if new is not None:
            regs[dst] = new
        return regs, stack

    def sp_at(self, a):
        v = self.state[a][0].get("rsp")
        require(v is not None and v[0] == "SP", "register_flow", f"rsp unknown at {a:#x}")
        return v[1]

    def census(self):
        """Stores whose base resolves to a tracked object, and calls that receive one in an argument register."""
        stores, calls, unknown = [], [], 0
        for a, (regs, _) in sorted(self.state.items()):
            i = self.cfg.ins[a]
            if is_store(i):
                op = i.operands[0]
                b = op.mem.base
                if b == X86_REG_RIP:
                    continue
                if b and norm(i.reg_name(b)) == "rsp":
                    continue
                v = regs.get(norm(i.reg_name(b))) if b else None
                if v is None:
                    unknown += 1
                    continue
                if v[0] == "SP":
                    continue
                field = v[1] + op.mem.disp if op.mem.index == 0 else None
                stores.append((a, v[0], field, op.size))
            elif i.mnemonic == "call":
                held = {r: regs[r] for r in ARGS if r in regs and regs[r][0] in TRACKED}
                if held:
                    t = self.cfg.img.control_target(i)
                    calls.append((a, t[1] if t[0] == "direct" else t[0], held))
        return stores, calls, unknown


def record_hits(stores):
    return [(a, f) for a, k, f, _ in stores if k == "REC" or (k == "ENG" and (f is None or SLOT <= f < SLOT + 8))]


def fmt_call(a, t, held):
    return [h(a), t if isinstance(t, str) else h(t), {r: f"{v[0]}+{v[1]:#x}" for r, v in sorted(held.items())}]


def fmt_stores(stores):
    return sorted({f"{k}+{h(f)}" if f is not None else f"{k}+indexed" for _, k, f, _ in stores})


# ------------------------------------------------------------------------------------------------ helpers
def ins_at(img, va):
    f = img.fde_at(va)
    require(f is not None and f["start"] in img.by_start, "witness", f"no FDE covers {va:#x}")
    for i in img.insns(f["start"]):
        if i.address == va:
            return i
    raise CheckFailed("witness", f"{va:#x} is not an instruction boundary")


def mem_disp(img, va, k, check):
    i = ins_at(img, va)
    require(len(i.operands) > k and i.operands[k].type == X86_OP_MEM, check, f"{va:#x} operand {k} is not memory")
    return i.operands[k].mem.disp


def imm(img, va, check):
    i = ins_at(img, va)
    require(i.operands and i.operands[-1].type == X86_OP_IMM, check, f"{va:#x} has no immediate")
    return i.operands[-1].imm


def witness(img):
    for va, mn, ops in WITNESS:
        i = ins_at(img, va)
        require((i.mnemonic, i.op_str) == (mn, ops), "witness", f"{va:#x}: {i.mnemonic} {i.op_str} != {mn} {ops}")
    return len(WITNESS)


# ------------------------------------------------------------------------------------------------ section 2
def output_words(img, cfgs, flows):
    """Apply's output words +0x18..+0x30 and +0x60..+0x78 are Vec-shaped copies of two local values."""
    c = "output_words"
    apply, fa = cfgs[APPLY], flows[APPLY]
    for store in (0x5A06028, 0x5A06034, 0x5A06064, 0x5A06070):
        require(reaching_defs(apply, "rax", store) == {0x5A06001}, "output_pointer_defs", f"rax defs at {store:#x}")
        require(fa.state[store][0].get("rax") == ("OUT", 0), "output_pointer_flow", f"rax at {store:#x} is not out")

    def key(fl, va, k):
        return fl.sp_at(va) + mem_disp(img, va, k, c)

    # Value A: the 24 bytes 0x5b785d0 builds at [rsp+0x260] (its rdi), copied to out+0x18..+0x30.
    a_base = fa.sp_at(0x5A05581) + mem_disp(img, 0x5A05581, 1, c)
    require(key(fa, 0x5A0602C, 1) == a_base and key(fa, 0x5A06020, 1) == a_base + 0x10, c, "value A copy sources")
    require(mem_disp(img, 0x5A06034, 0, c) == 0x18 and mem_disp(img, 0x5A06028, 0, c) == 0x28, c, "value A copy targets")
    vec = cfgs[VEC_38]
    empty = {}
    for st in (0x5B786CB, 0x5B786D2, 0x5B786DF):
        require(reaching_defs(vec, "r15", st) == {0x5B785E4}, c, f"r15 at {st:#x}")
        empty[mem_disp(img, st, 0, c)] = imm(img, st, c)
    require(empty == {0: 0, 8: 8, 0x10: 0}, c, f"empty form {empty}")
    # Value B: bytes +0x30..+0x48 of the dispatch result [rsp+0x160], copied to out+0x60..+0x78; apply walks its
    # +0x38 pointer over +0x40 elements with a 0x68-byte stride (loop unrolled four times).
    d_base = fa.sp_at(0x5A055A0) + mem_disp(img, 0x5A055A0, 1, c)
    b_cap, b_len = key(fa, 0x5A06050, 1) - d_base, key(fa, 0x5A06068, 1) - d_base
    ptr, ln = key(fa, 0x5A057B4, 1) - d_base, key(fa, 0x5A057A7, 1) - d_base
    stride = mem_disp(img, 0x5A058D7, 1, c)
    unrolled = [mem_disp(img, v, 1, c) for v in (0x5A058D0, 0x5A058D7, 0x5A058E0, 0x5A058EC)] + [imm(img, 0x5A058FC, c)]
    require((b_cap, ptr, ln) == (b_cap, b_cap + 8, b_cap + 0x10) and b_len == ln, c, "value B layout")
    require(unrolled == [0, stride, 2 * stride, 3 * stride, 4 * stride], c, f"loop offsets {unrolled}")
    require(mem_disp(img, 0x5A06064, 0, c) == 0x60 and mem_disp(img, 0x5A06070, 0, c) == 0x70, c, "value B targets")
    require(reaching_defs(apply, "rdi", 0x5A058D0) <= {0x5A058C9, 0x5A058FC}, c, "loop pointer")
    # Serial wrapper: out = [rsp+0x2c0]. It frees out+0x18's buffer as cap*0x38 and walks/frees out+0x60's as 0x68.
    fs = flows[SERIAL]
    o = fs.sp_at(0x59EC29B) + mem_disp(img, 0x59EC29B, 1, c)
    drop = {"a_cap": key(fs, 0x59ED077, 1) - o, "a_ptr": key(fs, 0x59ED084, 1) - o, "a_elem": imm(img, 0x59ED08C, c),
            "b_cap": key(fs, 0x59ED127, 1) - o, "b_ptr": key(fs, 0x59ED0F8, 1) - o, "b_len": key(fs, 0x59ED100, 1) - o,
            "b_elem": imm(img, 0x59ED134, c), "b_step": mem_disp(img, 0x59ED116, 1, c)}
    require(drop["a_cap"] == 0x18 and drop["a_ptr"] == 0x20, c, f"serial drop of out+0x18 {drop}")
    require((drop["b_cap"], drop["b_ptr"], drop["b_len"]) == (0x60, 0x68, 0x70), c, f"serial drop of out+0x60 {drop}")
    require(drop["b_elem"] == drop["b_step"] == stride, c, f"element sizes {drop}")
    # Layout-A: both +0x60 stores are 16-byte copies of [rsp+0x108] through rbx = its first argument.
    la = cfgs[LAYOUT_A]
    for st in (0x5A083EE, 0x5A08506):
        require(reaching_defs(la, "rbx", st) == {0x5A07ED4}, c, f"rbx at {st:#x}")
    return {
        "out+0x18..0x30": {"source": "24-byte value 0x5b785d0 builds at its rdi = [rsp+0x260]",
                           "empty_form": [empty[0], empty[8], empty[0x10]],
                           "serial_drop": f"cap out+{drop['a_cap']:#x} x {drop['a_elem']:#x}, ptr out+{drop['a_ptr']:#x}",
                           "out+0x28": "third word (len)"},
        "out+0x60..0x78": {"source": f"dispatch result [rsp+0x160] +{b_cap:#x}..+{b_cap + 0x18:#x}",
                           "apply_loop": f"ptr +{ptr:#x}, len +{ln:#x}, stride {stride:#x}",
                           "serial_drop": f"cap out+{drop['b_cap']:#x} x {drop['b_elem']:#x}, ptr out+{drop['b_ptr']:#x},"
                                          f" len out+{drop['b_len']:#x}"},
        "layout_a_out+0x60": "16-byte copy of [rsp+0x108] at 0x5a083ee and 0x5a08506 (rbx = first argument)",
    }


# ------------------------------------------------------------------------------------------------ section 3
def serial_staging(img, cfgs, flows):
    c = "serial_staging_defs"
    ser, fs = cfgs[SERIAL], flows[SERIAL]
    defs = {reg: reaching_defs(ser, reg, va) for reg, va in
            (("rbp", 0x59ECD2D), ("r12", 0x59ECD28), ("r13", 0x59ECC63), ("rcx", 0x59ECD83))}
    want = {"rbp": {0x59ECC67}, "r12": {0x59ECC63}, "r13": {0x59ECC4D}, "rcx": {0x59ECD76}}
    require(defs == want, c, f"reaching definitions {({k: sorted(map(str, v)) for k, v in defs.items()})}")
    c = "serial_staging_base"  # every store base in the block, rbp at 0x59ecd2d included, resolves to the stack
    stores = [a for a in sorted(ser.ins) if 0x59ECD28 <= a <= 0x59ECD72 and is_store(ser.ins[a])]
    bases = {(fs.state[a][0].get(norm(ser.ins[a].reg_name(ser.ins[a].operands[0].mem.base))) or ("?",))[0]
             for a in stores}
    require(bases == {"SP"}, c, f"copy block bases {bases}")
    dst = fs.state[0x59ECD2D][0].get("rbp", ("?", 0))  # the store at 0x59ecd2d is in the block, so this is SP
    span = sorted(ser.ins[a].operands[0].mem.disp for a in stores)
    return {"rbp_reaching_definitions_at_0x59ecd2d": [h(a) for a in sorted(defs["rbp"])],
            "copy_destination": f"stack, entry rsp {dst[1]:#x} (rsp+0x48), bytes +{span[0]:#x}..+{span[-1] + 8:#x}",
            "copy_source": "r12 = [rsp+0xc0]+8, [rsp+0xc0] = [env+0x30] (0x59ec24f, 0x59ec253, 0x59ecc4d, 0x59ecc63)",
            "after_copy": "0x59ecd83 stores 0x8000000000000000 through rcx = the old r13 = [env+0x30]"}


# ------------------------------------------------------------------------------------------------ section 1
def begin_before_dispatch(img, cfgs, flows):
    apply, begin = cfgs[APPLY], cfgs[BEGIN]
    fa, fb, fd = flows[APPLY], flows[BEGIN], flows[DISPATCH]
    # Both calls receive &engine.record_slot in rsi; the dispatch loads the record from it.
    for call in (BEGIN_CALL, DISPATCH_CALL):
        v = fa.state.get(call, ({}, {}))[0].get("rsi")
        require(v == ("ENG", SLOT), "record_slot_args", f"rsi at {call:#x} is {v}")
    v = fd.state.get(CHAIN_EDGE, ({}, {}))[0].get("r12")
    require(v == ("REC", 0), "record_slot_args", f"r12 at the dispatch chain edge is {v}")
    # The begin call runs on every path from apply's entry to the dispatch, and at most once per apply call.
    c = "begin_dominates_dispatch"
    require(apply.call_target(BEGIN_CALL) == BEGIN and apply.call_target(DISPATCH_CALL) == DISPATCH, c,
            "begin or dispatch call missing")
    require(apply.dominates(BEGIN_CALL, DISPATCH_CALL), c, "a path reaches the dispatch without the begin call")
    require(not apply.on_cycle(BEGIN_CALL), c, "the begin call is on a cycle")
    # Begin's record writes, resolved through the register flow (r13 = [rsi], r12 = r13 + 0x60).
    b_stores, b_calls, b_unknown = fb.census()
    rec = sorted((a, f, sz) for a, k, f, sz in b_stores if k == "REC")
    fields = [(a, f, sz) for a, f, sz in rec if f is not None and 0x28 <= f < 0x78]
    want = [(0x54838B7, 0x74, 4), (0x54838BF, 0x6C, 8), (0x54838C6, 0x60, 8), (0x54838CE, 0x68, 4),
            (HEIGHT_STORE, 0x28, 8), (0x54838F1, 0x30, 8)]
    require(fields == want, "begin_record_stores", f"begin record stores {[(h(a), h(f), s) for a, f, s in fields]}")
    # The height store lies on every path from begin's entry to each return, once, with no call before it.
    c = "begin_height_every_return"
    rets = {a for a in begin.exits if begin.ins[a].mnemonic == "ret"}
    require(rets and not begin.reach(BEGIN, {HEIGHT_STORE}) & rets, c, "a return is reachable without the height store")
    require(not begin.on_cycle(HEIGHT_STORE), c, "the height store is on a cycle")
    before = begin.between(BEGIN, HEIGHT_STORE) | {BEGIN}
    require(not [a for a in before if begin.ins[a].mnemonic == "call"], c, "a call runs before the height store")
    # Apply (every reachable instruction, landing pads included) stores nothing into the record or its slot.
    a_stores, a_calls, a_unknown = fa.census()
    hits = record_hits(a_stores)
    require(not hits, "apply_record_stores", f"apply stores into the record or slot {[(h(a), f) for a, f in hits]}")
    pre = apply.coreach(DISPATCH_CALL) - {DISPATCH_CALL}
    frontier = [fmt_call(a, t, held) for a, t, held in a_calls if a in pre]
    # 0x5486610 (call 0x5a052ed) also gets the slot before the dispatch. It stores nothing through it, but passes it on
    # inside two stack structures: [rsp+0x20] (+0x18 = slot) to 0x564b5f0 and [rsp+0x40] (+0x20 = slot) to 0x5961480.
    c = "slot_callee_0x5486610"
    cfg = CFG(img, SLOT_CALLEE)
    fl = Flow(cfg, {"rsi": ("ENG", SLOT)})
    s_stores, _, s_unknown = fl.census()
    require(not s_stores and not s_unknown, c, f"0x5486610 stores {s_stores} unresolved {s_unknown}")
    passed = {}
    for call, reg, struct_off, slot_off in ((0x548666B, "rdx", 0x20, 0x18), (0x54866BE, "rsi", 0x40, 0x20)):
        regs, stack = fl.state[call]
        sp = fl.sp_at(call)
        require(regs.get(reg) == ("SP", sp + struct_off) and stack.get(sp + struct_off + slot_off) == ("ENG", SLOT), c,
                f"slot not passed in the structure at {call:#x}")
        passed[h(call)] = [h(cfg.call_target(call)), f"{reg} = rsp+{struct_off:#x}, +{slot_off:#x} = ENG+0x450"]
    # The dispatch body writes other record words in place, but not height, the time words or the slot.
    d_stores, d_calls, d_unknown = fd.census()
    hits = [(a, f) for a, k, f, sz in d_stores if (k == "REC" and (f is None or any(f < hi and lo < f + sz for lo, hi in
            HEIGHT_TIME))) or (k == "ENG" and (f is None or SLOT <= f < SLOT + 8))]
    require(not hits, "dispatch_record_stores", f"dispatch stores height/time/slot {[(h(a), f) for a, f in hits]}")
    d_rec = sorted({(f, sz) for a, k, f, sz in d_stores if k == "REC"})
    # The dispatch call's LSDA row in apply is a cleanup row: apply does not catch a panic from the dispatch.
    row = img.row_class(img.func(APPLY), DISPATCH_CALL + 5)
    require(row[0] in ("cleanup", "none"), "dispatch_row_not_catch", f"dispatch call row {row[0]}")
    # No function on the apply path stores through a +0x450 or +0xb00 displacement from a non-stack base.
    slot_disp = []
    for fn in (WRITE, SERIAL, RAYON, BRIDGE, APPLY, BEGIN, DISPATCH):
        for i in img.insns(fn):
            if is_store(i):
                op = i.operands[0]
                if op.mem.base not in (0, X86_REG_RIP) and norm(i.reg_name(op.mem.base)) != "rsp" \
                        and op.mem.disp in (SLOT, 0xB00):
                    slot_disp.append([h(fn), h(i.address)])
    require(not slot_disp, "slot_never_stored", f"slot stores {slot_disp}")
    return {
        "record_slot_in_rsi": [h(BEGIN_CALL), h(DISPATCH_CALL)],
        "begin_call_dominates_dispatch": True,
        "begin_record_stores_0x28_0x78": [[h(a), h(f), sz] for a, f, sz in fields],
        "begin_other_record_fields": sorted({h(f) for a, f, sz in rec if f is not None and not 0x28 <= f < 0x78}),
        "begin_calls_with_tracked_args": [fmt_call(*c) for c in b_calls],
        "begin_unresolved_base_stores": b_unknown,
        "apply_tracked_stores": fmt_stores(a_stores),
        "apply_unresolved_base_stores": a_unknown,
        "apply_calls_before_dispatch_with_tracked_args": frontier,
        "slot_callee_0x5486610_passes_slot_in_struct": passed,
        "dispatch_record_words_written": [[h(f), sz] for f, sz in d_rec],
        "dispatch_record_store_sites": sorted(h(a) for a, k, f, sz in d_stores if k == "REC"),
        "dispatch_tracked_stores": fmt_stores(d_stores),
        "dispatch_unresolved_base_stores": d_unknown,
        "dispatch_row": [row[0], h(row[1])],
        "slot_displacement_stores": slot_disp,
    }


# ------------------------------------------------------------------------------------------------ interpreter
HEAP = x.HEAP_BASE
REC_VA, SLOT_VA, TIME_VA, OUT_VA = HEAP + 0x10000, HEAP + 0x100, HEAP + 0x200, HEAP + 0x1000
REC_SIZE = 0x4000
TIME_CASES = [  # (name, height, old (i32 date, u32 secs, u32 frac), new)
    ("later_secs", 41, (0xFD0020, 3600, 500), (0xFD0020, 3601, 0)),
    ("later_frac", 41, (0xFD0020, 3600, 500), (0xFD0020, 3600, 501)),
    ("later_date", 41, (0xFD0020, 3600, 500), (0xFD0030, 0, 0)),
    ("equal", 41, (0xFD0020, 3600, 500), (0xFD0020, 3600, 500)),
    ("earlier_secs", 41, (0xFD0020, 3600, 500), (0xFD0020, 3599, 999)),
    ("earlier_frac", 41, (0xFD0020, 3600, 500), (0xFD0020, 3600, 499)),
    ("date_signed_new_negative", 41, (0x10, 0, 0), (-0x10, 5, 5)),
    ("date_signed_old_negative", 41, (-0x10, 5, 5), (0x10, 0, 0)),
    ("secs_unsigned", 41, (0xFD0020, 0x7FFFFFFF, 0), (0xFD0020, 0x80000000, 0)),
    ("frac_unsigned", 41, (0xFD0020, 7, 0x7FFFFFFF), (0xFD0020, 7, 0x80000000)),
    ("height_max_minus_1", 2**64 - 2, (0xFD0020, 3600, 500), (0xFD0020, 3601, 0)),
    ("height_saturates", 2**64 - 1, (0xFD0020, 3600, 500), (0xFD0020, 3601, 0)),
]


def pack_time(t):
    return struct.pack("<iII", *t)


def emulate_begin(ximg, height, old, new, patches=None, rnd=7):
    """Interpret begin from its entry to 0x5483903 (no call on that range); return the record after it."""
    m = x.Machine(ximg, patches)
    m.memory.reset()
    rec = bytearray(b"\x5a" * REC_SIZE)
    rec[0x28:0x30] = height.to_bytes(8, "little")
    rec[0x60:0x6C] = pack_time(old)
    m.memory.put_bytes(REC_VA, bytes(rec))
    m.memory.write(SLOT_VA, 8, REC_VA)
    m.memory.put_bytes(TIME_VA, pack_time(new))
    m.regs = [x.POISON] * 16
    for r in x.CALLEE_SAVED:
        m.regs[r] = 0x1111111111111100 + r
    m.regs[x.RSP] = x.STACK_TOP - 0x100
    m.push(x.RETURN_SENTINEL)
    m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX], m.regs[x.R8] = OUT_VA, SLOT_VA, TIME_VA, rnd, 0
    pc, steps = BEGIN, 0
    while pc != BEGIN_STOP:
        row = x.decode(m.read_code, pc)
        require(row.op != "call", "begin_emulation", f"call at {pc:#x} before {BEGIN_STOP:#x}")
        pc = m.step(row)
        steps += 1
        require(steps < 400, "begin_emulation", "begin does not reach 0x5483903")
    return rec, m.memory.bytes_at(REC_VA, REC_SIZE)


def begin_vectors(ximg, patches=None):
    c = "begin_emulation"
    rows = {}
    for name, height, old, new in TIME_CASES:
        before, after = emulate_begin(ximg, height, old, new, patches)
        later = tuple(new) > tuple(old)
        got = {"height": int.from_bytes(after[0x28:0x30], "little"), "time": list(struct.unpack("<iII", after[0x60:0x6C])),
               "saved": after[0x6C:0x78] if after[0x6C:0x78] != before[0x6C:0x78] else None}
        want = {"height": min(height + 1, 2**64 - 1), "time": list(new if later else old),
                "saved": pack_time(old) if later else None}
        require(got == want, c, f"{name}: {got} != {want}")
        words = sorted({o & ~7 for o in range(REC_SIZE) if after[o] != before[o]})
        rows[name] = {"height_after": str(got["height"]), "time_after": got["time"], "time_moved": later,
                      "changed_words": [h(o) for o in words]}
    return rows


# ------------------------------------------------------------------------------------------------ analysis
def analyse(img, ximg, patches=None):
    cfgs = {fn: CFG(img, fn) for fn in (APPLY, BEGIN, DISPATCH, LAYOUT_A, VEC_38, SERIAL)}
    flows = {APPLY: Flow(cfgs[APPLY], {"rsi": ("ENG", 0), "rdi": ("OUT", 0)}),
             BEGIN: Flow(cfgs[BEGIN], {"rsi": ("ENG", SLOT)}),
             DISPATCH: Flow(cfgs[DISPATCH], {"rsi": ("ENG", SLOT), "rdi": ("DOUT", 0)}),
             SERIAL: Flow(cfgs[SERIAL], {"rcx": ("ENV", 0)})}
    res = {"target_sha256": L.PIN}
    res["begin_before_dispatch"] = begin_before_dispatch(img, cfgs, flows)
    res["begin_vectors"] = begin_vectors(ximg, patches)
    res["output_words"] = output_words(img, cfgs, flows)
    res["serial_staging"] = serial_staging(img, cfgs, flows)
    res["witness_instructions"] = witness(img)
    return res


def uleb(b, p):
    r = s = 0
    while True:
        v = b[p]
        p += 1
        r |= (v & 0x7F) << s
        s += 7
        if not v & 0x80:
            return r, p


def lsda_catch_edits(img):
    """Edits that point the dispatch call's call-site row at action 1 and make action 1's filter +1 (a catch)."""
    f = img.func(APPLY)
    o = img.off(f["lsda"])
    b = img.data
    require(b[o] == 0xFF and b[o + 1] == 0x9B, "controls", "LSDA header")
    _, p = uleb(b, o + 2)
    require(b[p] == 0x01, "controls", "call-site encoding")
    n, p = uleb(b, p + 1)
    end = p + n
    while p < end:
        st, p = uleb(b, p)
        ln, p = uleb(b, p)
        _, p = uleb(b, p)
        ac_at = p
        ac, p = uleb(b, p)
        if f["start"] + st <= DISPATCH_CALL + 4 < f["start"] + st + ln:
            require(ac == 0 and b[end] == 0x7F, "controls", "dispatch row action / action 1 filter")
            return [(f["lsda"] + (ac_at - o), b"\x01"), (f["lsda"] + (end - o), b"\x01")]
    raise CheckFailed("controls", "dispatch row not found")


CONTROLS = {  # name -> (edits, check that must reject it)
    "branch_over_begin_call_at_0x5a04fca": ([(0x5A04FCA, bytes([0x74, 0x5A04FEE - 0x5A04FCC, 0x90, 0x90]))],
                                            "begin_dominates_dispatch"),
    "nop_begin_call_0x5a04fe9": ([(BEGIN_CALL, b"\x90" * 5)], "begin_dominates_dispatch"),
    "nop_height_store_0x54838e5": ([(HEIGHT_STORE, b"\x90" * 4)], "begin_record_stores"),
    "nop_time_store_0x54838c6": ([(0x54838C6, b"\x90" * 4)], "begin_record_stores"),
    "branch_around_height_store_0x54838d3": ([(0x54838D3, bytes([0x74, 0x54838E9 - 0x54838D5, 0x90, 0x90]))],
                                             "begin_height_every_return"),
    "height_wraps_instead_of_saturating_0x54838e1": ([(0x54838E1, b"\x48\x89\xf2\x90")], "begin_emulation"),
    "aliased_record_store_in_apply_0x5a04ed7": ([(0x5A04ED8, b"\x89")], "apply_record_stores"),
    "record_store_in_dispatch_callee_0x54897fe": ([(0x54897FE, b"\x4d\x89\x64\x24\x28\x90\x90\x90")],
                                                  "dispatch_record_stores"),
    "dispatch_gets_slot_not_record_0x54897fb": ([(0x54897FB, b"\x49\x89\xf4")], "record_slot_args"),
    "catch_row_for_dispatch_call": (None, "dispatch_row_not_catch"),
    "slot_store_in_serial_wrapper_0x59ec2b4": ([(0x59EC2B5, b"\x89")], "slot_never_stored"),
    "output_pointer_overwritten_0x5a06009": ([(0x5A0600B, b"\x84")], "output_pointer_defs"),
    "second_output_pointer_load_0x5a06009": ([(0x5A06009, bytes.fromhex("488b8424b0010000"))], "output_pointer_defs"),
    "output_pointer_from_other_slot_0x5a06001": ([(0x5A06005, b"\xb8")], "output_pointer_flow"),
    "nop_staging_base_0x59ecc67": ([(0x59ECC67, b"\x90" * 5)], "serial_staging_defs"),
    "rbp_redefined_in_staging_loop_0x59ecd1e": ([(0x59ECD1E, b"\x48\x89\xc5\x90")], "serial_staging_defs"),
    "second_stack_rbp_def_at_loop_head_0x59ecc90": ([(0x59ECC90, bytes.fromhex("488d6c2448909090"))],
                                                     "serial_staging_defs"),
    "staging_base_from_r13_0x59ecc67": ([(0x59ECC67, bytes.fromhex("498d6d4890"))], "serial_staging_base"),
    "save_thread_height_offset_0x4fc48bd": ([(0x4FC48C0, b"\x20")], "witness"),
    "slot_not_passed_in_struct_0x5486659": ([(0x5486659, b"\x48")], "slot_callee_0x5486610"),
    "slot_store_in_0x5486610_at_0x5486630": ([(0x5486630, b"\x4d\x89\x3e" + b"\x90" * 6)], "slot_callee_0x5486610"),
    "vec_empty_ptr_8_to_0x10_0x5b786d2": ([(0x5B786D6, b"\x10")], "output_words"),
    "serial_drop_element_0x38_to_0x30_0x59ed08c": ([(0x59ED08F, b"\x30")], "witness"),
}
INFRASTRUCTURE = {"cfg", "register_flow", "controls", "records"}


def named_checks():
    """Every check name this file passes to require() or CheckFailed, read from its own syntax tree (a name held in
    the local `c` counts through its string assignments)."""
    tree = ast.parse(Path(__file__).read_text())
    names, via_c = set(), False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) in ("require", "CheckFailed"):
            arg = node.args[1] if node.func.id == "require" else node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                names.add(arg.value)
            elif isinstance(arg, ast.Name) and arg.id == "check":
                continue  # a helper's pass-through parameter (and the raise inside require itself)
            else:
                require(isinstance(arg, ast.Name) and arg.id == "c", "controls", "check name not a literal or `c`")
                via_c = True
        elif isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["c"] \
                and isinstance(node.value, ast.Constant):
            names.add(node.value.value)
    require(via_c, "controls", "no check names through `c`")
    return names


def controls(img, ximg):
    """Each control mutates bytes in memory and must be rejected by the named check it targets."""
    out = {}
    for name, (edits, want) in CONTROLS.items():
        edits = edits if edits is not None else lsda_catch_edits(img)
        d = bytearray(img.data)
        for va, new in edits:
            o = img.off(va)
            d[o:o + len(new)] = new
        m = copy.copy(img)  # same FDE table; only .text / .gcc_except_table bytes change
        m.data = bytes(d)
        patches = {va + k: v for va, new in edits for k, v in enumerate(new)}
        try:
            analyse(m, ximg, patches)
            got = "UNDETECTED"
        except CheckFailed as e:
            got = e.check
        out[name] = {"rejected_by": got, "expected": want}
        L.Image.insns.cache_clear()  # drop the mutated copy's decoded functions
    bad = {k: v for k, v in out.items() if v["rejected_by"] != v["expected"]}
    require(not bad, "controls", f"controls not rejected by their own check: {bad}")
    # Every check must have a control that it alone rejects; a check without one is not shown to be load-bearing.
    checks = named_checks() - INFRASTRUCTURE
    missing = checks - {want for _, want in CONTROLS.values()}
    require(not missing, "controls", f"checks without a control: {sorted(missing)}")
    flip = bytearray(img.data)
    flip[img.off(HEIGHT_STORE)] ^= 1
    try:
        L.Image(bytes(flip))
        got = "UNDETECTED"
    except ValueError:
        got = "sha256"
    require(got == "sha256", "controls", "digest flip accepted")
    out["digest_flip"] = {"rejected_by": got, "expected": "sha256"}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    img = L.Image(ELF.read_bytes())
    ximg = x.Image(img.data)
    res = analyse(img, ximg)
    res["controls"] = controls(img, ximg)
    if a.write:
        RECORDS.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        print(f"wrote {RECORDS.relative_to(ROOT)}")
        return 0
    want = json.loads(RECORDS.read_text())
    require(want == res, "records", "records.json differs from the recomputed result")
    print(f"ok: begin {h(BEGIN)} (call {h(BEGIN_CALL)}) dominates the dispatch call {h(DISPATCH_CALL)} and writes the "
          f"live record's height +0x28 and time +0x60/+0x68 in place; {len(res['begin_vectors'])} interpreted vectors; "
          f"{len(res['controls'])} controls rejected by their own checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
