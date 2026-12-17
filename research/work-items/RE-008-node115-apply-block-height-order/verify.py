#!/usr/bin/env python3
"""RE-008 #3928: what node #115's block apply writes to its output words, and what the serial wrapper stages.

Static only. The ELF is read and authenticated; every fact is re-derived from its bytes, FDE extents, LSDA call-site
rows and decoded instructions. The binary is never executed. `Image` (ELF, FDE, LSDA and relocation views) and `REG64` come from the
landed packet RE-008-node115-link-staking-second-write-exits/verify.py (imported, not copied).

Every check has a name. Each control mutates target bytes in memory and must be rejected.

    python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py            # check vs records.json
    python3 research/work-items/RE-008-node115-apply-block-height-order/verify.py --write    # rewrite records.json
"""

import argparse
import copy
import importlib.util
import json
import sys
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py"
spec = importlib.util.spec_from_file_location("link_staking_exits", SOURCE)
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP  # noqa: E402

RECORDS = HERE / "records.json"
ELF = ROOT / "artifacts/node/115/hl-node"

APPLY = 0x5A04E40      # block apply body, apply(out, engine, block)
DISPATCH = 0x54897E0   # action dispatch (its result buffer is apply's [rsp+0x160])
LAYOUT_A = 0x5A07EC0   # layout-A step, called by apply after the dispatch
VEC_38 = 0x5B785D0     # builds the 24-byte value apply copies to out+0x18
SERIAL = 0x59EC200     # serial apply wrapper (called by the write wrapper 0x4fcac10)

DISPATCH_CALL = 0x5A055B0
SLOT = 0x450            # engine+0x450 = runner+0xb00 holds the record pointer
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
TRACKED = ("ENG", "REC", "ENV", "OUT")
NONWRITING = {"cmp", "test", "bt", "ucomiss", "ucomisd", "comiss", "comisd", "nop", "lea", "call", "jmp", "push",
              "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "ptest"}
NORETURN = {L.UNWIND_RESUME, *L.PANIC, *L.NOUNWIND, *L.ALLOC_FAIL}

# (va, mnemonic, operands) as Capstone prints them. These rows are byte anchors; each semantic claim is a named check.
WITNESS = [
    (0x5A04E57, "mov", "qword ptr [rsp + 0x1b0], rdi"),
    (0x5A05581, "lea", "rdi, [rsp + 0x260]"),
    (0x5A05591, "call", "0x5b785d0"),
    (0x5A055A0, "lea", "rdi, [rsp + 0x160]"),
    (DISPATCH_CALL, "call", "0x54897e0"),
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
    (0x59EC2B4, "mov", "rax, qword ptr [r13 + 0x450]"),
    (0x59EC2BB, "mov", "rbx, qword ptr [rax + 0x28]"),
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
        require(reaching_defs(apply, "rax", store) == {0x5A06001}, c, f"rax at {store:#x}")
        require(fa.state[store][0].get("rax") == ("OUT", 0), c, f"rax at {store:#x} is not the output pointer")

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
    c = "serial_staging"
    ser, fs = cfgs[SERIAL], flows[SERIAL]
    defs = {reg: reaching_defs(ser, reg, va) for reg, va in
            (("rbp", 0x59ECD2D), ("r12", 0x59ECD28), ("r13", 0x59ECC63), ("rcx", 0x59ECD83))}
    want = {"rbp": {0x59ECC67}, "r12": {0x59ECC63}, "r13": {0x59ECC4D}, "rcx": {0x59ECD76}}
    require(defs == want, c, f"reaching definitions {({k: sorted(map(str, v)) for k, v in defs.items()})}")
    dst = fs.state[0x59ECD2D][0].get("rbp")
    require(dst is not None and dst[0] == "SP", c, f"staging base {dst}")
    stores = [a for a in sorted(ser.ins) if 0x59ECD28 <= a <= 0x59ECD72 and is_store(ser.ins[a])]
    bases = {(fs.state[a][0].get(norm(ser.ins[a].reg_name(ser.ins[a].operands[0].mem.base))) or ("?",))[0]
             for a in stores}
    require(bases == {"SP"}, c, f"copy block bases {bases}")
    span = sorted(ser.ins[a].operands[0].mem.disp for a in stores)
    return {"rbp_reaching_definitions_at_0x59ecd2d": [h(a) for a in sorted(defs["rbp"])],
            "copy_destination": f"stack, entry rsp {dst[1]:#x} (rsp+0x48), bytes +{span[0]:#x}..+{span[-1] + 8:#x}",
            "copy_source": "r12 = [rsp+0xc0]+8, [rsp+0xc0] = [env+0x30] (0x59ec24f, 0x59ec253, 0x59ecc4d, 0x59ecc63)",
            "after_copy": "0x59ecd83 stores 0x8000000000000000 through rcx = the old r13 = [env+0x30]"}


# ------------------------------------------------------------------------------------------------ analysis
def analyse(img, ximg=None, patches=None):
    cfgs = {fn: CFG(img, fn) for fn in (APPLY, LAYOUT_A, VEC_38, SERIAL)}
    flows = {APPLY: Flow(cfgs[APPLY], {"rsi": ("ENG", 0), "rdi": ("OUT", 0)}),
             SERIAL: Flow(cfgs[SERIAL], {"rcx": ("ENV", 0)})}
    res = {"target_sha256": L.PIN, "witness_instructions": witness(img)}
    res["output_words"] = output_words(img, cfgs, flows)
    res["serial_staging"] = serial_staging(img, cfgs, flows)
    return res


CONTROLS = {
    "output_pointer_overwritten_0x5a06009": [(0x5A0600B, b"\x84")],
    "vec_empty_ptr_8_to_0x10_0x5b786d2": [(0x5B786D9, b"\x10")],
    "serial_drop_element_0x38_to_0x30_0x59ed08c": [(0x59ED08F, b"\x30")],
    "nop_staging_base_0x59ecc67": [(0x59ECC67, b"\x90" * 5)],
    "rbp_redefined_in_staging_loop_0x59ecd1e": [(0x59ECD1E, b"\x48\x89\xc5\x90")],
}


def controls(img, ximg=None):
    """Each control mutates bytes in memory; the analysis must reject it."""
    out = {}
    for name, edits in CONTROLS.items():
        d = bytearray(img.data)
        for va, new in edits:
            o = img.off(va)
            d[o:o + len(new)] = new
        m = copy.copy(img)  # same FDE table; only .text bytes change
        m.data = bytes(d)
        patches = {va + k: v for va, new in edits for k, v in enumerate(new)}
        try:
            analyse(m, ximg, patches)
            out[name] = "UNDETECTED"
        except CheckFailed as e:
            out[name] = f"rejected: [{e.check}]"
        L.Image.insns.cache_clear()  # drop the mutated copy's decoded functions
    require("UNDETECTED" not in out.values(), "controls", f"control not detected {out}")
    flip = bytearray(img.data)
    flip[img.off(0x5A06028)] ^= 1
    try:
        L.Image(bytes(flip))
        out["digest_flip"] = "UNDETECTED"
    except ValueError:
        out["digest_flip"] = "rejected: sha256"
    require(out["digest_flip"] == "rejected: sha256", "controls", "digest flip accepted")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    img = L.Image(ELF.read_bytes())
    ximg = None
    res = analyse(img, ximg)
    res["controls"] = controls(img, ximg)
    if a.write:
        RECORDS.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        print(f"wrote {RECORDS.relative_to(ROOT)}")
        return 0
    want = json.loads(RECORDS.read_text())
    require(want == res, "records", "records.json differs from the recomputed result")
    print(f"ok: apply's output words +0x18..+0x30 and +0x60..+0x78 are Vec fields; the serial wrapper's 0x59ecd28 "
          f"block writes a stack buffer; {len(res['controls'])} controls rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
