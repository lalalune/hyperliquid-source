#!/usr/bin/env python3
"""RE-005 (#3917) census for ledger-runner-arc-link: reaching definitions that justify two window starts.

1. 0x5a6e1e0: at 0x5a6e9ad, r15 holds the closure pointer (RDI at entry) on every CFG path.
2. 0x4f122c0: on the tracked path, RSI of the call at 0x4f12b02 is the caller's RDX.
Linear capstone decode of each complete FDE body, basic blocks from direct branches, calls fall through and
define the volatile registers, blocks not reachable from the entry (landing pads) define every register as
unknown ("LP"). Needs capstone. Reads the node as bytes; never executes it.
"""
import pathlib
import sys

import capstone
from capstone import x86

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import load_image  # noqa: E402

FAMILY = {name: base for base, names in {
    "rax": "rax eax ax al ah", "rbx": "rbx ebx bx bl bh", "rcx": "rcx ecx cx cl ch", "rdx": "rdx edx dx dl dh",
    "rsi": "rsi esi si sil", "rdi": "rdi edi di dil", "rbp": "rbp ebp bp bpl", "rsp": "rsp esp sp spl",
    **{"r%d" % n: "r%d r%dd r%dw r%db" % (n, n, n, n) for n in range(8, 16)}}.items() for name in names.split()}
VOLATILE = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")


def decode(image, start):
    start, end = image.exact_fde(start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    at = image.offset(start)
    insns = list(md.disasm(bytes(image.blob[at:at + end - start]), start))
    assert insns and insns[-1].address + insns[-1].size == end, "linear decode does not cover the FDE"
    return insns


def writes(insn):
    out = {FAMILY[insn.reg_name(r)] for r in insn.regs_access()[1] if insn.reg_name(r) in FAMILY}
    if insn.group(capstone.CS_GRP_CALL):
        out |= set(VOLATILE)
    return out


def cfg(insns):
    by_addr = {i.address: k for k, i in enumerate(insns)}
    succ = {}
    for k, insn in enumerate(insns):
        nxt = [insns[k + 1].address] if k + 1 < len(insns) else []
        if insn.group(capstone.CS_GRP_JUMP):
            op = insn.operands[0]
            assert op.type == x86.X86_OP_IMM, "indirect jump at %#x" % insn.address
            tgt = [op.imm] if op.imm in by_addr else []
            succ[insn.address] = tgt + ([] if insn.id == x86.X86_INS_JMP else nxt)
        elif insn.group(capstone.CS_GRP_RET) or insn.id in (x86.X86_INS_UD2, x86.X86_INS_INT3):
            succ[insn.address] = []
        else:
            succ[insn.address] = nxt
    return by_addr, succ


def reaching(insns, register, target):
    """Definitions of `register` that reach `target` (instruction addresses, "ENTRY" or "LP")."""
    by_addr, succ = cfg(insns)
    entry = insns[0].address
    seen, todo = {entry}, [entry]
    while todo:
        for s in succ[todo.pop()]:
            if s not in seen:
                seen.add(s)
                todo.append(s)
    preds = {i.address: [] for i in insns}
    for a, ss in succ.items():
        for s in ss:
            preds[s].append(a)
    out_sets = {i.address: set() for i in insns}
    changed = True
    while changed:
        changed = False
        for insn in insns:
            a = insn.address
            if a == entry:
                incoming = {"ENTRY"}
            elif a not in seen and not any(p in seen for p in preds[a]):
                incoming = {"LP"}
            else:
                incoming = set().union(*(out_sets[p] for p in preds[a])) if preds[a] else {"LP"}
            new = {a} if register in writes(insn) else incoming
            if new != out_sets[a]:
                out_sets[a] = new
                changed = True
    incoming = set().union(*(out_sets[p] for p in preds[target]))
    return sorted(incoming, key=str)


def rsp_slot_access(insns, disp, size=8):
    """Instructions whose rsp-based memory operand overlaps [rsp+disp, rsp+disp+size), and lea of rsp below it."""
    rows = []
    for insn in insns:
        for op in insn.operands:
            if op.type == x86.X86_OP_REG and op.reg == x86.X86_REG_RSP and insn.id not in (
                    x86.X86_INS_SUB, x86.X86_INS_ADD) and not op.access & capstone.CS_AC_WRITE:
                rows.append(("rsp-escape", insn))
            if op.type != x86.X86_OP_MEM or op.mem.base != x86.X86_REG_RSP:
                continue
            lo, hi = op.mem.disp, op.mem.disp + op.size
            if insn.id == x86.X86_INS_LEA:
                if lo <= disp:
                    rows.append(("lea", insn))
            elif lo < disp + size and disp < hi:
                rows.append(("write" if op.access & capstone.CS_AC_WRITE else "read", insn))
    return rows


def rsp_writes(insns):
    return [i for i in insns if "rsp" in writes(i) and not (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_RET)
                                                              or i.id in (x86.X86_INS_PUSH, x86.X86_INS_POP))]


def show(insn):
    return "%#x %s %s" % (insn.address, insn.mnemonic, insn.op_str)


def main():
    image = load_image()
    client = decode(image, 0x5A6E1E0)
    print("0x5a6e1e0: %d instructions, linear decode covers the FDE" % len(client))
    print("  r15 reaching 0x5a6e9ad:", [hex(x) if isinstance(x, int) else x for x in reaching(client, "r15", 0x5A6E9AD)])
    print("  r14 reaching 0x5a6e865:", [hex(x) if isinstance(x, int) else x for x in reaching(client, "r14", 0x5A6E865)])
    print("  rbx reaching 0x5a6e27f:", [hex(x) if isinstance(x, int) else x for x in reaching(client, "rbx", 0x5A6E27F)])
    for kind, insn in rsp_slot_access(client, 0x28):
        print("  [rsp+0x28] %s: %s" % (kind, show(insn)))
    for insn in rsp_writes(client):
        print("  rsp write: %s" % show(insn))
    locked = decode(image, 0x4F122C0)
    print("0x4f122c0: %d instructions, linear decode covers the FDE" % len(locked))
    print("  rsi reaching 0x4f12b02:", [hex(x) if isinstance(x, int) else x for x in reaching(locked, "rsi", 0x4F12B02)])
    print("  rbp reaching 0x4f123b2:", [hex(x) if isinstance(x, int) else x for x in reaching(locked, "rbp", 0x4F123B2)])
    print("  rsi reaching 0x4f1234c:", [hex(x) if isinstance(x, int) else x for x in reaching(locked, "rsi", 0x4F1234C)])
    for kind, insn in rsp_slot_access(locked, 0x0):
        print("  [rsp+0] %s: %s" % (kind, show(insn)))
    for insn in rsp_writes(locked):
        print("  rsp write: %s" % show(insn))


if __name__ == "__main__":
    main()
