"""Backward slices for four clock calls in the pinned connection polls.

Assume valid coroutine discriminants, SysV normal returns and no hidden
writes through aliases to private spill slots. Model both conditional edges.
This is a syntactic predecessor check, not a proof of dynamic reachability.
"""
import struct
from collections import defaultdict

import capstone as cs


def require(ok, why):
    if not ok:
        raise ValueError(why)


# Include partial writes. Only these families can supply the observed spills.
ALIASES = {
    "rax": {"rax", "eax", "ax", "al", "ah"},
    "rcx": {"rcx", "ecx", "cx", "cl", "ch"},
    "rdx": {"rdx", "edx", "dx", "dl", "dh"},
    "rdi": {"rdi", "edi", "di", "dil"},
    "r12": {"r12", "r12d", "r12w", "r12b"},
    "r13": {"r13", "r13d", "r13w", "r13b"},
    "rbx": {"rbx", "ebx", "bx", "bl", "bh"},
    "rsp": {"rsp", "esp", "sp", "spl"},
}


def changed(ins, reg):
    return any(ins.reg_name(r) in ALIASES[reg] for r in ins.regs_access()[1])


def predecessors(owner, code, elf, ro):
    # Eight adjacent signed-relative tables per poll. Their assumed state
    # counts are explicit: a ninth word can also decode to a valid address.
    base = {0x2accee0: 0x603dc0, 0x2ad0db0: 0x603e58}[owner]
    tables = {}
    for count in (5, 4, 4, 4, 4, 4, 5, 8):
        tables[base] = count
        base += count * 4
    pred = defaultdict(set)
    seq = list(code.values())
    for n, ins in enumerate(seq):
        va = ins.address
        if ins.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pred[va + ins.size].add(va)
        if not ins.group(cs.CS_GRP_JUMP):
            continue
        if ins.operands[0].type == cs.CS_OP_IMM:
            pred[ins.operands[0].imm].add(va)
            continue
        require(ins.mnemonic == "jmp" and ins.op_str == "rax", "indirect branch")
        j = n - 3
        while j > n - 5 and seq[j + 2].mnemonic == "mov":
            j -= 1
        lea, load, add = seq[j:j + 3]
        require(lea.mnemonic == "lea" and lea.op_str.startswith("rcx, [rip ")
                and load.mnemonic == "movsxd" and load.op_str == "rax, dword ptr [rcx + rax*4]"
                and add.mnemonic == "add" and add.op_str == "rax, rcx", "dispatch")
        for spill in seq[j + 3:n]:
            require(spill.mnemonic == "mov" and spill.op_str.startswith(
                "qword ptr [rsp + "), "unexpected dispatch spill")
        table = lea.address + lea.size + lea.operands[1].mem.disp
        require(table in tables, "unexpected switch base")
        count = tables.pop(table)
        off = table - ro["address"]
        require(0 <= off <= ro["size"] - 4 * count, "table bounds")
        for delta in struct.unpack_from(f"<{count}i", elf, ro["offset"] + off):
            require(table + delta in code, "switch destination")
            pred[table + delta].add(va)
    require(not tables, "missing dispatch")
    return pred


def writes(ins, slot):
    for op in ins.operands:
        if op.type != cs.CS_OP_MEM or not op.access & cs.CS_AC_WRITE:
            continue
        if ins.reg_name(op.mem.base) == "rsp":
            require(not op.mem.index, "indexed write")
            if op.mem.disp < slot + 8 and slot < op.mem.disp + op.size:
                return True
    return False


def prove(owner, code, elf, sections, call, pairs, shared):
    pred = predecessors(owner, code, elf, sections[".rodata"])

    def definitions(use, stop):
        pending = [use]
        seen = set()
        found = set()
        while pending:
            pos = pending.pop()
            if pos in seen:
                continue
            seen.add(pos)
            require(pred[pos], f"missing definition before {pos:#x}")
            for prev in pred[pos]:
                ins = code[prev]
                require(not changed(ins, "rbx") and (ins.mnemonic == "call"
                        or not changed(ins, "rsp")), "frame changed")
                if stop(ins):
                    found.add(prev)
                else:
                    pending.append(prev)
        return found

    offsets = (0x1128, 0x2fe0, 0x210) if shared else (0x10a8, 0x2f80, 0x180)
    evidence = []
    for (anchor, slot), offset in zip(pairs, offsets, strict=True):
        sources = set()
        stores = definitions(call, lambda ins: writes(ins, slot))
        for va in stores:
            store = code[va]
            reg = store.reg_name(store.operands[1].reg)
            require(reg in ALIASES and store.mnemonic == "mov" and store.op_str ==
                    f"qword ptr [rsp + {slot:#x}], {reg}", "partial or unexpected spill")
            origins = definitions(va, lambda ins: changed(ins, reg) or (
                ins.mnemonic == "call" and reg not in ("r12", "r13")))
            for addr in origins:
                lea = code[addr]
                require(lea.mnemonic == "lea" and lea.op_str ==
                        f"{reg}, [rbx + {offset:#x}]", "wrong pointer origin")
                sources.add(addr)
        require(len(sources) == 2 and anchor in sources, "pointer alternatives")
        evidence.append(f"{slot:#x}=rbx+{offset:#x}@" + ",".join(map(hex, sorted(sources))))
    return " ".join(evidence)
