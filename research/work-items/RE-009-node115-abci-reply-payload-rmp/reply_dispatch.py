"""Node #115 only. Recover the arm labels and direct edges without the compiler objects."""
import struct

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSI

from byte_progress import require

OWNED, FALLIBLE = 0x4D8EAD0, 0x4D8FCD0
# Complete FDE length, table, caller, call site, tag-15 comparison.
SITES = {
    OWNED: (4600, 0x914E20, 0x5922BD0, 0x5922DF9, 0x5922BFE),
    FALLIBLE: (2790, 0x914E5C, 0x59229A0, 0x5922B55, 0x59229C0),
}
TYPE, DATA = 0x45A144, 0x45A158
MAP, ARRAY, RESERVE = 0x57CE100, 0x57CEBA0, 0x5963A10
TEXT = {OWNED: 0x57CF5D0, FALLIBLE: 0x57CF860}
# Label, literal VA in the borrowed writer, payload field destinations in the two writers.
# Each row is an assertion about table order that is re-derived below from the two CFGs.
ARMS = (
    ("order",              0x91622D, 0x4E0F020, 0x4E0D3C0),
    ("cancel",             0x9161B1, 0x4E0D8D0, 0x4E0D4C0),
    ("createVault",        0x9161D0, 0x4E0F970, 0x4E0DC50),
    ("liquidation",        0x917102, 0x4E0EEB0, 0x4E0C0B0),
    ("twapOrder",          0x916315, 0x4E0B870, 0x4E0C240),
    ("twapCancel",         0x91630B, 0x4E0D6F0, 0x4E0FB90),
    ("trailingStop",       0x916657, 0x4E0F460, 0x4E0C7C0),
    ("createSubAccount",   0x450960, 0x4E0FA80, 0x4E0EF70),
    ("token",              0x91710D, 0x4E0C9C0, 0x4E0DD90),
    ("spot",               0x45A090, 0x4E0C9C0, 0x4E0DD90),
    ("validatorVote",      0x917112, 0x4E0D420, 0x4E0F0D0),
    ("governanceProposal", 0x91711F, 0x4E0BEE0, 0x4E0FC50),
    ("setGlobal",          0x917131, 0x4E0E2D0, 0x4E0FBF0),
    ("delayed",            0x91713A, 0x4E0C590, 0x4E0C110),
    ("default",            0x91678A, None, None),
)
LITERALS = {TYPE: "type", DATA: "data", **{addr: label for label, addr, _, _ in ARMS}}


def read(node, name, va, n):
    sec = node.secs[name]
    off = va - sec["address"]
    require(0 <= off and off + n <= sec["size"], f"outside {name}")
    start = sec["offset"] + off
    return node.data[start:start+n]


def body(node, va):
    return read(node, ".text", va, node.fdes[va]["end"] - va)


def decode(va, data):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    code = {i.address: i for i in dis.disasm(data, va)}
    require(sum(i.size for i in code.values()) == len(data), "partial disassembly")
    return code


def operands(va, code):
    """Identify every direct call and RIP-relative data instruction, before masking."""
    fields, indirect = {}, []
    for pc, i in code.items():
        if i.mnemonic == "call":
            require(i.operands[0].type == X86_OP_IMM and i.size == 5, "non-direct call")
            fields[pc + i.imm_offset - va] = (4, i.operands[0].imm)
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == X86_OP_IMM:
                require(i.operands[0].imm in code, "jump outside instruction boundaries")
            else:
                indirect.append((i.mnemonic, i.op_str))
        for arg in i.operands:
            if arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP:
                require(i.mnemonic in ("lea", "movups") and i.disp_size == 4, "RIP operand")
                fields[pc + i.disp_offset - va] = (2, pc + i.size + i.disp)
    require(indirect == [("jmp", "rax")], "indirect dispatch")
    return fields


def reachable(code, entry):
    # Include both conditional successors, including growth/error blocks.
    seen, todo = set(), [entry]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        require(pc in code, "arm outside instruction boundaries")
        seen.add(pc)
        i = code[pc]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == X86_OP_IMM, "indirect jump inside arm")
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(pc + i.size)
    return [code[p] for p in sorted(seen)]


def inline_label(node, arm, expected):
    """Recover fixstr content from indexed stores, including overlapping stores and movups."""
    stores, markers, content = [], [], {}
    for k, i in enumerate(arm):
        if i.mnemonic not in ("mov", "movups"):
            continue
        dst, src = i.operands
        if dst.type != X86_OP_MEM or dst.mem.index != X86_REG_RSI:
            continue
        if src.type == X86_OP_IMM:
            value = src.imm.to_bytes(dst.size, "little")
        else:
            require(src.type == X86_OP_REG, "indexed store source")
            if i.reg_name(src.reg) == "bpl":
                continue  # container header
            prev = arm[k-1]
            require(prev.address + prev.size == i.address and prev.operands[0].reg == src.reg,
                    "tag store source")
            if prev.mnemonic == "movabs":
                value = prev.operands[1].imm.to_bytes(8, "little")
            else:
                require(prev.mnemonic == "movups" and prev.operands[1].mem.base == X86_REG_RIP,
                        "tag vector load")
                value = read(node, ".rodata", prev.address + prev.size + prev.disp, 16)
        stores.append(hex(i.address))
        if len(value) == 1 and value[0] & 0xe0 == 0xa0:
            markers.append(value[0] & 31)
            continue
        for index, byte in enumerate(value, dst.mem.disp):
            require(content.setdefault(index, byte) == byte, "conflicting tag stores")
    require(markers == [len(expected)] and set(content) == set(range(len(expected))), "fixstr extent")
    require(bytes(content[j] for j in range(len(expected))) == expected.encode(), "inline label")
    return stores


def inspect(node, va, code, entries):
    """Check the data read by the dispatch, each mode and the projection into each data call."""
    table = SITES[va][1]
    head = list(code.values())
    branch, = [i for i in head if i.mnemonic == "jmp" and i.op_str == "rax"]
    start = head.index(branch)
    require([(i.mnemonic, i.op_str) for i in head[start-4:start-3] + head[start-2:start]] ==
            [("movzx", "eax, byte ptr [rsi]"), ("movsxd", "rax, dword ptr [rcx + rax*4]"),
             ("add", "rax, rcx")], "dispatch index")
    lea = head[start-3]
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rcx, [rip") and
            lea.address + lea.size + lea.disp == table, "dispatch table base")
    covered = {i.address for i in head[:start+1]}
    rows = []
    for index, (entry, (label, lit, owned, fallible)) in enumerate(zip(entries, ARMS, strict=True)):
        arm = reachable(code, entry)
        covered.update(i.address for i in arm)
        calls = [(i.address, i.operands[0].imm) for i in arm if i.mnemonic == "call"]
        refs = [i.address + i.size + i.disp for i in arm if i.mnemonic in ("lea", "movups")
                and i.operands[1].type == X86_OP_MEM and i.operands[1].mem.base == X86_REG_RIP]
        field = owned if va == OWNED else fallible
        count = 2 if field else 1
        details = dict(index=index, label=label, entry=hex(entry), count=count)
        if va == OWNED:
            require([i.operands[1].imm for i in arm if i.mnemonic == "or" and i.op_str.startswith("bpl,")]
                    == [0x80 + count], "container marker")
            require(refs == [TYPE] + ([lit] if index in (7, 11) else []) +
                    ([DATA] if index == 10 else []), "owned literals")
            details["fixstr_stores"] = inline_label(node, arm, label)
            expected = [TEXT[va], RESERVE, RESERVE, RESERVE]
        else:
            require(refs == [TYPE, lit] + ([DATA] if index == 10 else []), "borrowed literals")
            require([arm[k-1].op_str for k, i in enumerate(arm)
                     if i.mnemonic == "call" and i.operands[0].imm in (MAP, ARRAY)] ==
                    [f"edx, {count}"] * 2, "container lengths")
            expected = [MAP, ARRAY, TEXT[va], TEXT[va]]
        require(sorted(d for _, d in calls) == sorted(expected + ([field] if field else [])), "arm calls")
        if field:
            projection = ("inc", "r15") if index in (2, 7, 11) else ("add", "r15, 8")
            if index in (8, 9):
                projection = ("mov", "rdx, qword ptr [r15 + 8]")
            if index == 10:
                projection = ("movzx", "r8d, byte ptr [r15 + 1]")
                require(any(i.mnemonic == "mov" and i.op_str == "ecx, 4" for i in arm), "bool data length")
            proj, = [i for i in arm if (i.mnemonic, i.op_str) == projection]
            site, = [pc for pc, dest in calls if dest == field]
            details.update(projection=hex(proj.address), argument=" ".join(projection),
                           field_call=hex(site), callee=hex(field))
        rows.append(details)
    require(covered == set(code), "unvisited instruction")
    return rows
