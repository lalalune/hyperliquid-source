"""Trace the recorded byte through two copies of the listener's normal code."""
from collections import deque
from hashlib import sha256

import capstone as cs

# Frame, greeting reload, record store, subsequent load, saved byte, stack
# offset, reload, normalized byte, first copy setup, final copy, result loads.
SITES = (
    (0x2ACCEE0, 0x2ACD823, 0x2ACD84C, 0x2ACD97C, 0x2ACDB74, 0x27,
     0x2ACE4F6, 0x2ACE609, 0x2ACE65A, 0x2ACE8ED,
     (0x2ACEF2D, 0x2ACF00E), (0x2ACED5C, 0x2ACEEB6)),
    (0x2AD0DB0, 0x2AD171D, 0x2AD1746, 0x2AD1895, 0x2AD1A92, 0x26,
     0x2AD2516, 0x2AD2627, 0x2AD2678, 0x2AD2905,
     (0x2AD2F03, 0x2AD2FE1), (0x2AD2D32, 0x2AD2E8C)),
)


def path(ins, start, stop):
    """One direct-edge path. No indirect destination or exception inference."""
    parent = {start: None}
    todo = deque([start])
    while todo and stop not in parent:
        at = todo.popleft()
        item = ins[at]
        targets = []
        if item.mnemonic.startswith("j") and item.op_str.startswith("0x"):
            targets.append(int(item.op_str, 16))
        if item.mnemonic not in ("jmp", "ret", "ud2"):
            targets.append(at+item.size)
        for dest in targets:
            if start <= dest <= stop and dest in ins and dest not in parent:
                parent[dest] = at
                todo.append(dest)
    if stop not in parent:
        raise ValueError(f"no direct path {start:#x}..{stop:#x}")
    data = []
    pc = stop
    while pc is not None:
        data.append(ins[pc])
        pc = parent[pc]
    return data[::-1]


def direct_store(item, base, position):
    return any(o.type == cs.CS_OP_MEM and o.access & cs.CS_AC_WRITE and
               item.reg_name(o.mem.base) == base and o.mem.index == 0 and
               o.mem.disp <= position < o.mem.disp+o.size for o in item.operands)


def writers(item):
    return {item.reg_name(reg) for reg in item.regs_access()[1]}


ALIASES = {
    "rdi": ("rdi", "edi", "di", "dil"),
    "rsi": ("rsi", "esi", "si", "sil"),
    "rdx": ("rdx", "edx", "dx", "dl", "dh"),
    **{reg: (reg, reg+"d", reg+"w", reg+"b") for reg in ("r13", "r14", "r15")},
}


def chain(ins, begin, end, read, require):
    """Track only simple register setup for the eight memcpy calls."""
    regs = {}
    saved = {}
    marked = {("rbx", 0x2F0)}
    copies = []
    for i in path(ins, begin, end):
        m, ops = i.mnemonic, i.operands
        marked = {point for point in marked if not direct_store(i, *point)}
        require(not ({"rsp", "esp", "rbx", "ebx", "bl", "bh", "bx"} & writers(i)) or m == "call", "base register")
        if m == "call":
            arg = ops[0]
            slot = None
            if arg.type == cs.CS_OP_REG:
                slot = regs.get(i.op_str)
            elif arg.type == cs.CS_OP_MEM and i.reg_name(arg.mem.base) == "rip":
                slot = i.address+i.size+arg.mem.disp
            if slot == read.COPY:
                src, dst, n = regs["rsi"], regs["rdi"], regs["rdx"]
                require(src[0] != dst[0] or src[1]+n <= dst[1] or dst[1]+n <= src[1], "copy overlap")
                # Retain every surviving copy. The fifth move duplicates
                # one temporary and the sixth reads the same source again.
                offsets = [pos-src[1] for base, pos in marked
                           if src[0] == base and 0 <= pos-src[1] < n]
                require(len(offsets) == 1, "ambiguous or missing flag byte")
                delta, = offsets
                marked = {(base, pos) for base, pos in marked
                          if not (base == dst[0] and 0 <= pos-dst[1] < n)}
                token = dst[0], dst[1]+delta
                marked.add(token)
                copies.append(dict(at=i.address, src=list(src), dst=list(dst), size=n,
                                   offset=delta, tracked=list(token)))
            for name in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                regs.pop(name, None)
            continue
        # Any explicit overwrite invalidates a previously saved pointer.
        for slot in list(saved):
            if any(direct_store(i, "rsp", slot+j) for j in range(8)):
                del saved[slot]
        assigned = None
        if len(ops) == 2 and m in ("mov", "lea"):
            left, right = ops
            value = None
            if right.type == cs.CS_OP_MEM:
                base = i.reg_name(right.mem.base)
                slot = right.mem.disp
                if m == "lea" and base in ("rbx", "rsp") and right.mem.index == 0:
                    value = (base, slot)
                if m == "mov" and base == "rip":
                    value = i.address+i.size+slot
                if m == "mov" and base == "rsp" and right.mem.index == 0:
                    value = saved.get(slot)
            elif right.type == cs.CS_OP_REG:
                value = regs.get(i.reg_name(right.reg))
            elif right.type == cs.CS_OP_IMM:
                value = right.imm
            if left.type == cs.CS_OP_REG:
                name = i.reg_name(left.reg)
                assigned = "rdx" if name == "edx" else name
                regs[assigned] = value
            elif left.type == cs.CS_OP_MEM and i.reg_name(left.mem.base) == "rsp":
                if left.mem.index == 0 and left.size == 8 and isinstance(value, tuple):
                    saved[left.mem.disp] = value
        for name in writers(i):
            for reg, aliases in ALIASES.items():
                if name in aliases and reg != assigned:
                    regs.pop(reg, None)
    require(len(copies) == 8 and copies[-1]["tracked"] == ["rbx", 0x1278], "copy endpoint")
    require([row["size"] for row in copies] ==
            [0xF10, 0x1EB0, 0x1EB0, 0xF10, 0xF10, 0xF10, 0xF80, 0xF80], "copy extents")
    return copies


def replay(r, require):
    result = []
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    decoder = {i.address: f"{i.mnemonic} {i.op_str}" for i in dis.disasm(r.body(0x2CE1590), 0x2CE1590)}
    require(decoder[0x2CE15CC] == "movzx ebx, byte ptr [rdx]" and
            decoder[0x2CE15DD] == "mov cl, 8" and decoder[0x2CE15DF] == "cmp bl, 2"
            and decoder[0x2CE15E2] == "jae 0x2ce1619", "boolean decoder")
    for entry, initial, store, later, spill, offset, load, save, begin, end, ok, err in SITES:
        ins = {i.address: i for i in dis.disasm(r.body(entry), entry)}

        def expected(pc, text):
            i = ins[pc]
            require(f"{i.mnemonic} {i.op_str}" == text, f"selector {pc:#x}")

        first = 0x2D0 if entry == SITES[0][0] else 0x2A0
        pc, src = (0x2ACD7C1, "r12b") if entry == SITES[0][0] else (0x2AD16C0, "r14b")
        expected(pc, f"and {src}, 1")
        expected(pc+4, f"mov byte ptr [rbx + 0x2206], {src}")
        expected(initial, "movzx ecx, byte ptr [rbx + 0x2206]")
        expected(store, f"mov byte ptr [rsp + {first+20:#x}], cl")
        expected(later, "movzx eax, byte ptr [rbx + 0x2206]")
        expected(spill, f"mov byte ptr [rsp + {offset:#x}], al")
        expected(load, f"movzx ebp, byte ptr [rsp + {offset:#x}]")
        expected(load+5, "and bpl, 1")
        expected(save, "mov byte ptr [rbx + 0x2f0], bpl")
        spans = [(initial, store, ("cl", "cx", "ecx", "rcx")),
                 (later, spill, ("al", "ax", "eax", "rax")),
                 (load+5, save, ("bpl", "bp", "ebp", "rbp"))]
        for (start, stop), reg, n in ((ok, "r13", 20), (err, "r12", 28)):
            expected(start, f"movzx {reg}d, byte ptr [rbx + 0x1278]")
            expected(stop, f"mov byte ptr [rsp + {first+n:#x}], {reg}b")
            spans.append((start, stop, (reg, reg+"b", reg+"d", reg+"w")))
        for start, stop, aliases in spans:
            for i in path(ins, start, stop)[1:-1]:
                require(not writers(i).intersection(aliases), "overwritten register")
                if i.mnemonic == "call":
                    require(aliases[0] in ("bpl", "r12", "r13"), "volatile flag")
        for start, stop, base, pos in ((pc+4, initial, "rbx", 0x2206),
                                       (store, later, "rbx", 0x2206),
                                       (spill, load, "rsp", offset), (save, begin, "rbx", 0x2F0)):
            require(not any(direct_store(i, base, pos) for i in path(ins, start, stop)[1:-1]),
                    "lost byte")
        copies = chain(ins, begin, end, r, require)
        route = path(ins, spill, load)
        digest = sha256(b"".join(bytes(i.bytes) for i in route)).hexdigest()
        print("transfer", hex(entry), "stack", hex(offset), "steps", len(route), "copies",
              len(copies), "stored", hex(copies[-1]["tracked"][1]))
        result.append(dict(producer=entry, spill=offset, save=save, normal_path_sha256=digest,
                           copies=copies, greeting=store, success=ok[1], failure=err[1]))
    return result
