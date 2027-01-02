"""Offline #115 fee credit -> volume binding. Run from the repository root."""
import csv
import hashlib
import platform
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE, users formation, lookup, credits access, split, deque step, tree call, sum
READERS = [
    (0x3c154d0, 0x3c155de, 0x3c155e8, 0x3c15603, 0x3c1560f, 0x3c1570f, 0x3c15723, 0x3c15735),
    (0x3c15810, 0x3c15826, 0x3c15830, 0x3c1583d, 0x3c15852, 0x3c1596d, 0x3c15993, 0x3c1599d),
    (0x3c17390, 0x3c173a1, 0x3c173a8, 0x3c173cc, 0x3c173d9, 0x3c174f0, 0x3c17513, 0x3c1751d),
    (0x3c193d0, 0x3c19464, 0x3c1946e, 0x3c1947c, 0x3c19499, 0x3c195be, 0x3c19573, 0x3c195d0),
]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(start, data):
    ins = {i.address: i for i in decoder.disasm(data, start)}
    require(sum(i.size for i in ins.values()) == len(data), "incomplete decode")
    return ins


def route(ins, start, end, preserve=False, exclude=()):
    # Intraprocedural direct edges only. Calls may return to the next instruction.
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc == end and pc in ins:
            return
        if pc in seen or pc in exclude or pc not in ins:
            continue
        seen.add(pc)
        i = ins[pc]
        if preserve and (i.mnemonic == "call" or cs.x86.X86_REG_RDX in i.regs_access()[1]
                         or cs.x86.X86_REG_EDX in i.regs_access()[1]):
            continue
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp", "ud2", "int3"):
            todo.append(pc + i.size)
    raise ValueError(f"no CFG path {start:x}->{end:x}")


def match(ins, pc, *lines):
    for expected in lines:
        require(pc in ins, f"{pc:x} not decoded")
        i = ins[pc]
        actual = f"{i.mnemonic} {i.op_str}".strip()
        require(actual == expected, f"{pc:x} got {actual}, expected {expected}")
        pc += i.size
    return pc


def reader(ins, row):
    start, users, lookup, field, split, step, tree, load = row
    match(ins, users, "lea rdi, [rsi + 0xb0]" if start == 0x3c193d0 else "add rdi, 0xb0")
    match(ins, lookup, "call 0x4716f00")
    if start == 0x3c154d0:
        match(ins, 0x3c155fe, "mov rsi, rax", "xor eax, eax", "cmp rax, qword ptr [rsi + 0xa0]")
    elif start == 0x3c15810:
        match(ins, field, "mov rax, qword ptr [rax + 0xa0]", "mov rcx, rax", "neg rcx")
    else:
        match(ins, field, "mov rcx, qword ptr [rax + 0xa0]", "mov rdx, rcx", "neg rdx")
    for src, dst in zip(row, row[1:5]):
        route(ins, src, dst)
    require(ins[split].mnemonic == "jno", "storage split")
    route(ins, ins[split].operands[0].imm, step, exclude=(tree, load))
    route(ins, split + ins[split].size, tree, exclude=(step, load))
    match(ins, step, "lea rcx, [rax + 0x38]")
    after_pair = match(ins, step + 9, "lea rdx, [rax + 8]")
    after_tree = match(ins, tree, "call 0x37c6220")
    route(ins, step, step + 9)
    route(ins, after_pair, load, True, (tree,))
    route(ins, after_tree, load, True, (step,))
    dest, acc = {
        0x3c154d0: ("rbx", "r14"), 0x3c15810: ("r14", "r15"),
        0x3c17390: ("r14", "r13"), 0x3c193d0: ("r13", "rbx")
    }[start]
    carry = match(ins, load, f"mov {dest}, qword ptr [rdx]", f"mov rax, {dest}", f"add rax, {acc}")
    require(ins[carry].mnemonic == "jb", "missing carry exit")
    return " ".join(f"{pc:x}:{ins[pc].bytes.hex()}" for pc in row[1:])


def writers(bodies):
    for start, base, row, entry, ensure, load, reg, mem in [
        (0x3c1a3f0, 0x3c1a40a, 0x3c1a4a5, 0x3c1a4bc, 0x3c1a4c4, 0x3c1a4c9, "r14", "[rax]"),
        (0x3c1a250, 0x3c1a2f9, 0x3c1a310, 0x3c1a327, 0x3c1a32f, 0x3c1a334, "r13", "[rax + 8]"),
    ]:
        ins = bodies[start]
        match(ins, base, "lea rbp, [rdi + 0xb0]" if reg == "r14" else "lea rcx, [r12 + 0xb0]")
        match(ins, row, "call 0x4717c50", "lea rsi, [rax + 0xa0]")
        match(ins, entry, "call 0x3cd7aa0")
        carry = match(ins, ensure, "call 0x3f14bc0", f"mov {reg}, qword ptr {mem}",
                      f"mov rcx, {reg}", "add rcx, rbx")
        require(ins[carry].mnemonic == "jb", "writer carry")
        store = carry + ins[carry].size
        match(ins, store, f"mov qword ptr {mem}, rcx")
        path = [start, base, row, entry, ensure, load, store]
        for a, b in zip(path, path[1:]):
            route(ins, a, b)
        print("writer", " ".join(f"{pc:x}:{ins[pc].bytes.hex()}" for pc in path[1:]))
    ensure = bodies[0x3f14bc0]
    match(ensure, 0x3f14c8f, "imul rcx, rbx, 0x38", "add rax, rcx", "add rax, 8")
    match(ensure, 0x3f14c3b, "lea rcx, [rbx + rbx*2]", "shl rcx, 4", "add rax, rcx")
    for pc in (0x3f14c8f, 0x3f14c3b):
        route(ensure, 0x3f14bc0, pc)
    tree = bodies[0x37c6220]
    route(tree, 0x37c6220, 0x37c63fb)
    end = match(tree, 0x37c63fb, "lea rdx, [rcx + rcx*2]", "shl rdx, 4", "add rdx, rsi")
    route(tree, end, 0x37c6417, True)
    match(tree, 0x37c6417, "ret")
    print("deque writer 3f14c8f stride=56 bias=8 tree writer 3f14c3b reader 37c63fb stride=48 bias=0")


def main():
    path = Path("artifacts/node/115/hl-node")
    with path.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == DIGEST, "wrong node")
        print("RE-004 #3913 node115", DIGEST, platform.python_version(), "Capstone", cs.__version__)
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        frame = elf.get_section_by_name(".eh_frame")
        wanted = {r[0] for r in READERS} | {0x3c1a250, 0x3c1a3f0, 0x3f14bc0, 0x37c6220}
        bodies, raw = {}, {}
        with open("work/index/node-115-fde.tsv") as index:
            for record in csv.DictReader(index, delimiter="\t"):
                start = int(record["start_va"], 16)
                if start not in wanted:
                    continue
                va = int(record["fde_va"], 16)
                require(frame["sh_addr"] <= va < frame["sh_addr"] + frame["sh_size"], "FDE section")
                f.seek(frame["sh_offset"] + va - frame["sh_addr"])
                length, cie, delta, size = struct.unpack("<IIiI", f.read(16))
                require(length >= 12 and va+4-cie == int(record["cie_va"], 16)
                        and va+8+delta == start and start+size == int(record["end_va"], 16), "FDE")
                off = start - text["sh_addr"]
                require(0 <= off <= text["sh_size"] - size, ".text")
                f.seek(text["sh_offset"] + off)
                raw[start] = f.read(size)
                bodies[start] = decode(start, raw[start])
                print(f"FDE {va:x} {start:x}..{start+size:x} {size}B")
    require(bodies.keys() == wanted, "missing extents")
    writers(bodies)
    match(bodies[0x3c17390], 0x3c17560, "shr r13, 8", "cmp r13, 0x9502f8",
          "ja 0x3c1757b", "movsd xmm0, qword ptr [rbx + 0x88]")
    match(bodies[0x3c193d0], 0x3c1961a, "cmp rbx, 0xf4240", "jae 0x3c1962e")
    print("unsigned cutoffs", 0xf4240, (0x9502f8 + 1) << 8)
    for row in READERS:
        start, step = row[0], row[5]
        print("reader", reader(bodies[start], row))
        # Change the real LEA displacement from pair+8 to pair+16 (secondary).
        mutant = bytearray(raw[start])
        index = step + 9 + bodies[start][step+9].size - 1 - start
        require(mutant[index] == 8, "unexpected displacement")
        mutant[index] = 16
        try:
            reader(decode(start, mutant), row)
        except ValueError as error:
            require(str(error).startswith(f"{step+9:x} got lea rdx, [rax + 0x10]"), str(error))
            print("rejected", error)
        else:
            raise ValueError("wrong lane accepted")


if __name__ == "__main__":
    main()
