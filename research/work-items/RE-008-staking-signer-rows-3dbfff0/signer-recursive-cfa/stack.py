"""Compare recursive signer-sort frames and trace the target's stack at calls."""
from pathlib import Path
import sys
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer-sort-unwind"))
from unwind import frame
from check import (body, child, cmp_slot, compare, copy_slot, drift, frames,
                   got, quick, refs, va)

print("capstone", cs.__version__)
pivot = child(quick, "median3_rec")
scratch = child(quick, "small_sort_general_with_scratch")
got(0x64df6b8, 0x1680e80)
got(0x64df570, 0x16817e0)
data = [sym.split("-")[0] for _, kind, sym in refs[quick] if kind == "PC32"]
compare(quick, 0x42cbe50, [
    cmp_slot, cmp_slot, (pivot[1], 0x43594f0), cmp_slot, cmp_slot, copy_slot,
    (quick[1], 0x64ea318), cmp_slot, copy_slot, (drift[1], 0x3e8e7a0),
    (scratch[1], 0x4381c00), (data[0], 0x7c95f1), (data[1], 0x64840d0),
    ("panic_fmt", 0x64df6b8), (data[2], 0x64840e8), ("slice_index_fail", 0x64df570)])
compare(pivot, 0x43594f0, [(pivot[1], 0x43594f0)]*3 + [cmp_slot]*2)

decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
names = {3:"rbx", 6:"rbp", 12:"r12", 13:"r13", 14:"r14", 15:"r15"}


def rules(start, program):
    pc, depth, saved = start, 8, {}
    rows = {pc: (depth, {})}
    stream = iter(program)
    def number():
        lo = next(stream)
        if lo < 128:
            return lo
        hi = next(stream)
        assert hi < 128
        return hi*128 + lo-128
    for op in stream:
        if op == 0:
            continue
        if op == 14:
            depth = number()
        elif op == 2:
            pc += next(stream)
        elif op == 3:
            pc += next(stream) + 256*next(stream)
        elif 64 <= op < 128:
            pc += op-64
        elif 128 <= op < 192:
            saved[names[op-128]] = -8*number()
        else:
            raise ValueError(op)
        rows[pc] = depth, saved.copy()
    return rows


def walk(start, code, program, verbose):
    ins = {i.address:i for i in decoder.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    rows = rules(start, program)
    assert rows.keys() <= ins.keys()
    pending = [(start, 8, {}, frozenset())]
    seen, calls = {}, {}
    while pending:
        pc, depth, saved, cmp_regs = pending.pop()
        state = depth, tuple(sorted(saved.items()))
        if pc in seen:
            assert seen[pc][0] == state
            cmp_regs &= seen[pc][1]
            if cmp_regs == seen[pc][1]:
                continue
        seen[pc] = state, cmp_regs
        cfa, slots = rows[max(x for x in rows if x <= pc)]
        assert cfa == depth, hex(pc)
        i = ins[pc]
        op, operands = i.mnemonic, i.operands
        after = pc+i.size
        if op == "call":
            assert saved == slots and len(saved) == 6 and depth % 16 == 0
            arg = operands[0]
            if arg.type == X86_OP_REG:
                assert arg.reg in cmp_regs
                dest = 0x64dfb50
            elif arg.type == X86_OP_IMM:
                dest = arg.imm
            else:
                assert arg.mem.base == X86_REG_RIP
                dest = after+arg.mem.disp
            calls[pc] = depth, dest
            if dest in (0x64df6b8, 0x64df570):
                continue
        elif op == "ret":
            assert depth == 8 and not saved
            continue
        elif op == "push":
            depth += 8
            if i.op_str in names.values():
                saved = {**saved, i.op_str:-depth}
        elif op == "pop":
            saved = saved.copy()
            assert saved.pop(i.op_str) == -depth
            depth -= 8
        elif X86_REG_RSP in i.regs_access()[1]:
            assert op in ("sub", "add") and operands[0].reg == X86_REG_RSP
            assert operands[1].type == X86_OP_IMM
            depth += operands[1].imm * (1 if op == "sub" else -1)
        written = {i.reg_name(r).rstrip("dwb") for r in i.regs_access()[1]}
        cmp_regs = frozenset(r for r in cmp_regs if i.reg_name(r) not in written)
        if op == "mov" and operands[1].type == cs.CS_OP_MEM:
            src = operands[1].mem
            if src.base == X86_REG_RIP and after+src.disp == 0x64dfb50:
                assert i.op_str.split(",")[0] in ("r12","r14","r15")
                cmp_regs |= {operands[0].reg}
        if i.group(cs.CS_GRP_JUMP):
            assert operands[0].type == X86_OP_IMM
            pending.append((operands[0].imm, depth, saved, cmp_regs))
            if op == "jmp":
                continue
        pending.append((after, depth, saved, cmp_regs))
    assert set(calls) == {pc for pc,i in ins.items() if i.mnemonic == "call"}
    assert all(i.mnemonic == "nop" for pc,i in ins.items() if pc not in seen)
    if verbose:
        print("CFA rows", rows)
        print("visited / decoded", len(seen), len(ins), "unvisited",
              [(hex(pc),i.mnemonic) for pc,i in ins.items() if pc not in seen])
        for pc,(depth,dest) in sorted(calls.items()):
            print(hex(pc), ins[pc].bytes.hex(), ins[pc].op_str, hex(dest), "CFA rsp+", depth)
    return len(calls)


for key, start, count in [(quick,0x42cbe50,14), (pivot,0x43594f0,6)]:
    frame(key, start, 0xca6ed8)
    f = frames[start][1]
    program = va(f+17, int.from_bytes(va(f,4),"little")-13)
    code = body(start)
    assert walk(start, code, program, True) == count
    for index in (2, program.index(bytes([131,7]))+1):
        bad = bytearray(program)
        bad[index] ^= 1
        try:
            walk(start, code, bad, False)
        except AssertionError:
            print("rejected CFA or RBX rule mutation", hex(f+17+index))
        else:
            raise AssertionError("accepted changed frame")
    loads = 0
    for i in decoder.disasm(code, start):
        if i.mnemonic != "mov" or i.operands[1].type != cs.CS_OP_MEM:
            continue
        mem = i.operands[1].mem
        if mem.base != X86_REG_RIP or i.address+i.size+mem.disp != 0x64dfb50:
            continue
        loads += 1
        bad = bytearray(code)
        bad[i.address-start+i.disp_offset] ^= 1
        try:
            walk(start, bytes(bad), program, False)
        except AssertionError:
            print("rejected changed memcmp load", hex(i.address), i.bytes.hex(), i.op_str)
        else:
            raise AssertionError("accepted different comparator slot")
    assert loads == (3 if key == quick else 1)
