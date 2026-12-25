"""Static dataflow on the complete #115 signer insertion specialization."""
import sys
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_REG_RSP, X86_REG_RIP, X86_REG_EDX, X86_REG_RBP

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer-insertion-frame"))
from frame import entry, fde, target, va

print("capstone", cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
names = {3:"rbx", 6:"rbp", 12:"r12", 13:"r13", 14:"r14", 15:"r15"}


def unwind(data):
    # CIE initial CFA = rsp+8. Decode only forms present in this record.
    pc, depth, saved = entry, 8, {}
    rows = {pc:(depth, {})}
    stream = iter(data)
    for op in stream:
        if op == 14:
            depth = next(stream)
        elif op == 2:
            pc += next(stream)
        elif 64 <= op < 128:
            pc += op-64
        elif 128 <= op < 192:
            saved[names[op-128]] = -8*next(stream)
        elif op >= 192:
            del saved[names[op-192]]
        else:
            raise ValueError(op)
        rows[pc] = depth, saved.copy()
    return rows


def trace(code, data, verbose=False):
    ins = {i.address:i for i in decoder.disasm(code,entry)}
    assert sum(i.size for i in ins.values()) == len(code)
    # Nonnegative, including equality, skips shifting at the first site
    # and falls through to insertion at the second.
    for test, branch, jump, destination in [
        (0x436cb15,0x436cb17,"jns",0x436caf9),
        (0x436cb73,0x436cb75,"js",0x436cb40),
    ]:
        assert (ins[test].mnemonic,ins[test].op_str) == ("test","eax, eax")
        assert ins[branch].mnemonic == jump and ins[branch].operands[0].imm == destination
    rows = unwind(data)
    assert rows.keys() <= ins.keys()
    pending = [(entry, 8, {}, None, None)]
    seen, calls, exits = {}, set(), set()
    while pending:
        pc, depth, saved, slot, count = pending.pop()
        state = depth, saved, slot, count
        if pc in seen:
            old_depth, old_saved, old_slot, old_count = seen[pc]
            assert (depth, saved) == (old_depth, old_saved)
            slot = slot if slot == old_slot else None
            count = count if count == old_count else None
            state = depth, saved, slot, count
            if state == seen[pc]:
                continue
        seen[pc] = state
        i = ins[pc]
        op, args = i.mnemonic, i.operands
        after = pc+i.size
        cfa, rules = rows[max(x for x in rows if x <= pc)]
        assert cfa == depth
        if verbose:
            print(hex(pc), i.bytes.hex(), op, i.op_str, "CFA rsp+", depth)
        if op in ("ret","ud2"):
            assert depth == 8 and not saved
            if op == "ud2":
                assert not rules and slot is None
            exits.add((pc,op))
            continue
        if op == "call":
            assert i.op_str == "rbp" and slot == 0x64dfb50 and count == 20
            assert saved == rules and len(saved) == 6 and depth == 112
            calls.add(pc)
            count = None
        elif op == "push":
            depth += 8
            saved = {**saved, i.op_str:-depth}
        elif op == "pop":
            saved = saved.copy()
            assert saved.pop(i.op_str) == -depth
            depth -= 8
            if i.op_str == "rbp":
                slot = None
        else:
            writes = i.regs_access()[1]
            if X86_REG_RSP in writes:
                assert op in ("sub","add") and args[0].reg == X86_REG_RSP
                depth += args[1].imm * (1 if op == "sub" else -1)
            if X86_REG_RBP in writes:
                assert op == "mov" and args[1].mem.base == X86_REG_RIP
                slot = after+args[1].mem.disp
            if X86_REG_EDX in writes:
                assert op == "mov" and args[1].type == cs.CS_OP_IMM
                count = args[1].imm
        if i.group(cs.CS_GRP_JUMP):
            assert args[0].type == cs.CS_OP_IMM
            pending.append((args[0].imm,depth,saved,slot,count))
            if op == "jmp":
                continue
        pending.append((after,depth,saved,slot,count))
    assert calls == {0x436cb13,0x436cb6d}
    assert exits == {(0x436cab4,"ret"),(0x436cb7f,"ud2")}
    assert all(i.mnemonic == "nop" for pc,i in ins.items() if pc not in seen)
    if verbose:
        print("visited / decoded",len(seen),len(ins))
        for pc in sorted(calls):
            print("call",hex(pc),"depth/saved/slot/length",seen[pc])


code, program = va(entry,257), target[17:]
trace(code,program,True)
for address in [0x436caca,0x436cb0c,0x436cb66,0x436cb17,0x436cb75,fde+19,fde+83]:
    bad, cfi = bytearray(code), bytearray(program)
    if address >= entry:
        bad[address-entry] ^= 1
    else:
        cfi[address-fde-17] ^= 1
    try:
        trace(bytes(bad),cfi)
    except (AssertionError,KeyError):
        print("rejected",hex(address))
    else:
        raise AssertionError(hex(address))
