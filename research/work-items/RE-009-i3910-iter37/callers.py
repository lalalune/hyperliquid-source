"""Reconcile the three independent compiler callers with the live Storage edge set."""
from collections import Counter
import csv
from pathlib import Path

import capstone as cs

from capture import check, shape
from export import ARCH, DECODE, START, load, shaped


def decode_and_compare(elf, dis, plan, src, edges):
    obj = load(ARCH / "objects.json")["misc"]
    tags = obj["sections"][obj["symbol"]]["refs"]
    check("FileSnapshotRequest" in obj["symbol"], "snapshot visitor")
    compiled = {x["symbol"]: x for x in load(DECODE / "records.json")}
    role_at = {int(plan["peer_bindings"][s], 16): s for s in ("reader", "visitor", "snapshot")}
    callers, symbols = {}, {}
    roots = {a: k for k, a in START.items()}
    for a, name in role_at.items():
        b = elf.body(a, elf.fdes[a]["end"]-a)
        instructions = list(dis.disasm(b, a))
        check(sum(i.size for i in instructions) == len(b), "full caller "+name)
        symbols[name] = src["templates"][name]["symbol"]
        if name != "snapshot":
            calls = {x["offset"]: x["compiled"] for x in compiled[symbols[name]]["fields"]}
        for j, i in enumerate(instructions):
            if i.mnemonic != "call" or i.operands[0].type != cs.CS_OP_IMM or i.operands[0].imm not in roots:
                continue
            target = i.operands[0].imm
            role, pos = roots[target], i.address+i.imm_offset-a
            check(i.size == 5 and i.imm_size == 4, "direct rel32 call")
            if name == "snapshot":
                sym = src["matches"]["misc_iter"]
                check(role == "iter" and [v[3] for v in tags if v[0] == pos] == [sym],
                      "serde Content iterator")
            else:
                check(shaped(calls[pos]) == shape(src["functions"][role]), "typed decoder child")
                sym = calls[pos]["function"]
            args = arguments(instructions, j, role, int(plan["peer_bindings"]["_rjem_sdallocx GOT"], 16))
            callers[i.address] = dict(start=hex(a), pc=hex(i.address), target=hex(target), field=hex(a+pos),
                                      kind=name, role=role, symbol=sym, raw=i.bytes.hex(), arguments=args)
    seen = set()
    with Path(edges).open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row["target"] not in set(map(hex, START.values())):
                continue
            pc = int(row["pc"], 16)
            check(pc not in seen and row["instruction"] == "call" and row["target"] == row["address"]
                  and all(callers[pc][k] == row[k] for k in ("start", "pc", "field", "target")),
                  "Storage edges")
            seen.add(pc)
    expected = {"ring": [0x10, 0x610, 0x1b0], "result": [0x9a0, 0x1150, 0x1150],
                "iter": [0x10]*3, "custom": [0x9a8, 0x618], "receipts": [0x1b0, 0x160]}
    check(set(callers) == seen and len(seen) == 13, "complete Storage callers")
    for role, offsets in expected.items():
        check(Counter(c["arguments"]["rdi_offset"] for c in callers.values() if c["role"] == role) ==
              Counter(offsets), "argument placements "+role)
    return dict(compiled_callers=symbols, references=[callers[k] for k in sorted(callers)])


def stack(i, dest):
    a, b = i.operands
    check(i.mnemonic == "lea" and i.reg_name(a.reg) == dest and b.type == cs.CS_OP_MEM and
          b.mem.base == cs.x86.X86_REG_RSP and not b.mem.index, "stack "+dest)
    return b.mem.disp


def arguments(ins, j, role, release):
    before, after = ins[:j], ins[j+1:]
    start, count = 1, 1
    if role == "custom":
        indirect = before[-1].mnemonic == "mov"
        start = 3 if indirect else 2
        rdi = stack(before[-start], "r14" if indirect else "rdi")
        rsi = stack(before[1-start], "rsi")
        if indirect:
            check(before[-1].op_str == "rdi, r14" and rsi == 0x1b0 and after[0].mnemonic == "jmp" and
                  after[0].operands[0].imm == 0x196912f, "alternate conversion join")
        else:
            check(rsi == 0x1530 and after[0].mnemonic == "mov" and
                  after[0].op_str == "qword ptr [rsp + 0x9a0], 2", "Result error tag")
        copies = before[-start-14:-start]
        stores = [i.operands[0].mem.disp for i in copies if i.mnemonic in ("movaps", "movdqa") and
                  i.operands[0].type == cs.CS_OP_MEM and i.operands[0].mem.base == cs.x86.X86_REG_RSP and
                  not i.operands[0].mem.index and i.operands[0].size == 16]
        check(stores == list(range(rsi+96, rsi-1, -16)), "seven contiguous 16-byte stores")
        start += 14
        detail = dict(rdi_offset=rdi, rsi_offset=rsi, stored_bytes=112)
    else:
        detail = dict(rdi_offset=stack(before[-1], "rdi"))
        if role in ("receipts", "ring"):
            count = 7 if role == "receipts" else 6
            free = after[count-1]
            check(after[0].mnemonic == "test" and after[1].mnemonic == "je" and
                  after[count-2].op_str == "edx, edx" and free.mnemonic == "call" and
                  free.operands[0].mem.base == cs.x86.X86_REG_RIP and
                  free.address+free.size+free.operands[0].mem.disp == release, "conditional caller free")
            if role == "ring":
                [mul] = [x for x in after[2:4] if x.mnemonic == "imul"]
                check(mul.op_str in ("rsi, rbp, 0x38", "rsi, r15, 0x38"), "ring stride")
                detail["stride"] = 56
            else:
                check(after[3].mnemonic == "shl" and after[3].op_str == "r15, 3" and
                      after[4].mnemonic == "lea" and after[4].op_str == "rsi, [r15 + r15*4]", "receipt stride")
                detail["stride"] = 40
        elif role == "result":
            check(before[-2].op_str == "rbx, rax" and after[0].mnemonic == "jmp" and
                  after[0].operands[0].imm == 0x196bef1, "Result landing pad")
            start = 2
        elif role == "iter" and after[0].mnemonic == "sub":
            check(after[0].op_str == "r12, r13" and after[3].mnemonic == "shr" and
                  after[3].op_str == "r12, 5", "remaining 32-byte elements")
            count = 4
    detail["context"] = [dict(pc=hex(v.address), op=v.mnemonic+" "+v.op_str, raw=v.bytes.hex())
                         for v in before[-start:]+after[:count]]
    return detail
