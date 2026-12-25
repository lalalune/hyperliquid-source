# SPDX-License-Identifier: MIT
"""Recover restart release arguments and register-call destinations."""
from collections import defaultdict
from pathlib import Path
from hashlib import sha256
from subprocess import check_output
import sys
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_RIP

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "restart-owner-flow"))
from flow import Image, graph, owners, digest, node

slot = 0x64df4a0
high = 1 << 63
mask = (1 << 64)-1
# offsets relative to either owner: slice entry, cursor register, index stride,
# count displacement, allocation unit, skip destination
cases = {
    631: (617, "r14", 0, -8, 1, 608),
    785: (752, "rax", 24, 8, 1, 788),
    1240: (1200, "rax", 32, 0, 24, 1243),
    2191: (2169, "r14", 0, -8, 96, 2160),
    2467: (2445, "rbx", 0, -8, 96, 2432),
    2539: (2525, "rbx", 0, -8, 1, 2512),
}
aliases = {"rbx": {"rbx","ebx","bx","bh","bl"},
           "r12": {"r12","r12d","r12w","r12b"},
           "r13": {"r13","r13d","r13w","r13b"}}


def definition(ins, pred, pc, register):
    todo = list(pred[pc])
    found, seen = set(), set()
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        i = ins[p]
        if aliases[register] & {i.reg_name(r) for r in i.regs_access()[1]}:
            found.add(p)
        else:
            assert pred[p], ("undefined", register, p)
            todo.extend(pred[p])
    assert len(found) == 1, found
    return ins[found.pop()]


def evaluate(block, case, count, index):
    start, cursor, stride, disp, unit, skip = case
    base, stack, data = 0x100000, 0x200000, 0x300000
    field = base+stride*index+disp
    memory = {field: count, field+8: data, stack+96: index}
    regs = {cursor:base, "rsp":stack, "r12":high}
    zero = None
    for i in block:
        op = i.mnemonic
        dst = i.op_str.split(", ")[0]
        src = i.operands[-1]
        if op in ("mov","lea"):
            assert src.type == X86_OP_MEM and src.size == 8 and i.operands[0].size == 8
            m = src.mem
            addr = regs[i.reg_name(m.base)]+m.disp
            if m.index:
                addr += regs[i.reg_name(m.index)]*m.scale
            regs[dst] = memory[addr] if op == "mov" else addr & mask
        elif op == "shl":
            regs[dst] = (regs[dst] << src.imm) & mask
            zero = None
        elif op == "add":
            regs[dst] = (regs[dst]+(regs[i.reg_name(src.reg)] if src.type == X86_OP_REG else src.imm)) & mask
            zero = None
        elif op == "xor":
            assert i.op_str == "edx, edx"
            regs["rdx"] = 0
            zero = True
        elif op in ("cmp","test"):
            rhs = regs[i.reg_name(src.reg)]
            zero = (regs[dst] == rhs) if op == "cmp" else (regs[dst] & rhs == 0)
        elif op in ("je", "jne"):
            assert zero is not None and src.imm-block[0].address+start == skip
            if zero == (op == "je"):
                return None
        else:
            raise AssertionError(i.mnemonic)
    return regs["rdi"], regs["rsi"], regs["rdx"]


def check(a, body, frame, verbose):
    ins, edges, _ = graph(a, body, frame)
    pred = defaultdict(set)
    reachable, pending = set(), [0]
    while pending:
        p = pending.pop()
        if p in reachable:
            continue
        reachable.add(p)
        targets = edges[p]
        for q, _ in targets:
            pred[q].add(p)
            pending.append(q)
    calls = {p:i for p,i in ins.items() if i.mnemonic == "call" and i.operands[0].type == X86_OP_REG}
    assert set(calls) == set(cases) | {2308}
    for pc, case in cases.items():
        start, _, stride, _, unit, _ = case
        call = calls[pc]
        load = definition(ins, pred, pc, call.op_str)
        src = load.operands[1]
        assert load.mnemonic == "mov" and load.op_str.startswith(call.op_str+", ")
        assert src.size == 8 and src.type == X86_OP_MEM and src.mem.base == X86_REG_RIP
        assert not src.mem.index and load.address+load.size+src.mem.disp == slot, "slot"
        if pc == 1240:
            sentinel = definition(ins, pred, pc, "r12")
            assert sentinel.mnemonic == "movabs" and sentinel.operands[1].imm & mask == high, "sentinel"
            if verbose:
                print("sentinel", hex(sentinel.address), sentinel.bytes.hex(), sentinel.op_str)
        block = [ins[p] for p in ins if start <= p < pc]
        assert block[0].address == a+start
        for i in block:
            assert pred[i.address-a+i.size] == {i.address-a}, "alternate entry"
        if verbose:
            print("site", pc, "unit", unit, "index-stride", stride)
            for i in [load, *block, call]:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        for index in ([0,3] if stride else [0]):
            for count in (0,1,2,mask//unit if unit>1 else 4096,mask//unit+1 if unit>1 else high-1,high,high+1,mask):
                actual = evaluate(block, case, count, index)
                expected = None if count == 0 or (pc == 1240 and count == high) else (
                    0x300000, count*unit & mask, 0)
                assert actual == expected, ("arguments", pc, count)
                if verbose:
                    print(index, hex(count), actual)


def main():
    raw = node.read_bytes()
    assert sha256(raw).hexdigest() == digest
    print("RE-009 #115", digest)
    reloc = [s.split() for s in check_output(["readelf","-Wr",node], text=True).splitlines()
             if s.startswith("00000000064df4a0 ")]
    assert len(reloc) == 1 and reloc[0][1:] == ["0000000000000008","R_X86_64_RELATIVE","635de30"]
    print(reloc)
    image = Image(raw)
    for a in owners:
        frame = image.frame(a)
        body = image.body(a, frame["range"])
        print(hex(a), hex(frame["fde"]), len(body), sha256(body).hexdigest())
        check(a, body, frame, True)
        for pos in (0x24b+3, 0x301, 0x329+2, 0x4ce+3, 0x885+3, 0x999+3, 0x9c3+3):
            altered = bytearray(body)
            altered[pos] ^= 1
            try:
                check(a, bytes(altered), frame, False)
            except AssertionError as err:
                assert str(err) in ("slot", "sentinel") or err.args[0][0] == "arguments"
                print("rejected", pos, str(err))
            else:
                raise AssertionError(pos)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    main()
