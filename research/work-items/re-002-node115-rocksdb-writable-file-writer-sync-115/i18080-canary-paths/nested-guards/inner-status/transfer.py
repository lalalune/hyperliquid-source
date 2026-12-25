"""RE-001 #18080: static SyncInternal status transfer to Sync's writer."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guards import body, outer, cs, show, plt

inner = body(0x14003b0, 0x604c900, 2983)
sites = {0x604cc83: 0x604cc66, 0x604d1a0: 0x604d183,
         0x604d1ea: 0x604d1d0, 0x604d3aa: 0x604d390}
copies = {0x604cc9c: 0x604cc86, 0x604d1f8: 0x604d1ec}
assert inner[0x604c912].op_str == 'rbp, rdi'
show(inner[0x604c912])
for site, start in sites.items():
    setup = [i for pc, i in inner.items() if start <= pc <= site]
    reg = 'rcx' if site == 0x604d1ea else 'rax'
    assert setup[0].mnemonic == 'lea' and setup[0].op_str == f'{reg}, [rsp + 0xc0]'
    assert setup[-1].mnemonic == 'call'
    assert any(i.mnemonic == 'mov' and i.op_str == f'rdi, {reg}' for i in setup)
    for i in setup:
        show(i)
for dest, start in copies.items():
    assert inner[start].mnemonic == 'movzx'
    assert inner[start].op_str == 'eax, word ptr [rsp + 0xc0]'
    assert inner[dest].mnemonic == 'mov' and inner[dest].op_str == 'word ptr [rbp], ax'
    for pc, i in inner.items():
        if start <= pc <= dest:
            show(i)
            if pc != start:
                assert not {'rax', 'eax', 'ax', 'al'} & {i.reg_name(r) for r in i.regs_access()[1]}


def returns(omit=None):
    todo, visited, results = [(0x604c900, ())], set(), set()
    while todo:
        pc, events = todo.pop()
        if (pc, events) in visited:
            continue
        visited.add((pc, events))
        i = inner[pc]
        if pc in sites or pc in sites.values() or pc in copies.values() or pc in copies:
            if pc != omit:
                events += (pc,)
                assert len(events) <= 4
        if i.mnemonic == 'ret':
            results.add(events)
            continue
        if i.mnemonic == 'call' and i.op_str == hex(plt):
            continue
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE:
                if i.reg_name(op.mem.base) == 'rbp' and op.mem.disp == 0:
                    assert pc in copies
        if i.group(cs.CS_GRP_JUMP):
            todo.append((i.operands[0].imm, events))
            if i.mnemonic == 'jmp':
                continue
        todo.append((pc+i.size, events))
    return results


expected = {(start, site, copies[dest], dest) for site, start in sites.items()
            for dest in [0x604cc9c if site == 0x604cc83 else 0x604d1f8]}
assert returns() == expected
for row in sorted(expected):
    print('RET via', *(hex(pc) for pc in row))
for dest in copies:
    assert returns(dest) != expected
    print('missing transfer rejected', hex(dest))

for pc, i in outer.items():
    if 0x60528e3 <= pc <= 0x6052981 or 0x60529a0 <= pc <= 0x60529cc:
        show(i)
assert outer[0x60528e3].op_str == 'rdi, [rsp + 0x10]'
assert outer[0x60528ef].op_str == '0x604c900'


def follow(word, old, new, fault=None):
    # Only the status-move suffix. Treat unspecified register contents as unknown.
    stack = bytearray(32)
    stack[8] = old
    stack[16:18] = word.to_bytes(2, 'little')
    stack[24] = new
    regs, writes, calls = {}, [], []
    pc = 0x60528f4
    z = None
    while pc != 0x6052875:
        i = outer[pc]
        pc += i.size
        ops = i.operands

        def reg(op):
            name = i.reg_name(op.reg)
            return {'ax': 'eax', 'al': 'eax', 'dx': 'edx', 'dl': 'edx',
                    'rdx': 'edx', 'rax': 'eax'}.get(name, name)

        def value(op):
            if op.type == cs.CS_OP_IMM:
                return op.imm
            if op.type == cs.CS_OP_REG:
                return regs[reg(op)] & ((1 << (8*op.size))-1)
            assert i.reg_name(op.mem.base) == 'rsp'
            off = op.mem.disp + int(i.address == fault)
            return int.from_bytes(stack[off:off+op.size], 'little')

        if i.mnemonic in ('mov', 'movzx', 'xor'):
            a, b = ops
            if i.mnemonic == 'xor':
                assert a.reg == b.reg
                v = 0
                z = True
            else:
                v = value(b)
            if a.type == cs.CS_OP_REG:
                regs[reg(a)] = v
            else:
                base, off = i.reg_name(a.mem.base), a.mem.disp
                if base == 'rsp':
                    stack[off:off+a.size] = v.to_bytes(a.size, 'little')
                elif base == 'rbp':
                    writes.append((off, v))
                else:
                    assert base == 'rbx'
                    if off == 8:
                        assert v == (new if writes == [(0x89, 1)] else 0)
        elif i.mnemonic == 'test':
            z = (value(ops[0]) & value(ops[1])) == 0
        elif i.mnemonic in ('je', 'jne', 'jmp'):
            if i.mnemonic != 'jmp':
                assert z is not None
            if i.mnemonic == 'jmp' or z == (i.mnemonic == 'je'):
                pc = ops[0].imm
        elif i.mnemonic == 'call':
            assert i.op_str == '0x63f0dc0'
            if i.address == 0x6052939:
                assert not writes and regs["rdi"] == old
            else:
                assert i.address == 0x6052870 and writes == [(0x88, 0)] and regs["rdi"] == new
            calls.append(regs['rdi'])
            regs.clear()
            z = None
        else:
            assert i.mnemonic == 'nop'
    assert calls == ([1] if old else []) + ([2] if new and writes == [(0x88, 0)] else [])
    return writes


show(outer[0x6052870])
for old in (0, 1):
    for new in (0, 2):
        for high in (0, 255):
            for low in range(256):
                assert follow(high*256+low, old, new) == ([(0x89, 1)] if low else [(0x88, 0)])
        print('old/new pointer tokens', old, new, '512/512 code/subcode pairs')
        for pc in (0x60528f6, 0x605294d):
            changed = follow(0xff00, old, new, pc) != [(0x88, 0)]
            assert changed == (pc == 0x60528f6 or bool(old))
            print('shifted load', hex(pc), 'changed writer store', changed)
