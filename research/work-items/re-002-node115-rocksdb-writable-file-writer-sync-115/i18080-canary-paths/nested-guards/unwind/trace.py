"""Compose nested #115 cleanup routes using the two call-site tables."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guards import b, body, outer, plt, show, struct, md

resume = 0x63f0a50
inner = body(0x14003b0, 0x604c900, 2983)
inner.update(body(0x1400404, 0x604c828, 205))
outer.update(body(0x14007cc, 0x60527a6, 87))


def table(fde, start, code):
    cie = fde+4-struct.unpack_from('<I', b, fde+4)[0]
    assert cie == 0x13d7108 and b[fde+16] == 4
    p = fde+17+struct.unpack_from('<i', b, fde+17)[0]
    assert b[p:p+3] == bytes.fromhex('ffff01') and b[p+3] < 128
    raw = b[p+4:p+4+b[p+3]]
    print('LSDA', hex(p), b[p:p+4].hex()+raw.hex())
    fields = []
    v = shift = 0
    for x in raw:
        v |= (x & 127) << shift
        if x < 128:
            fields.append(v)
            v = shift = 0
        else:
            shift += 7
    assert not shift and len(fields) % 4 == 0
    pads = {}
    for k in range(0, len(fields), 4):
        off, length, pad, action = fields[k:k+4]
        assert action == 0
        for pc, i in code.items():
            if i.mnemonic == 'call' and start+off <= pc < start+off+length:
                assert pc+i.size <= start+off+length and pc not in pads
                pads[pc] = start+pad if pad else None
                print(hex(pc), i.bytes.hex(), i.op_str, '->', hex(pads[pc] or 0))
    return pads


def endpoints(code, entry, guard):
    # Explore both sides of cleanup tests. Calls other than the two
    # terminal imports are assumed to return normally.
    todo = [(entry, None)]
    visited = set()
    ends = set()
    while todo:
        pc, mismatch = todo.pop()
        if (pc, mismatch) in visited:
            continue
        visited.add((pc, mismatch))
        i = code[pc]
        if i.mnemonic == 'call' and i.op_str in (hex(plt), hex(resume)):
            ends.add((mismatch, i.op_str))
            continue
        assert i.mnemonic != 'ret'
        if i.mnemonic.startswith('j'):
            target = i.operands[0].imm
            if pc == guard:
                assert i.mnemonic == 'jne' and mismatch is None
                todo.append((target, True))
                mismatch = False
            else:
                todo.append((target, mismatch))
            if i.mnemonic == 'jmp':
                continue
        todo.append((pc+i.size, mismatch))
    assert ends == {(True, hex(plt)), (False, hex(resume))}
    return {pc for pc, _ in visited}, dict(ends)


a = table(0x14003b0, 0x604c900, inner)
z = table(0x1400794, 0x6052800, outer)
assert z[0x60528a6] is None
assert z[0x60528d3] == z[0x60528ef] == 0x60529e2
sites = (0x604cc83, 0x604d1a0, 0x604d1ea)
assert {a[s] for s in sites} == {0x604d45f}
results = {}
assert len(a) == 23 and len(set(a.values())) == 10
for code, pads, guard, load, slot in [
        (inner, set(a.values()), 0x604c8ab, 0x604c89a, '0x1d8'),
        (outer, {z[0x60528ef]}, 0x60527e9, 0x60527db, '0x28')]:
    assert code[load].op_str == f'rax, qword ptr [rsp + {slot}]'
    sub = code[load+code[load].size]
    assert sub.mnemonic == 'sub' and sub.op_str == 'rax, qword ptr fs:[0x28]'
    assert sub.address+sub.size == guard
    union = set()
    for pad in sorted(pads):
        route, outcomes = endpoints(code, pad, guard)
        results[guard] = outcomes
        assert {load, sub.address, guard} <= route
        union.update(route)
    print('checked pads', len(pads), 'guard', hex(guard))
    for pc in sorted(union):
        show(code[pc])
try:
    endpoints(inner, a[sites[0]], 0x604d090)
except AssertionError:
    print('substitution of hot guard rejected')
else:
    raise RuntimeError('wrong guard accepted')

jmp, index, tail = md.disasm(b[resume-4096:resume-4080], resume)
show(jmp)
show(index)
got = resume + jmp.size + jmp.operands[0].mem.disp
pos = 0x16a8b0 + index.operands[0].imm * 24
offset, info, add = struct.unpack_from('<QQq', b, pos)
assert offset == got == 0x64ee178 and info == (6 << 32) + 7 and not add
name = 0x3af0 + struct.unpack_from('<I', b, 0x340+6*24)[0]
assert b[name:name+15] == b'_Unwind_Resume\0'
print(hex(pos), b[pos:pos+24].hex(), hex(name), b[name:name+15])
for inner_ok in (False, True):
    for outer_ok in (False, True):
        path = [results[0x604c8ab][not inner_ok]]
        if path[-1] == hex(resume):
            path.append(results[0x60527e9][not outer_ok])
        print('inner_ok', inner_ok, 'outer_ok', outer_ok, path)
