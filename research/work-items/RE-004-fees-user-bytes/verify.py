"""RE-004 #3913. Static comparison of FeeTracker bin visitors and the rejecting tuple path."""
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
second = runpy.run_path(str(HERE.parent / 'RE-004-fees-user-insertion/census.py'))
first = second['old']
target, pretty, span, refs, calls = [second[k] for k in ('target', 'pretty', 'span', 'refs', 'calls')]
TLS = -0x450
# Reviewed destination hypotheses in object RELA order. None denotes RandomState TLS.
DEST = {
    0x1a4fdc0: [
        0x531460, 0x64e38c0, 0x531460, 0x2a61a40, 0x2b4c770, 0x641ccb0, 0x18aa740, 0x641ccb0,
        0x2b537f0, 0x2a60860, 0x64dfca8, 0x2a600b0, 0x18884a0, 0x18aa740, 0x2a62c30, 0x2a600b0,
        0x641f9b0, 0x64df848, 0x641f9f8, 0x64df848, 0x641f9c8, 0x64df848, 0x641f9c8, 0x64df520,
        0x641f9e0, 0x64df848, 0x641f9b0, 0x64df520, 0x641f9f8, 0x64df520, 0x18884a0, 0x18884a0,
        0x18aa740, 0x18884a0, 0x63f0a50, 0x64df4c0,
    ],
    0x264df50: [
        0x6435090, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120,
    ],
    0x30809c0: [
        0x672b7c, 0x64e38c0, 0x672b7c, 0x45dd510, 0x470bc90, 0x64622f0, 0x3032f10, 0x64622f0,
        0x46fb490, 0x45b93b0, 0x64dfca8, 0x45b30c0, 0x300fc10, 0x3032f10, 0x45e3d40, 0x45b30c0,
        0x6464f60, 0x64df848, 0x6464fa8, 0x64df848, 0x6464f78, 0x64df848, 0x6464f78, 0x64df520,
        0x6464f90, 0x64df848, 0x6464f60, 0x64df520, 0x6464fa8, 0x64df520, 0x300fc10, 0x300fc10,
        0x3032f10, 0x300fc10, 0x63f0a50, 0x64df4c0,
    ],
    0x3804820: [
        0x646c650, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740,
    ],
    0x2b537f0: [
        None, 0x2a34bd0, 0x64df480, None, 0x26a0430, 0x644a810, 0x644a810, 0x64df508,
        0x264df50, 0x2b6e540, 0x26f4ab0, 0x2abf0b0, 0x2abf0b0, 0x64df480, 0x18be070, 0x64df4a0,
        0x23136f0, 0x64df4a0, 0x642e2b8, 0x64df520, 0x64df498, 0x64df498, 0x64459b0, 0x6445938,
        0x64df520, 0x2a34910, 0x64df4c0, 0x2a98110, 0x64df4c0, 0x23136f0, 0x64df4a0, 0x63f0a50,
        0x64df4c0, 0x2ac87c0, 0x63f0a50, 0x64df4c0,
    ],
    0x46fb490: [
        None, 0x3ee6130, 0x64df480, 0x648f9c8, 0x648f9c8, 0x64df508, 0x3804820, 0x4717440,
        0x3ec9b40, 0x46ec970, 0x64df480, 0x3046410, 0x64df4a0, 0x3d95c80, 0x64df4a0, None,
        0x3f11000, 0x6473f88, 0x64df520, 0x64df498, 0x64df498, 0x647a820, 0x647a910, 0x64df520,
        0x3ed7fa0, 0x64df4c0, 0x46e99c0, 0x64df4c0, 0x3d95c80, 0x64df4a0, 0x63f0a50, 0x64df4c0,
        0x46eef00, 0x63f0a50, 0x64df4c0,
    ],
}

FAMILIES = [
    (first, 0x1a4fdc0, 0x2b537f0, 1469, 0x264df50, 0x2b53bc6, 0x26a13d0, 0x5f3f54),
    (second, 0x30809c0, 0x46fb490, 1389, 0x3804820, 0x46fb803, 0x38db600, 0x7a0390),
]


def decode(data, va):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ops = list(cs.disasm(data, va))
    assert sum(i.size for i in ops) == len(data)
    return ops


def positions(ops):
    return {op.address: n for n, op in enumerate(ops, 1)}


def instruction(op, index):
    if op.mnemonic.startswith('j'):
        return op.mnemonic + ' #' + str(index[op.operands[0].imm])
    if op.mnemonic == 'nop':
        return 'nop'
    if 'rip' in op.op_str:
        return op.mnemonic + ' ' + re.sub(r'\[rip[^\]]*\]', '[%#x]' % (
            op.address + op.size + op.disp), op.op_str)
    return (op.mnemonic + ' ' + op.op_str).strip()


def compare_visitors(va, source, native):
    # Ordinals are one-based. Keep branch targets, operand widths and all stack offsets.
    left, right = positions(source), positions(native)
    src = [instruction(m, left) for m in source]
    dst = [instruction(m, right) for m in native]
    a = va == 0x2b537f0
    assert len(src) == len(dst) == (294 if a else 283)
    assert dst[11:17] == ['sub rax, rbx', 'cmp rax, 0x1084', 'mov r14d, 0x1084',
                          'cmovb r14, rax', 'test rbx, rbx', 'cmove r14, rbx']
    diff, cur = ('r15', 'rbx') if a else ('rbx', 'r12')
    assert src[11:17] == [f'sub {diff}, {cur}', f'test {cur}, {cur}', f'cmove {diff}, {cur}',
                          f'cmp {diff}, 0x1084', 'mov r14d, 0x1084', f'cmovb r14, {diff}']
    # min(0,L)=0 and L>0. Testing the uncapped selected length gives the same ZF.
    tests = (24, 51) if a else (24,)
    for n in tests:
        assert src[n-1] == f'test {diff}, {diff}' and dst[n-1] == 'test r14, r14'
    changes = []
    for i, (x, y) in enumerate(zip(src, dst, strict=True), 1):
        if x != y:
            changes.append([i, x, y])
        if i in tests or 12 <= i <= 17:
            continue
        mapping = {}
        if a:
            if 8 <= i <= 61:
                mapping = {'r12': 'r13'}
                if i <= 11:
                    mapping['r15'] = 'rax'
                if 19 <= i <= 23 or 49 <= i <= 50:
                    mapping['r13'] = 'r15'
            if 62 <= i <= 149:
                mapping = {'r12': 'r15', 'r15': 'r12'}
        else:
            if 8 <= i <= 53:
                mapping = {'r13': 'r12', 'r12': 'rbx', 'rbp': 'r13'}
                if i <= 11:
                    mapping['rbx'] = 'rax'
            if i == 54:
                assert x == 'mov r15, qword ptr [r13 + 0x10]'
                assert y == 'mov r12, qword ptr [r12 + 0x10]'
                continue
            if 55 <= i <= 135:
                mapping = {'r12': 'rbx', 'r12d': 'ebx', 'r15': 'r12', 'rbx': 'r15', 'ebx': 'r15d'}
        actual = re.sub(r'\b\w+\b', lambda m: mapping.get(m[0], m[0]), x)
        assert actual == y, (i, x, y, actual)
    return changes


def lsda_rows(data, ops):
    # Both LSDAs have a short ULEB call-site table and identical action/type tail.
    assert data[:4] == bytes.fromhex('ff9b6d01')
    index = positions(ops)
    start = ops[0].address
    index[ops[-1].address + ops[-1].size] = len(ops)+1
    pos = 5
    def number():
        nonlocal pos
        result = shift = 0
        while True:
            assert pos < len(data), 'truncated LSDA'
            b = data[pos]
            pos += 1
            result |= (b & 127) << shift
            if b < 128:
                return result
            shift += 7
    rows = []
    while pos < 5 + data[4]:
        lo, size, pad, action = number(), number(), number(), number()
        rows.append([index[start+lo], index[start+lo+size], index[start+pad] if pad else None, action])
    assert pos == 5 + data[4]
    return rows, data[pos:].hex()


def frames(u, s, frame, tools, source, native):
    extra = {}
    if frame['start'] in (0x1a4fdc0, 0x30809c0):
        return second['support']['frame_check'](u, s[2], s[0], frame, tools, second['common']['unwind'])
    def unwind(f, obj, cie, lsda, tools):
        read = tools[0]
        lv = f['fde']+17
        lv += struct.unpack('<i', read(lv, 4))[0]
        linked = read(lv, len(lsda))
        rows = lsda_rows(lsda, source)
        assert rows == lsda_rows(linked, native)
        extra.update(object_lsda=lsda.hex(), call_sites=rows[0], lsda_diff=[
            i for i, (x, y) in enumerate(zip(lsda, linked)) if x != y])
        return second['common']['unwind'](f, obj, cie, linked, tools)
    info = second['support']['frame_check'](u, s[2], s[0], frame, tools, unwind)
    return {**info, **extra}


def record(item, va, size, visitor, fs, tools):
    read, got, dyn, dynname = tools
    u, s = item
    frame = fs.range_of(va)
    assert (frame['start'], frame['end']) == (va, va+size)
    code = span(u, s)
    assert s[1] == 2 and s[3] == 0 and code == u[1][s[2]] and len(code) == size
    raw = read(va, size)
    src, dst = decode(code, va), decode(raw, va)
    assert len(src) == len(dst)
    linked = bytearray(code)
    fields, mask = [], set()
    for (o, k, add, sym), addr in zip(refs(u, s[2]), DEST[va], strict=True):
        name = sym[0] or u[0][sym[2]]['name']
        assert code[o:o+4] == bytes(4)
        i, = [i for i, op in enumerate(src) if op.address <= va+o < op.address+op.size]
        m, t = src[i], dst[i]
        assert o == m.address-va+m.size-4 and t.size >= 5
        q = t.address-va+t.size-4
        mask.update(range(o-(3 if k == 22 else 0), o+4))
        field = dict(offset=o, kind=k, addend=add, symbol=name, destination=addr, target_offset=q)
        if k == 22:
            assert 'RandomState3new4KEYS' in name and addr is None and add == -4
            assert t.bytes[-4:] == struct.pack('<i', TLS)
            # Source and target use different registers. Preserve the source register.
            prefix = bytes(linked[o-3:o])
            after = {b'\x4c\x8b\x2d': b'\x49\xc7\xc5', b'\x4c\x8b\x3d': b'\x49\xc7\xc7',
                     b'\x48\x03\x3d': b'\x48\x8d\xbf'}[prefix]
            linked[o-3:o+4] = after+struct.pack('<i', TLS)
            assert second['byte_progress'].relaxation_bytes(code, linked, o, k, 'gottpoff-ie-le')
            field['tls_offset'] = TLS
        else:
            assert k in (2, 4, 9) and addr is not None
            assert struct.unpack_from('<i', raw, q)[0] == addr+add-va-q
            struct.pack_into('<i', linked, o, addr+add-va-o)
            if k == 4:
                assert t.mnemonic == 'call' and t.operands[0].imm == addr
                if addr != 0x63f0a50:
                    assert fs.range_of(addr)['start'] == addr
            if k == 9:
                assert got['address'] <= addr < got['address']+got['size']
                field['dynamic'] = dyn[addr]
                if addr == 0x64df508:
                    assert dyn[addr] == (6, 7, 0) and dynname(7) == name == 'memcpy'
                if addr in first['SLOTS']:
                    assert dyn[addr] == (8, 0, first['SLOTS'][addr])
        fields.append(field)
    placed = decode(bytes(linked), va)
    differences = [i for i, (x, y) in enumerate(zip(code, raw)) if x != y]
    outside = [i for i in differences if i not in mask]
    if visitor:
        assert len(outside) == (281 if va == 0x2b537f0 else 383)
        changes = compare_visitors(va, placed, dst)
    else:
        assert not outside and linked == raw
        changes = []
    unwind = frames(u, s, frame, tools, placed, dst)
    return dict(frame=frame, symbol=s[0], object_hex=code.hex(), target_hex=raw.hex(),
                object_sha256=pretty.sha(code), target_sha256=pretty.sha(raw), raw_equal=size-len(differences),
                outside_fields=outside, instruction_count=len(dst), fields=fields, unwind=unwind,
                instruction_changes=changes, placed_equal=linked == raw)


def text(op):
    return (op.mnemonic+' '+op.op_str).strip()


def normal_edges(ops, decisions, stop=None, entry=None):
    # Fallthrough after calls is conservative, even for divergent panic calls.
    by_pc = {op.address: op for op in ops}
    todo, seen = [entry or ops[0].address], set()
    while todo:
        pc = todo.pop()
        if pc == stop or pc in seen or pc not in by_pc:
            continue
        seen.add(pc)
        op = by_pc[pc]
        if op.mnemonic in ('ret', 'ud2', 'int3'):
            continue
        if op.mnemonic.startswith('j'):
            assert op.operands[0].type == capstone.x86.X86_OP_IMM
            if decisions.get(pc, True):
                todo.append(op.operands[0].imm)
            if op.mnemonic == 'jmp' or decisions.get(pc, False):
                continue
        todo.append(pc + op.size)
    return seen


def reject_path(read, dyn, p, v, n, h, err, fmt, literal):
    parent = decode(read(p, 2433), p)
    i = positions(parent)[p+0x548]-1
    assert [text(o) for o in parent[i-5:i+1]] == [
        'mov qword ptr [rsp + 0x98], rax', 'mov qword ptr [rsp + 0xa0], r9',
        'mov qword ptr [rsp + 0xa8], 0', 'lea rsi, [rsp + 0x98]', 'mov rbx, rdi', f'call {v:#x}']
    helper = decode(read(h, 126), h)
    assert not any(o.mnemonic.startswith('j') for o in helper)
    assert [text(o) for o in helper[2:7]] == [
        'mov rbx, rdi', 'movzx eax, sil', 'mov qword ptr [rsp + 0x40], rax',
        'mov byte ptr [rsp + 0x38], 1', 'add rdi, 0x20']
    assert [text(o) for o in helper[-6:]] == [
        f'call {DEST[h][-1]:#x}', 'mov qword ptr [rbx + 0x18], 2', 'mov rax, rbx',
        'add rsp, 0x50', 'pop rbx', 'ret']
    assert read(0x44f07a, 30) == b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
    assert dyn[DEST[h][0]+24] == (8, 0, fmt)
    formatter = decode(read(fmt, 25), fmt)
    assert formatter[3].address+formatter[3].size+formatter[3].disp == literal
    assert text(formatter[4]) == 'mov edx, 0x11' and read(literal, 17) == b'a tuple of size 2'
    ops = decode(read(v, n), v)
    j, = [j for j, op in enumerate(ops) if text(op) == f'call {h:#x}']
    tag, count = ('r13', 'r14') if v == 0x2b537f0 else ('r15', 'r12')
    assert [text(o) for o in ops[j-2:j+4]] == [
        'movzx esi, byte ptr [rbx]', 'lea rdi, [rsp + 0xc8]', f'call {h:#x}',
        f'mov {tag}, qword ptr [rsp + 0xe0]', f'cmp {tag}, 2', f'je {err:#x}']
    counter = [o for o in ops[:j] if text(o).startswith(f'mov {count}, qword ptr') and '+ 0x10]' in text(o)]
    assert len(counter) == 1
    assert text(ops[j-4]) == f'cmp {count}, -1' and ops[j-3].mnemonic == 'je'
    assert text(ops[j-6]) == 'cmp rbx, qword ptr [rsp + 0x68]' and ops[j-5].mnemonic == 'je'
    k = positions(ops)[err]-1
    assert [text(o) for o in ops[k+6:k+11]] == [
        'mov rbx, qword ptr [rsp]', 'movups xmmword ptr [rbx + 0x18], xmm1',
        'movups xmmword ptr [rbx + 8], xmm0', 'movabs rax, 0x8000000000000000', 'mov qword ptr [rbx], rax']
    hash_fn, insert = (0x2b6e540, 0x26f4ab0) if v == 0x2b537f0 else (0x4717440, 0x3ec9b40)
    sites = {o.address for o in ops if text(o) in (f'call {hash_fn:#x}', f'call {insert:#x}')}
    assert len(sites) == 2
    branch = ops[j+3].address
    overflow = ops[j-3].operands[0].imm
    # Empty/exhausted iteration joins the same move block with a sentinel in
    # a callee-saved register. Check all possible reaching definitions at that use.
    test, = [i for i, o in enumerate(ops) if text(o) == f'cmp {tag}d, 2']
    assert ops[test+1].mnemonic == 'je'
    empty = ops[test+1].address
    normal = normal_edges(ops, {branch: True, empty: True, ops[j-3].address: False})
    setters = [o for o in ops if o.address in normal and o.address <= ops[test].address
               and any(o.reg_name(reg).rstrip('dwb') == tag for reg in o.regs_access()[1])]
    assert [text(o) for o in setters[-2:]] == [f'mov {tag}d, 2', f'mov {tag}, qword ptr [rsp + 0xe0]']
    sentinel = setters[-2].address
    decisions = {branch: True, ops[j-3].address: False}
    assert empty not in normal_edges(ops, decisions, stop=sentinel)
    # Only the sentinel can reach the empty test. The tuple result exits via err.
    assert empty not in normal_edges(ops, decisions, entry=ops[j+1].address)
    assert empty in normal_edges(ops, decisions, stop=ops[j].address)
    assert ops[j].address not in normal_edges(ops, {**decisions, empty: True, ops[j-5].address: True})
    assert not sites & normal_edges(ops, {**decisions, empty: True}, stop=ops[j].address)
    assert sites <= normal_edges(ops, {branch: True, empty: False})
    assert not sites & normal_edges(ops, {branch: True, empty: True, ops[j-5].address: True})
    assert ops[j-3].address not in normal_edges(ops, {branch: True, empty: True}, stop=counter[0].address)
    assert not sites & normal and err in normal and ops[j].address in normal and overflow not in normal
    assert sites <= normal_edges(ops, {branch: False, empty: False})
    assert sites <= normal_edges(ops, {branch: False, empty: False}, entry=ops[j].address)
    assert overflow in normal_edges(ops, {branch: True})
    return dict(parent_call=p+0x548, tuple_call=ops[j].address, tag_store=h+109, error_branch=branch, empty_branch=empty,
                overflow=overflow, error=err, excluded_sites=sorted(sites), normal_instructions=len(normal),
                formatter=fmt, literal=literal)


def checked(run, fs, tools):
    read, _, dyn, _ = tools
    records = []
    for api, p, v, n, h, err, fmt, literal in FAMILIES:
        defs, names = api['objects'](run)
        parent, = [key for key in defs if all(t in key for t in ('Pairs', 'any_inner', 'FeeUserState'))]
        visitor = names[v]
        assert 'SeqDeserializer' in visitor and 'Copied' in visitor
        u, s = defs[visitor]
        child, = [t[0] for _, _, _, t in refs(u, s[2]) if 'TupleVisitor' in t[0]]
        outer = record(defs[parent], p, 2433, False, fs, tools)
        row = record(defs[visitor], v, n, True, fs, tools)
        helper = record(defs[child], h, 126, False, fs, tools)
        assert any(f['symbol'].removeprefix('.text.') == visitor and f['destination'] == v for f in outer['fields'])
        assert any(f['symbol'] == child and f['destination'] == h for f in row['fields'])
        assert row['unwind']['lsda_diff'] == ([] if api is first else [6, 10, 16, 18])
        row['path'] = reject_path(read, dyn, p, v, n, h, err, fmt, literal)
        records.extend([outer, row, helper])
    return records


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    records = checked('a', fs, tools)
    assert records == checked('b', fs, tools)
    for r in records:
        frame = r['frame']
        print(hex(frame['start']), hex(frame['end']), 'FDE', hex(frame['fde']), r['raw_equal'], 'raw equal,',
              len(r['fields']), 'fields,', len(r['outside_fields']), 'outside, placed equal', r['placed_equal'])
        if 'path' in r:
            print('instructions', r['instruction_count'], 'changed operands/order', len(r['instruction_changes']),
                  'LSDA differences', r['unwind']['lsda_diff'], 'call-site rows', len(r['unwind']['call_sites']))
            print('normal CFG', r['path']['normal_instructions'], 'excluded',
                  [hex(x) for x in r['path']['excluded_sites']])
    read, _, dyn, _ = tools
    for api, p, v, n, h, err, fmt, literal in FAMILIES:
        assert target.callers(img, fs, v) == [p]
        assert (p+0x548, v) in calls(img, fs, p)
        path = reject_path(read, dyn, p, v, n, h, err, fmt, literal)
        for at in [p+0x53a, h+113, path['error_branch']+1, err+0x39, literal, 0x44f07b]:
            def corrupt(addr, size):
                buf = bytearray(read(addr, size))
                if addr <= at < addr+size:
                    buf[at-addr] ^= 1
                return bytes(buf)
            try:
                reject_path(corrupt, dyn, p, v, n, h, err, fmt, literal)
            except (AssertionError, KeyError, ValueError):
                continue
            raise AssertionError(hex(at))
    print('two builds agree, 12 path corruptions rejected, 4 counterfactual paths to insertion')
    out = HERE/'comparisons.json'
    data = json.dumps(dict(target_sha256=target.SHA256, records=records), indent=2)+'\n'
    if sys.argv[1:] == ['--write']:
        out.write_text(data)
    assert out.read_text() == data


if __name__ == '__main__':
    main()
