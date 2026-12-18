"""Follow the delay writer's parent selection to metadata, mkdir and error conversion."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
drop = runpy.run_path(str(HERE.parent/'drop/check.py'))
Image, SHA, WORK, bp, elf, dest, cfi, lazy = (
    drop[k] for k in ('Image', 'SHA', 'WORK', 'bp', 'elf', 'dest', 'cfi', 'lazy'))
require = bp.require
DIR, UTF, STATX, CELL = 0x15020f0, 0x16815e0, 0x5c9f780, 0x64f01c0
# Full native FDE sizes, linked name fragments, LSDA lengths and native operand destinations.
BODIES = {
    0x15020f0: (210, '11ensure_dirs17h', 0, {
        64: 0x64e0938, 84: 0x64e09b0, 101: 0x64dfca8, 138: 0x64e0928, 172: 0x64e0940,
        198: 0x1500b90}),
    0x1500a60: (291, '6is_dir', 33, {
        31: 0x64e0930, 92: 0x64df508, 116: 0x150c590, 148: 0x64e0930, 171: 0x64f01d8,
        208: 0x64f01c0, 228: 0x64f01d8, 235: 0x63fe250, 242: 0x63fe278, 258: 0x64df9f0,
        273: 0x150c590, 281: 0x63f0a50, 287: 0x64df4c0}),
    0x1500b90: (115, '11ensure_dirs28', 25, {
        18: 0x15ebba0, 40: 0x64df4b0, 52: 0x431532, 62: 0x150d950, 75: 0x150c590, 97: 0x150c590,
        105: 0x63f0a50, 111: 0x64df4c0}),
    0x150c590: (209, 'drop_in_place$LT$std..io..error', 14, {
        107: 0x64df4a0, 134: 0x64df4a0, 181: 0x64df4a0, 197: 0x64df4a0, 205: 0x63f0a50}),
    0x15ebba0: (19, 'Display$GT$3fmt', 0, {
        15: 0x64df720}),
    0x150d950: (58, '10format_err', 0, {
        26: 0x64df6e8, 34: 0x14cbdd0, 54: 0x14cbe40}),
    0x14cbdd0: (110, '3msg', 12, {
        26: 0x64e00b8, 66: 0x14cc590, 98: 0x64df4a0, 106: 0x63f0a50}),
    0x14cbe40: (51, '3msg', 0, {
        23: 0x64e00b8, 37: 0x14cbfc0}),
    0x1568980: (78, '40call_once', 0, {
        62: 0x63fe330, 68: 0x64df830, 74: 0x64dffd0}),
    0x155fd80: (78, '15call_once_force', 0, {
        62: 0x63fe330, 68: 0x64df830, 74: 0x64dffd0}),
    0x5cab560: (1041, '9next_back', 0, {
        149: 0x5c8e790, 274: 0x5c8e790, 358: 0x5c8e790, 522: 0x5c8e790, 647: 0x5c8e790,
        727: 0x5c8e790, 916: 0x64c42a8, 927: 0x64df570, 934: 0x948f0b, 941: 0x64c42c0,
        952: 0x64df730, 959: 0x64c4290, 972: 0x64df570, 982: 0x64c42a8, 993: 0x64df570,
        1006: 0x64c42a8, 1017: 0x64df570, 1024: 0x64c4278, 1037: 0x64df570}),
    0x5c8e8c0: (598, '7as_path', 0, {
        231: 0x5c8e790, 327: 0x5c8e790, 492: 0x5c8e790, 564: 0x64c36f0, 578: 0x64df570,
        585: 0x64c3738, 594: 0x64df570}),
    0x5c8e790: (291, '25parse_next_component_back', 0, {
        40: 0x64c3720, 55: 0x64df570, 275: 0x64c3708, 287: 0x64df570}),
    0x16815e0: (503, '9from_utf8', 0, {
        46: 0x46ebe7}),
    0x5c8f4c0: (3615, '10DirBuilder7__create', 73, {
        166: 0x64e0938, 193: 0x64e0938, 359: 0x5ca6120, 408: 0x64e0938, 495: 0x64e0938,
        531: 0x64e09b0, 658: 0x64e0938, 680: 0x64e09b0, 712: 0x64e0938, 988: 0x5ca6120,
        1013: 0x64e0938, 1075: 0x64e0938, 1164: 0x64e09b0, 1207: 0x64df508, 1427: 0x64c2fb8,
        1461: 0x64c2fb8, 1491: 0x64c2fb8, 1508: 0x64ec690, 1539: 0x64dffc8, 1593: 0x948184,
        1621: 0x5ca1930, 1671: 0x5c74b90, 1734: 0x5c81110, 1739: 0x5c78ed0, 1809: 0x64df508,
        1838: 0x64c2fb8, 2031: 0x64c2fb8, 2088: 0x64ec690, 2124: 0x64c2fb8, 2132: 0x64dffc8,
        2152: 0x948194, 2180: 0x5ca1930, 2231: 0x64e0930, 2273: 0x5c74b90, 2319: 0x5c74b90,
        2371: 0x64df498, 2385: 0x64df480, 2407: 0x64df498, 2523: 0x5c7f850, 2674: 0x64e0938,
        2700: 0x64e09b0, 2801: 0x64df4a0, 2839: 0x9481a4, 2905: 0x64df508, 3106: 0x64c2fb8,
        3141: 0x64c2fb8, 3158: 0x64c2fb8, 3179: 0x64ec690, 3203: 0x64dffc8, 3278: 0x5ca1930,
        3334: 0x64e0930, 3375: 0x5c74b90, 3400: 0x5c81110, 3405: 0x5c78ed0, 3455: 0x5c74b90,
        3487: 0x64df4a0, 3499: 0x5c81110, 3517: 0x5c78ed0, 3542: 0x5c74b90, 3561: 0x5c74b90,
        3569: 0x64df4c0, 3603: 0x64df4a0, 3611: 0x63f0a50}),
    0x5ca6120: (183, '9PartialEq2eq', 0, {
        66: 0x948c78, 105: 0x64df9f8, 153: 0x64df9f8}),
    0x5c81110: (48, '5mkdir0', 0, {
        17: 0x64ec690, 32: 0x64dffc8}),
    0x5c78ed0: (159, 'run_with_cstr_allocating', 16, {
        33: 0x64df718, 91: 0x64c2fb8, 105: 0x64df4a0, 147: 0x64df4a0, 155: 0x63f0a50}),
    0x5c9c810: (536, '8metadata', 0, {
        50: 0x64df508, 313: 0x5c9f780, 400: 0x64ec978, 427: 0x64df508, 443: 0x64c2fb8,
        492: 0x64df508, 500: 0x64dffc8, 519: 0x5cad670, 530: 0x5c78cd0}),
    0x5c78cd0: (178, 'run_with_cstr_allocating', 17, {
        27: 0x64df718, 88: 0x64c2fb8, 127: 0x64df4a0, 166: 0x64df4a0, 174: 0x63f0a50}),
    0x5cad670: (216, '4stat', 0, {
        35: 0x5c9f780, 111: 0x64ec978, 138: 0x64df508, 168: 0x64df508, 176: 0x64dffc8}),
    0x5c9f780: (791, '9try_statx', 33, {
        23: 0x6500088, 148: 0x64ec9a0, 180: 0x64ec9a0, 200: 0x6500088, 552: 0x64e06b8,
        567: 0x64dffc8, 592: 0x6500088, 619: 0x64ec9a0, 642: 0x64ec9a0, 677: 0x64e06b8,
        709: 0x5c74b90, 721: 0x6500088, 730: 0x6500088, 747: 0x5c74b90, 773: 0x5c74b90,
        781: 0x63f0a50, 787: 0x64df4c0}),
    0x5ca1930: (137, 'decode_error_kind', 0, {
        10: 0x948920}),
    0x5c7f850: (130, 'do_reserve_and_handle', 0, {
        78: 0x5c8b9f0, 112: 0x64df498, 126: 0x64df498}),
}
GOT = {**drop['GOT'], 0x64df6e8: (0x141e3a0, 'format_inner'),
       0x64e00b8: (0x5c8afb0, 'Backtrace7capture'), 0x64df730: (0x1680e60, '5panic')}
for slot, target in [(0x64e0938, 0x5cab560), (0x64e09b0, 0x5c8e8c0),
                     (0x64dfca8, UTF), (0x64e0928, 0x1500a60),
                     (0x64e0940, 0x5c8f4c0), (0x64e0930, 0x5c9c810)]:
    GOT[slot] = (target, BODIES[target][1])
IMPORTS = {**drop['IMPORTS'], 0x64df9f8: 'bcmp', 0x64ec690: 'mkdir',
           0x64ec978: 'stat64', 0x64ec9a0: 'statx'}
OUTSIDE = {0x14cc590: '9construct', 0x14cbfc0: '9construct',
           0x5c8b9f0: '11finish_grow', 0x5c74b90: 'drop_in_place'}
JUMPS = {0x948184: 4, 0x948194: 4, 0x9481a4: 4, 0x948c78: 6, 0x948920: 122}
SITES = {0x64c4278: (988, 47), 0x64c4290: (981, 47), 0x64c42a8: (970, 43),
         0x64c42c0: (992, 39), 0x64c36f0: (812, 39), 0x64c3738: (800, 39),
         0x64c3708: (787, 38), 0x64c3720: (785, 44),
         0x63fe278: (219, 20), 0x63fe330: (219, 49)}
LITERALS = {0x431532: b'\x0censure_dirs \xc0\x02: \xc0\0',
            0x948f0b: b'internal error: entered unreachable code',
            0x46ebe7: bytes([1]*128+[0]*66+[2]*30+[3]*16+[4]*5+[0]*11)}
PC = {*SITES, *JUMPS, *LITERALS, CELL, CELL+24, 0x63fe250, 0x64c2fb8,
      0x6500088, 0x15ebba0, 0x5c81110, 0x5cad670}


def decode(code):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(code, 0)}
    require(sum(i.size for i in ins.values()) == len(code), 'incomplete decoding')
    return ins


def operands(code):
    result = {}
    for i in decode(code).values():
        for op in i.operands:
            if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                # Capstone 5.0.7 reports a two-byte displacement for 66 0f 6f
                # with RIP addressing. Verify the full signed field in that form.
                if i.disp_size == 2:
                    require(i.size == 8 and i.bytes[:3] == bytes.fromhex('660f6f')
                            and i.bytes[3] & 0xc7 == 5 and i.disp_offset == 4
                            and struct.unpack('<i', i.bytes[4:])[0] == op.mem.disp,
                            'movdqa RIP encoding')
                else:
                    require(i.disp_size == 4, 'RIP width')
                result[i.address+i.disp_offset] = (i.address+i.size, op.mem.disp)
            if (op.type == cs.x86.X86_OP_IMM and i.mnemonic in ('call', 'jmp')
                    and not 0 <= op.imm < len(code)):
                require(i.imm_size == 4, 'branch width')
                result[i.address+i.imm_offset] = (i.address+i.size, op.imm-i.address-i.size)
    return result


def tag_paths(code):
    """Walk direct CFG edges to the sole return. Reject extra tag writers or entries."""
    ins = decode(code)
    todo, seen, incoming = [0], set(), {}
    while todo:
        off = todo.pop()
        if off in seen:
            continue
        seen.add(off)
        i = ins[off]
        require(i.mnemonic != 'call', 'unexpected UTF-8 call')
        edges = [] if i.mnemonic in ('jmp', 'ret') else [off+i.size]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.x86.X86_OP_IMM, 'indirect branch')
            edges.append(i.operands[0].imm)
        for end in edges:
            incoming.setdefault(end, set()).add(off)
            todo.append(end)
    require(incoming[5] == {4} and all(not ins[o].group(cs.CS_GRP_JUMP) for o in (0, 2, 4)),
            'result pointer initialization')
    require([o for o in seen if ins[o].mnemonic == 'ret'] == [502]
            and bytes(ins[5].bytes).hex() == '4889f8', 'return and result pointer')
    for o in seen:
        i = ins[o]
        if o != 5:
            require(not set(i.regs_access()[1]) & {cs.x86.X86_REG_RAX, cs.x86.X86_REG_EAX,
                    cs.x86.X86_REG_AX, cs.x86.X86_REG_AL, cs.x86.X86_REG_AH}, 'result pointer')
    require(incoming[494] == {465, 489} and incoming[465] == {463}
            and all(incoming[k] == {v} for k, v in [(497, 494), (498, 497), (500, 498), (502, 500)])
            and code[463:467].hex() == '31c9eb1b'
            and code[489:].hex() == 'b9010000004889085b415e415fc3', 'full tag store')
    return dict(return_offset=502, store=494, definitions={463: 0, 489: 1})


def selection(code, tag):
    # cmp [rsp], imm8 then conditional jump over the two success loads.
    width, value, branch = code[105], code[108], code[109]
    require(width in (0x80, 0x83) and code[106:108] == b'\x3c\x24'
            and branch in (0x74, 0x75) and code[110:121].hex() == '0a4c8b742408488b5c2410',
            'parent branch')
    equal = (tag & (255 if width == 0x80 else 0xffffffff)) == value
    return 'input' if equal == (branch == 0x74) else 'parent'


def data(im, va, key, base, size, bind):
    if key in LITERALS:
        expected = LITERALS[key]
    elif key in JUMPS:
        count = JUMPS[key]
        raw = im.read(va, 4*count)
        offsets = [va+x-base for x in struct.unpack(f'<{count}i', raw)]
        require(set(offsets) <= decode(im.read(base, size)).keys(), 'switch destination')
        return dict(offsets=offsets, raw=raw.hex())
    elif key in SITES:
        file = 'sync/once.rs' if key < 0x6400000 else 'path.rs'
        if key in (0x64c33b0, 0x64c3398):
            file = 'sys/sync/rwlock/futex.rs'
        if key == 0x64c3240:
            file = 'env.rs'
        path = (drop['flush']['LIB']+'std/src/'+file).encode()
        require(im.read(im.slots[va], len(path)) == path, 'panic file')
        expected = struct.pack('<QQII', 0, len(path), *SITES[key])
    elif key == 0x64c2fb8:
        return lazy['static_data'](im, va, key, None)
    elif key == 0x64c3290:
        expected = struct.pack('<4Q', 0, 24, 8, 0)
        require(va+8 not in im.slots and va+16 not in im.slots, 'OsString vtable layout')
        bind(0x5c74d40, im.slots[va])
        bind(0x5ca8b80, im.slots[va+24])
    elif key in (0x6500088, 0x64ffff0, 0x64ffff8, 0x6500000, 0x6500008):
        bss = im.secs['.bss']
        require(bss['type'] == 8 and bss['addr'] <= va < bss['addr']+bss['size']
                and va not in im.slots, 'BSS state')
        return 'zero-filled .bss'
    elif key == CELL+24:
        bind(CELL, va-24)
        expected = struct.pack('<I', 3)
    elif key in (CELL, 0x63fe250):
        cell = key == CELL
        expected = bytes(24)+struct.pack('<II', 3, 0) if cell else struct.pack('<5Q', 0, 8, 8, 0, 0)
        slots = {0: 0x1568de0} if cell else {24: 0x1568980, 32: 0x155fd80}
        require([i for i in range(0, len(expected), 8) if va+i in im.slots] == list(slots),
                'lazy slots')
        for i, native in slots.items():
            bind(native, im.slots[va+i])
    else:
        raise ValueError(hex(key))
    require(im.read(va, len(expected)) == expected, 'constant '+hex(key))
    return expected.hex()


def exception(im, va, size):
    f = im.fdes[va]
    require(bool(size) == (f['lsda'] is not None), 'LSDA presence')
    if not size:
        return None
    raw = im.read(f['lsda'], size)
    if raw[1] == 155:
        require(raw[:4] == bytes([255, 155, size-4, 1])
                and raw[5+raw[4]:] == b'\x7f'+bytes(size-6-raw[4]), 'action/filter')
    else:
        require(raw[:4] == bytes([255, 255, 1, size-4]), 'call sites')
    p = f['cie']+19
    personality = im.slots[p+struct.unpack('<i', im.read(p, 4))[0]]
    return dict(raw=raw.hex(), personality=personality)


def compare(node, suffix, initializer_edges=None):
    parent = drop['connected'](node, suffix)
    im = Image(WORK/('split-drop-report-'+suffix)/'driver')
    symbols = elf['symtab'](im.data, im.secs)
    funcs = {a: (s, n) for s, k, _, a, n in symbols if k == 2 and n}
    rel = [(o, i & 0xffffffff, i >> 32, d)
           for o, i, d in struct.iter_unpack('<QQq', im.section('.rela.text'))]
    mapping = dict(parent['output']['mapping'])
    root = parent['output']['drain']
    require(mapping[DIR] == im.slots[mapping[0x64e0028]], 'constructor edge')
    rows, groups, bindings = [], {}, {}

    def bind(x, y):
        require(mapping.setdefault(x, y) == y, 'shared target '+hex(x))
        bindings[x] = y

    def native(x, y):
        require(x == y, 'native reference')

    for t, (n, role, ls, edges) in BODIES.items():
        if t == 0x5c9a530 and initializer_edges:
            initializer_edges(node, im, mapping, bind, rel)
        a = mapping[t]
        name, length = funcs[a]
        require(role in name and n == length == node.fdes[t]['end']-t == im.fdes[a]['end']-a,
                'extent or role '+hex(t))
        raw, code = node.read(t, n), im.read(a, n)
        left, right = operands(raw), operands(code)
        fields = []
        require(left.keys() == right.keys() == edges.keys(), 'operand set')
        for p, kind, index, d in rel:
            if not a <= p < a+n:
                continue
            o = p-a
            x = edges[o]
            end, disp = right[o]
            y = a+end+disp
            require(left[o][0] == end and t+sum(left[o]) == x, 'destination')
            sym, _, _, value, _ = symbols[index]
            expected = 9 if x in GOT or x in IMPORTS else 2 if x in PC else 4
            require(kind == expected, 'kind '+hex(t)+'+'+str(o))
            bias = end-o
            if kind == 9 or x == 0x63f0a50:
                require(d == -bias, 'slot addend')
            else:
                require(value+d+bias == y, 'symbol or section addend')
            bind(x, y)
            field = dict(offset=o, kind=kind, addend=d, symbol=sym, value=value,
                         bias=bias, target=x, source=y)
            if x in GOT:
                v, hint = GOT[x]
                u = im.slots[y]
                require(node.slots[x] == v and hint in funcs[u][0] and v in node.fdes and u in im.fdes,
                        'GOT '+hex(x))
                bind(v, u)
                field.update(native=v, linked=u, callee=funcs[u][0])
            elif x in IMPORTS:
                require(node.slots[x] == im.slots[y] == IMPORTS[x] == sym, 'import '+hex(x))
            elif x == 0x63f0a50:
                field.update(native=node.unwind(x), linked=im.unwind(y))
            elif x in OUTSIDE:
                require(OUTSIDE[x] in funcs[y][0] and x in node.fdes and y in im.fdes,
                        'outside '+hex(x))
                field.update(callee=funcs[y][0], lengths=[node.fdes[x]['end']-x, funcs[y][1]])
            elif x not in BODIES:
                l = data(node, x, x, t, n, native)
                r = data(im, y, x, a, n, bind)
                if x in JUMPS:
                    require(l['offsets'] == r['offsets'], 'switch')
                elif x == 0x64c2fb8:
                    bind(l['ptr'], r['ptr'])
                    require(l == dict(r, ptr=l['ptr']), 'NUL error')
                else:
                    require(l == r, 'data')
                field.update(native=l, linked=r)
            fields.append(field)
        require([f['offset'] for f in fields] == list(edges), 'relocations')
        metric = bp.compare(code, raw, fields)
        differences = [105, 108, 109] if t == DIR else []
        require(metric['non_relocation_difference_offsets'] == differences, 'body '+hex(t))
        require(cfi(node, t) == cfi(im, a), 'CFI '+hex(t))
        tables = [exception(node, t, ls), exception(im, a, ls)]
        if ls:
            require(tables[0]['raw'] == tables[1]['raw'], 'LSDA')
            for side, table in zip(('target', 'source'), tables):
                require(table['personality'] == root['unwind'][side]['personality'], 'personality')
        row = dict(target=t, source=a, symbol=name, target_hex=raw.hex(), source_hex=code.hex(),
                   fields=fields, comparison=metric, unwind=cfi(node, t), lsda=tables)
        if t == DIR:
            require(raw[105:111].hex() == '833c2401740a' and code[105:111].hex() == '803c2400750a',
                    'tag instructions')
            row['branches'] = [[tag, selection(raw, tag), selection(code, tag)] for tag in (0, 1, 2)]
            require(row['branches'] == [[0, 'parent', 'parent'], [1, 'input', 'input'],
                                        [2, 'parent', 'input']], 'branch control')
        else:
            mask = bytearray(code)
            for o in edges:
                mask[o:o+4] = bytes(4)
            groups.setdefault((bytes(mask), tuple(edges)), []).append(t)
        if t == UTF:
            row['tags'] = tag_paths(raw)
            require(row['tags'] == tag_paths(code), 'validator control flow')
            try:
                tag_paths(code[:490]+b'\2'+code[491:])
            except ValueError:
                pass
            else:
                raise ValueError('invalid error tag survived')
        # A wrong low bit in any displacement survives ordinary masking.
        for f in fields:
            o = f['offset']
            altered = raw[:o]+bytes([raw[o] ^ 1])+raw[o+1:]
            require(bp.compare(code, altered, fields)['non_relocation_difference_offsets'] == differences
                    and dest(altered, t, o)+f['bias']-4 != edges[o], 'redirect')
        rows.append(row)
    twins = [sorted(g) for g in groups.values() if len(g) > 1]
    expected_twins = [[0x155fd80, 0x1568980]]
    if 0x1687590 in BODIES:
        expected_twins.append([0x15ebba0, 0x1687590])
    require(sorted(twins) == sorted(expected_twins), 'twins')
    overlap = []
    for previous in parent['summary']:
        va, size = previous['source'], previous['bytes']
        offsets = tuple(p-va for p, _, _, _ in rel if va <= p < va+size)
        masked = bytearray(im.read(va, size))
        for off in offsets:
            masked[off:off+4] = bytes(4)
        for other in groups.get((bytes(masked), offsets), []):
            overlap.append([previous['target'], other])
    require(sorted(overlap) == [[0x14c4d00, 0x150c590], [0x4775060, 0x150c590]],
            'overlap with earlier writer helpers')
    init = mapping[0x1568de0]
    require('9call_once' in funcs[init][0] and node.fdes[0x1568de0]['end']-0x1568de0 == 2364
            and im.fdes[init]['end']-init == funcs[init][1] == 2448, 'initializer gap')
    require(len(set(bindings.values())) == len(bindings), 'duplicate directory binding')
    return dict(target_sha256=SHA, parent=parent['summary'], entry=mapping[DIR], bindings=bindings,
                rows=rows, twins=twins, overlap=overlap, initializer=dict(symbol=funcs[init][0],
                target_hex=node.read(0x1568de0, 2364).hex(), source_hex=im.read(init, 2448).hex()))


def control(node):
    im = Image(WORK/'split-drop-report-dir-control'/'driver')
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](im.data, im.secs) if k == 2 and n}
    a, = [v for v, (s, n) in funcs.items() if '11ensure_dirs17h' in s]
    code = im.read(a, 210)
    require(funcs[a][1] == 210 and im.fdes[a]['end'] == a+210, 'control parent')
    records = []
    for t, off, size in [(0x1500a60, 138, 221), (0x1500b90, 198, 108)]:
        va = dest(code, a, off)
        child = im.slots[va] if off == 138 else va
        name, n = funcs[child]
        require(n == size and BODIES[t][1] in name and im.fdes[child]['end'] == child+n, 'control')
        records.append(dict(source=child, symbol=name, source_hex=im.read(child, n).hex(),
                            target=t, target_hex=node.read(t, BODIES[t][0]).hex()))
    return dict(source=a, source_hex=code.hex(), children=records)


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'target')
    print('RE-012 #3911 transport Linux x86-64 #115', SHA)
    result = compare(node, 'dir-a')
    require(result == compare(node, 'dir-b'), 'two links')
    result['control'] = control(node)
    for row in result['rows']:
        m = row['comparison']
        print(hex(row['target']), hex(row['source']), m['bytes'], m['raw_equal_bytes'],
              m['equal_non_relocation_bytes'], len(row['fields']), m['non_relocation_difference_offsets'])
    selected = [r for r in result['rows'] if r['target'] not in (DIR, 0x1568980, 0x150c590)]
    print('Distinct matched helpers beyond writer', len(selected), 'fields', sum(len(r['fields']) for r in selected))
    for k in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes', 'raw_equal'):
        print(k, sum(r['comparison'][k] for r in selected))
    print('Unmatched directory', result['rows'][0]['branches'], 'and initializer 2448 vs 2364.')
    print('Without roots 221 vs 291 and 108 vs 115. Redirects and tag 2 rejected.')
    path = HERE/'records.json'
    payload = (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(payload)
    require(payload == path.read_bytes(), 'records')
