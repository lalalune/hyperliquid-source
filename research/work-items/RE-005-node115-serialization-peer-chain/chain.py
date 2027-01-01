"""RE-005 #3929. Trace one compiled peer map per target root through its own relocations."""
import argparse
import json
import struct
import sys
import tempfile
from pathlib import Path

from build import HERE, TREE, allocator, compile_probe

sys.path.insert(0, str(TREE))
from peer import ROOT, ROOTS, GOT, h, three, check, sha, va, literal

U32, U64, USIZE, ERROR = 0x5822490, 0x58225c0, 0x5822710, 0x5822700
GROW, LOWER, UPPER = 0x59621c0, 0x231dc90, 0x5963650
BINDINGS = {
    **GOT,
    0x64df6b8: ('panic_fmt', 0x1680e80), 0x64df570: ('slice_index_fail', 0x16817e0),
    0x64dfb58: ('panic_on_ord_violation', 0x1686060),
    0x64df580: ('_rjem_rallocx', 0x635a790), 0x64df590: ('_rjem_mallocx', 0x63577f0),
    0x64df848: ('panic_const_sub_overflow', 0x1681e40), 0x64e5008: ('grow_one', GROW),
    0x64eb548: ('quicksort', 0x4e880e0), 0x64eb9c0: ('quicksort', 0x4ec4a60),
    0x64e7f70: ('varint_decode_u32_slow', U32), 0x64e6c38: ('varint_decode_u64_slow', U64),
    0x64e7f80: ('varint_decode_usize_slow', USIZE),
    **{v: ('invalid_varint_discriminant', ERROR) for v in (0x64e7f78, 0x64e6c40, 0x64e7f88)},
}
IMPORTS = {0x64df508: 'memcpy', 0x64df568: 'memmove'}
TABLES = {
    0x2cd79c0: 0x60be7c, 0x2cd7ac0: 0x60be8c, 0x2cd7bb0: 0x60be9c,
    0x5821150: 0x935bcc, 0x5821250: 0x935bdc, 0x5821340: 0x935bec,
    U32: 0x935c14, U64: 0x935c24, USIZE: 0x935c34,
}


def plan():
    # Retain all previously observed destinations as constraints, including
    # the two distinct long sort slots. Add the input, growth and sort paths.
    old = json.loads((TREE/'records.json').read_text())
    check(old['target']['sha256'] == h.SHA, 'prior target')
    edges = {int(row['start'], 16): [int(r['destination'], 16) for r in row['relocations']]
             for row in old['rows']}
    for x, y, z, peer, vec, label, loc, invalid64, invalid_size in [
        (0x2cd79c0, 0x2cd7ac0, 0x2cd7bb0, 0x26e5710, 0x232cd90, 0x5f430e, 0x642e2a0, 0x64e6c40, 0x64e7f88),
        (0x5821150, 0x5821250, 0x5821340, 0x5aaa460, 0x58251a0, 0x93a9f1, 0x64b0ff0, 0x64e7f78, 0x64e7f78),
    ]:
        edges[peer] = [x, label, 0x4553c0, z]
        edges[vec] = [y, 0x64df480, 0x64e5008, 0x64df4a0, loc, 0x64df848, 0x64df498, 0x64df4a0, 0x63f0a50]
        edges[x] = [TABLES[x], 0x64e7f70] + [0x64e7f78]*3
        edges[y] = [TABLES[y], 0x64e6c38, invalid64, invalid64]
        edges[z] = [TABLES[z], 0x64e7f80, invalid_size, invalid_size]
    for a in (U32, U64, USIZE):
        edges[a] = [TABLES[a]] + [0x64e7f78]*(3 if a == U32 else 2)
    edges[ERROR] = []
    edges[GROW] = [UPPER, 0x64df498]
    edges[LOWER] = edges[UPPER] = [0x64df580, 0x64df588, 0x64df590, 0x64df480]
    for main, drift, quick in [(0x4f3a610, 0x4f99e70, 0x64eb548), (0x4f3ac90, 0x4fa4110, 0x64eb9c0)]:
        edges[main] = [0x64df498, 0x64df480, drift, 0x64df4a0, 0x64df498, 0x63f0a50, 0x64df4a0, 0x63f0a50]
        edges[drift] = [quick, 0x64df508, quick, quick, 0x64df508, quick]
    return edges


def check_table(raw, a, dest, expected, ins):
    check(len(raw) == 16 and len(expected) == 4, 'table extent')
    targets = [dest+x for x in struct.unpack('<4i', raw)]
    check(targets == expected and all(x-a in ins for x in targets), 'jump targets')
    return list(map(hex, targets))


def data_ref(t, slots, objs, o, idx, ref, dest, a, ins):
    if a in TABLES:
        sec = o.syms[ref][2]
        check(o.section(sec) == bytes(16), 'object jump table')
        expected = []
        for j, (pos, kind, addend, sym) in enumerate(o.rel[sec]):
            check(pos == 4*j and kind == 2 and o.syms[sym][2] == idx, 'jump RELA')
            expected.append(a+addend-pos)
        raw = va(t, dest, 16)
        for j in range(16):
            changed = bytearray(raw)
            changed[j] ^= 1
            three['require_failure'](lambda: check_table(changed, a, dest, expected, ins))
        return dict(table=raw.hex(), targets=check_table(raw, a, dest, expected, ins))
    if dest in (0x642e2a0, 0x64b0ff0):
        path = b'z_forks/bincode-fork/src/de/decoder.rs'
        check(slots[dest] == 0x434850 and va(t, slots[dest], len(path)) == path and
              va(t, dest+8, 16) == struct.pack('<QII', len(path), 93, 13), 'target Location')
        sec = o.syms[ref][2]
        (pos, kind, add, sym), = o.rel[sec]
        check((pos, kind, add) == (0, 1, 0) and o.section(sec) == struct.pack('<QQII', 0, 7, 168, 13)
              and three['symbol'](objs, o, sym)[3][:7] == b'fork.rs', 'source Location')
        return dict(target=[path.decode(), 93, 13], source=['fork.rs', 168, 13])
    return literal(t, slots, objs, o, ref, dest)


def trace(t, slots, edges, objs, upper, starts=None):
    root = ROOTS[upper]
    name, = [s for o, i, s in objs if '3Map' in s and '6Decode6decode' in s and 'NodeIp' in s
             and len(o.section(i)) == 599]
    todo = starts or [(root, name)]
    seen, rows = set(), {}
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        (o, idx, _), = [item for item in objs if item[2] == name]
        b = o.section(idx)
        f = t.fdes[a]
        check(t.table[a] == f['fde'] and len(b) == f['range'], 'extent '+hex(a))
        z = t.body(a, len(b))
        ins = h.decode(z)
        refs = {pc+i.size-4: i for pc, i in ins.items()
                if 'rip' in i.op_str or i.mnemonic == 'call' and i.imm_size == 4}
        rels = list(h.bundle['relocations'](o, idx))
        for r, (_, _, _, ref), dst in zip(rels, o.rel.get(idx, []), edges[a], strict=True):
            off, kind, sym = r['offset'], r['type'], r['symbol']
            i = refs.pop(off)
            check(r['addend'] == -4 and r['width'] == 4, 'RELA')
            r.update(destination=hex(dst), instruction=i.bytes.hex())
            if kind == 4:
                check(i.bytes[0] == 0xe8 and (dst in edges or
                      dst == 0x63f0a50 and sym == '_Unwind_Resume'), 'direct')
            elif kind == 2:
                check(i.mnemonic == 'lea' and i.disp_size == 4, 'PC32')
                if dst not in edges:
                    r['data'] = data_ref(t, slots, objs, o, idx, ref, dst, a, ins)
            else:
                check(kind == 9 and i.disp_size == 4, 'GOTPCREL')
                if dst in IMPORTS:
                    check(sym == IMPORTS[dst], 'import role')
                    continue
                role, address = BINDINGS[dst]
                check(role in sym and slots[dst] == address and address in t.fdes, 'slot '+hex(dst))
                r['resolved'] = hex(address)
                dst = address
            if dst in edges:
                todo.append((dst, sym.removeprefix('.text.')))
        if a == 0x4e62c00:
            check(sorted(refs) == [57, 79, 105] and all(i.mnemonic == 'call' and
                  i.operands[0].imm == 0 for i in refs.values()) and not rels, 'fixed recursion')
        else:
            check(not refs, 'uncovered PC operands')
        row = dict(start=hex(a), size=len(b), fde=hex(f['fde']), relocations=rels,
                   sha256=sha(b), target_sha256=sha(z), **h.frame['extract_frame'](o, idx),
                   **three['check_body'](a, b, z, rels))
        if a in rows:
            other, old = rows[a]
            check(other == b and old['relocations'] == rels, 'merged section')
            old['symbols'].append(name)
        else:
            rows[a] = (b, dict(row, symbols=[name]))
    return rows


def compile_objects(jem, **settings):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        compile_probe(out, jem, **settings)
        return list(h.frame['collect_objs'](out))


def sort_probe(t, slots, edges, jem, original):
    # Four types CGUs place median3_rec with quicksort. Enter via the
    # matching drift symbols and follow both cycles including recursion.
    objs = compile_objects(jem, upper=True, units=4)
    extra = {0x5403600: [0x64dfb58, 0x64df508, 0x63f0a50], 0x4e62c00: []}
    roots = []
    for drift, slot in [(0x4f99e70, 0x64eb548), (0x4fa4110, 0x64eb9c0)]:
        extra[slots[slot]] = [0x5403600, 0x4e62c00, 0x64df508, slot, 0x64df508, drift,
                              0x91885c, 0x649db48, 0x64df6b8, 0x649db60, 0x64df570]
        name, = original[drift][1]['symbols']
        roots.append((drift, name))
    result = trace(t, slots, edges | extra, objs, True, roots.copy())
    for a, _ in roots:
        body, row = result.pop(a)
        check(body == original[a][0] and dict(row, last_in_object=original[a][1]['last_in_object'])
              == original[a][1], 'four-unit drift section')
        h.frame['verify_records'](dict(target=dict(sha256=h.SHA), windows=1, rows=[row]), t)
    check(set(result) == set(extra), 'sort graph')
    return result


def capture(t, slots, jem):
    edges = plan()
    lower, upper = [trace(t, slots, edges, compile_objects(jem, upper=u), u) for u in (False, True)]
    probe = trace(t, slots, edges, compile_objects(jem, upper=True, hypothesis=True), True)
    vector = 0x58251a0
    check(set(probe) == set(upper) and len(upper) == len(lower) == 25, 'graph')
    before = upper[vector][1]
    after = probe[vector][1]
    check(before['lsda'] == 'ffff011600a4020000a40239990400fa030d97040087043b0000' and
          after['lsda'] == 'ffff0111a40239990400fa030d97040087043b0000', 'LSDA experiment')
    check(upper[vector][0] == probe[vector][0] and dict(before, lsda=after['lsda']) == after
          and all(upper[a] == probe[a] for a in upper if a != vector), 'other changes')
    target = dict(path=h.TARGET, sha256=h.SHA)
    three['require_failure'](lambda: h.frame['verify_records'](
        dict(target=target, windows=1, rows=[before]), t))
    check(set(lower) | set(upper) == set(edges) and len(edges) == 40, 'coverage')
    extra = sort_probe(t, slots, edges, jem, upper)
    blob = bytearray()
    rows = []
    end = 0
    for a in sorted(set(edges) | set(extra)):
        check(end <= a, 'overlap')
        b, row = lower.get(a) or upper.get(a) or extra[a]
        end = a+len(b)
        symbols = {'four_unit_sort': row['symbols']} if a in extra else {}
        for root, group in zip(ROOTS, (lower, upper), strict=True):
            if a not in group:
                continue
            body, item = group[a]
            check(b == body and dict(row, symbols=item['symbols']) == item, 'shared helper')
            symbols[hex(root)] = item['symbols']
        rows.append(dict(row, offset=len(blob), symbols=symbols))
        blob.extend(b)
    neg = compile_objects(jem, upper=True, push=False)
    (o, idx, _), = [item for item in neg if 'decode_vec_with' in item[2]]
    body = o.section(idx)
    rels = list(h.bundle['relocations'](o, idx))
    check(len(body) == 577 and rels[2]['type'] == 4 and rels[2]['offset'] == 344
          and 'grow_one' in rels[2]['symbol'], 'direct growth control')
    negative = dict(offset=len(blob), size=len(body), sha256=sha(body), relocations=rels)
    blob.extend(body)
    return dict(target=target, windows=len(rows), rows=rows,
                nounwind_probe=after, no_upstream_push=negative), bytes(blob)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    dyn = list(struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')))
    slots = {a: d for a, k, d in dyn if k == 8}
    strings = h.bundle['section'](t, '.dynstr')
    syms = h.bundle['section'](t, '.dynsym')
    for addr, symbol in IMPORTS.items():
        idx, = [k >> 32 for a, k, _ in dyn if a == addr and k & 0xffffffff == 6]
        off, = struct.unpack_from('<I', syms, idx*24)
        check(strings[off:].split(bytes(1), 1)[0] == symbol.encode(), 'import')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        jem = allocator(Path(tmp))
        rec, blob = capture(t, slots, jem)
        check((rec, blob) == capture(t, slots, jem), 'repeat')
    rows = rec['rows']
    index = {int(r['start'], 16): r for r in rows}
    vec = 0x58251a0
    exact = [r for r in rows if r != index[vec]]
    print('default exact', h.frame['verify_records'](dict(rec, windows=len(exact), rows=exact), t))
    print('default mismatch', hex(vec), index[vec]['lsda'])
    variant = rec['nounwind_probe']
    print('conditional', hex(vec), variant['lsda'],
          h.frame['verify_records'](dict(rec, windows=1, rows=[variant]), t))
    for a, row in index.items():
        p, n = row['offset'], row['size']
        b = blob[p:p+n]
        checked = variant if a == vec else row
        three['controls'](t, checked, b)
        print(hex(a), n, row['raw_equal_bytes'], row['non_relocation_bytes'], len(row['relocations']))
    for a, other in [(0x2dd2980, 0x4de6210), (0x26e5710, 0x5aaa460),
                     (0x232cd90, vec), (0x4f3a610, 0x4f3ac90), (0x4f99e70, 0x4fa4110),
                     (0x4e880e0, 0x4ec4a60)]:
        row, alt = index[a], index[other]
        check(row['sha256'] == alt['sha256'], 'twin source')
        n, p = row['size'], row['offset']
        three['require_failure'](lambda: three['check_body'](
            a, blob[p:p+n], t.body(a, n), alt['relocations']))
    print('total', *(sum(r[k] for r in rows) for k in ('size', 'raw_equal_bytes', 'non_relocation_bytes')))
    print('fields', sum(len(r['relocations']) for r in rows))
    print('source hashes', len(set(r['sha256'] for r in rows)))
    print('shared targets in the two default graphs', sum(len(r['symbols']) == 2 for r in rows))
    print('without upstream push', rec['no_upstream_push']['size'], 'expected 578')
    print('rejected per-byte changes, truncations, frame changes, 144 table edits and six edge swaps')
    for filename, raw in [('bodies.bin', blob), ('records.json', (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(raw)
        check(raw == (HERE/filename).read_bytes(), 'drift '+filename)
        print(sha(raw), filename)


if __name__ == '__main__':
    main()
