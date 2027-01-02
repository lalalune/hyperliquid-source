"""Check read_seq, Expected descriptors and byte paths in both callers."""
import argparse
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, 'research/work-items/RE-010-i3919-exchange-locus-sinks')
from replay import census, unwind, SHA, require, sha

HERE = Path(__file__).resolve().parent
SITES = [
    (32, 2, 'data.rel.ro', 0x6499948),
    (39, 2, 'data.rel.ro', 0x64978f8),
    (46, 4, 'invalid_length', 0x47d2d20),
    (108, 2, 'anon.', 0x649a8d8),
    (130, 9, 'Unexpected', 0x64dfed0),
    (152, 2, 'Display', 0x57a6f70),
    (164, 2, 'anon.', 0x44f07a),
    (174, 4, 'custom', 0x4892290),
    (215, 2, 'anon.', 0x649cef8),
    (221, 9, 'panic_const_add_overflow', 0x64df520),
]
RESERVE = [
    (44, 2, 'data.rel.ro', 0x6499928),
    (51, 2, 'data.rel.ro', 0x64978f8),
    (58, 4, 'invalid_length', 0x47d2d20),
    (108, 2, 'anon.', 0x649b5d8),
    (130, 9, 'Unexpected', 0x64dfed0),
    (152, 2, 'Display', 0x57a6f70),
    (164, 2, 'anon.', 0x44f07a),
    (179, 4, 'custom', 0x4892290),
    (268, 2, 'data.rel.ro', 0x6499928),
    (275, 2, 'data.rel.ro', 0x64978f8),
    (308, 4, 'Ntl', 0x50bed80),
    (366, 2, 'data.rel.ro', 0x6499928),
    (373, 2, 'data.rel.ro', 0x64978f8),
    (413, 2, 'data.rel.ro', 0x6499928),
    (420, 2, 'data.rel.ro', 0x64978f8),
    (472, 2, 'anon.', 0x649ac38),
    (494, 9, 'Unexpected', 0x64dfed0),
    (516, 2, 'anon.', 0x44f07a),
    (526, 4, 'custom', 0x4892290),
    (556, 2, 'anon.', 0x649cef8),
    (562, 9, 'panic_const_add_overflow', 0x64df520),
]
CASES = [
    ('reserve', 'ReserveAccumulator', 0x48142e0, 0x4814516, 0x49708b2, RESERVE),
    ('reader', 'Locus', 0x4814850, 0x4814931, 0x49ad82a, SITES),
]


def find(root):
    units = {p: census.Obj(p) for p in sorted(root.glob('lib.probe.*.rcgu.o'))}
    (p, obj, fn), = [(p, o, f) for p, o in units.items() for f in o.funcs if '8read_seq17' in f[0]]
    return p, obj, fn, units


def check_data(obj, refs, units, t, reserve):
    def local(sym):
        i, pos, size = obj.referent(sym, 0)
        require(pos == 0 and size in (0, len(obj.bytes(i))), 'local data extent')
        return i

    def edge(unit, i, off, kind=1, add=0):
        (x, (k, s, a)), = unit.relocs[i].items()
        require((x, k, a) == (off, kind, add), 'data edge')
        return s

    def external(off):
        (u, i), = [(u, s['st_shndx']) for u in units.values() if u.st
                   for s in u.st.iter_symbols() if s.name == refs[off].name and u.referent(s, 0)]
        return u, i

    methods = []

    def visitor(ref, ptr, pc, literal, text):
        i = local(ref)
        method = edge(obj, i, 24)
        name = method.name or obj.sections[local(method)].name
        require(obj.bytes(i) == t.read(ptr, 32) and t.rel[ptr+24] == pc and
                pc in t.fde and 'Expected' in name, 'Expected vtable')
        methods.append((ptr, name, pc))
        if not text:
            return
        fmt = local(method)
        key = local(edge(obj, fmt, 14, 2, -4))
        require(obj.bytes(key) == t.read(literal, len(text)) == text, 'visitor')
        placed = bytearray(obj.bytes(fmt))
        require(placed[14:18] == bytes(4) and len(placed) == t.fde[pc]-pc == 25, 'fmt body')
        struct.pack_into('<i', placed, 14, literal-pc-18)
        require(placed == t.read(pc, 25), 'visitor fmt')

    if reserve:
        offsets = [44, 268, 366, 413]
        desc, string, text = 0x6499928, 0x91015f, b'struct ReserveAccumulator with 4 elements'
        visitor(refs[108], 0x649b5d8, 0x4d9c150, 0x7d3a0d, b'tuple struct Spot')
        visitor(refs[472], 0x649ac38, 0x4d9c8c0, 0x7b9ed9, b'struct DeterministicEma')
        require(refs[516].name == refs[164].name, 'format reuse')
        child = local(refs[308])
        code = bytearray(obj.bytes(child))
        require(len(code) == t.fde[0x50bed80]-0x50bed80 == 114, 'Ntl extent')
        child_sites = [(35, 2, 0x64a0b00), (57, 9, 0x64dfed0), (79, 2, 0x57a6f70),
                       (91, 2, 0x44f07a), (101, 4, 0x4892290)]
        for (x, (k, sym, add)), (off, typ, dest) in zip(sorted(obj.relocs[child].items()), child_sites, strict=True):
            require((x, k, add) == (off, typ, -4) and code[x:x+4] == bytes(4), 'Ntl field')
            if off == 35:
                visitor(sym, dest, 0x50d8d10, 0x450200, b'tuple struct Ntl')
            else:
                require(sym.name == refs[{57: 130, 79: 152, 91: 164, 101: 179}[off]].name, 'Ntl referent')
            struct.pack_into('<i', code, x, dest-0x50bed80-x-4)
        require(code == t.read(0x50bed80, 114), 'Ntl placement')
    else:
        offsets = [32]
        desc, string, text = 0x6499948, 0x9101f3, b'struct Locus with 16 elements'
        visitor(refs[108], 0x649a8d8, 0x4d9c040, 0x7c8112, b'struct Context')
    visitor(refs[offsets[0]+7], 0x64978f8, 0x5c4f180, None, None)
    for off in offsets:
        i = local(refs[off])
        require(local(refs[off+7]) == local(refs[offsets[0]+7]), 'length vtable')
        require(obj.bytes(i) == t.read(desc, 16) and t.rel[desc] == string, 'descriptor')
        require(obj.bytes(local(edge(obj, i, 0))) == t.read(string, len(text)) == text, 'length text')
    u, i = external(164)
    require(u.bytes(i) == t.read(0x44f07a, 30), 'type format')
    u, i = external(556 if reserve else 215)
    j, pos, _ = u.referent(edge(u, i, 0), 0)
    location = u.bytes(i)
    n, line, col = struct.unpack_from('<QII', location, 8)
    source = u.bytes(j)[pos:pos+n]
    target = t.read(t.rel[0x649cef8], 64)
    require((line, col) == (1096, 17) and t.read(0x649cf00, 16) == struct.pack('<QII', 64, line, col)
            and source.endswith(b'/src/de/value.rs') and target.endswith(b'/src/de/value.rs'), 'location')
    require(t.rel[0x64dfed0] == 0x5c4f380 and t.rel[0x64df520] == 0x1681da0, 'GOT')
    return dict(methods=methods, overflow=[n, len(target), line, col])


def compare(root, image, t, case):
    folder, label_name, START, END, pc, sites = case
    reserve = folder == 'reserve'
    p, obj, fn, units = find(root/folder)
    name, body, fields, sec, pos = fn
    tc = t.read(START, END-START)
    frame = unwind.Object(p.read_bytes()).frame(sec, pos)
    cause = unwind.cause(frame, image.frame(START))
    require(cause in ('equal', 'padding') and frame['lsda'] is None and
            t.fde[START] == image.fdes[START]['end'] == END and len(body) == END-START, 'FDE')
    masks = census.rows_for(fn)
    score = census.byte_progress.compare(body, tc, masks)
    require(score['relocation_qualified'], 'reader differs')
    placed = bytearray(body)
    refs, callees = {}, []
    for (off, typ, sym, add), (x, k, label, dest) in zip(fields, sites, strict=True):
        symbol = sym.name or obj.sections[sym['st_shndx']].name
        require((off, typ, add) == (x, k, -4) and label in symbol and body[x:x+4] == bytes(4), 'operand')
        refs[x] = sym
        delta = dest - (START+x+4)
        struct.pack_into('<i', placed, x, delta)
        require(struct.pack('<i', delta+1) != tc[x:x+4], 'shift')
        if (k in (4, 9) or x == 152) and x not in (494, 526):
            pc = t.rel[dest] if k == 9 else dest
            n = t.fde[pc]-pc
            pool = units if k != 9 else {
                p: census.Obj(p) for p in sorted((root/folder).glob(
                    'lib.serde_core-*.rcgu.o' if x == 130 else 'lib.core-*.rcgu.o'))}
            helper, = [f for u in pool.values() for f in u.funcs if f[0] == symbol]
            summary = dict(pc=pc, symbol=symbol, source=len(helper[1]), target=n, sha256=sha(helper[1]))
            if len(helper[1]) == n:
                summary['score'] = census.byte_progress.compare(helper[1], t.read(pc, n), census.rows_for(helper))
                summary['relocations'] = census.rows_for(helper)
            callees.append(summary)
    require(placed == tc and placed != t.read(START+1, len(body)) and
            placed != tc[:-1] and placed != tc+b'\0', 'placement and boundaries')
    for i in range(len(body)):
        placed[i] ^= 1
        require(placed != tc, 'corruption')
        placed[i] ^= 1
    data = check_data(obj, refs, units, t, reserve)
    controls = {}
    for variant, n in ([('inline', 617)] if reserve else [('accept', 2191), ('outline', 226)]):
        _, _, other, _ = find(root/variant)
        require(len(other[1]) == n, variant)
        controls[variant] = [n, sha(other[1]), len(other[2])]
    skip = {x+i for x, *_ in sites for i in range(4)}
    scores = sorted((sum(x != y and i not in skip for i, (x, y) in enumerate(zip(body, t.read(a, len(body))))), a)
                    for a in t.bylen[len(body)])
    require(scores[0] == (0, START) and scores[1][0] > 0, 'unique')
    record = dict(start=START, end=END, offset=0, component='exchange', dependency=None,
                  symbol=label_name+' MessagePack byte sequence rejection', compiled=name, sites=sites,
                  data=data, callees=callees, body_sha256=sha(body), target_body_sha256=sha(tc),
                  placed_sha256=sha(placed), raw_equal_bytes=score['raw_equal_bytes'], relocations=masks,
                  unwind=cause, cie=frame['cie'].hex(), cfa=frame['cfa'].hex(),
                  target_cfa=image.frame(START)['cfa'].hex(), fde=image.fdes[START]['fde'],
                  controls=controls, peers=len(scores), nearest=scores[:3])
    return record, body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.dirs[0].resolve() != args.dirs[1].resolve(), 'distinct builds')
    image, t = unwind.load_target(), census.Target()
    require(sha(image.data) == sha(t.raw) == SHA, 'target')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    rows, body = [], b''
    for case in CASES:
        _, _, start, end, pc, sites = case
        caller, = [a for a, e in t.fde.items() if a <= pc < e]
        require(t.read(pc, 5) == b'\xe8'+struct.pack('<i', start-pc-5), 'caller')
        row, raw = compare(args.dirs[0], image, t, case)
        require((row, raw) == compare(args.dirs[1], image, t, case), 'repeatability')
        row.update(offset=len(body), caller=[caller, pc, t.fde[caller]])
        rows.append(row)
        body += raw
        print('caller', hex(caller), hex(pc), hex(t.fde[caller]), 'reader', hex(start), hex(end))
        print('raw', row['raw_equal_bytes'], 'placed', len(raw), 'unwind', row['unwind'], 'FDEs', row['peers'])
        print('nearest', [(n, hex(a)) for n, a in row['nearest']], 'overflow', row['data']['overflow'])
        print('controls', row['controls'])
        for h in row['callees']:
            print(hex(h['pc']), 'source', h['source'], 'target', h['target'],
                  'outside-field mismatches', h.get('score', {}).get('non_relocation_difference_offsets', 'n/a'))
        print('two builds,', len(sites), 'shifted destinations and', len(raw), 'byte flips rejected')
    doc = dict(target_sha256=SHA, windows=rows, crate='probe', windows_total=len(rows), bytes_total=len(body),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows))
    for file, data in [('census.json', (json.dumps(doc, indent=1)+'\n').encode()), ('bodies.bin', body)]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
    census.HERE = HERE
    census.verify()
    if args.register:
        census.register()


if __name__ == '__main__':
    main()
