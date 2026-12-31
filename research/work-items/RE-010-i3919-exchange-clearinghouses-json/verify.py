"""Bound the vector helpers on the two Locus JSON paths, static #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-010-i3919-exchange-counter-json')
from compare import GOT, SHA, calls, census, helpers, require, sha, symbol, unwind

HERE = Path(__file__).resolve().parent
CASES = [
    (0x1f7e100, 17793, [0xdf8, 0x1249], 0x1e37e00, 647, 0x267d5e0, 0x1f5e410, 19132, 0x230f810, 0x643b0a0),
    (0x4112920, 17726, [0xdd5, 0x1236], 0x3fcf3f0, 711, 0x38b1700, 0x407a530, 18835, 0x3d93110, 0x648bc10)
]


def via(t, parent, n, child):
    return [pc-parent for pc, dst in calls(t, parent, n) if dst == child]


def validate_path(t, variant):
    root, n, sites, seq, length, visitor, item, size, drop, table = CASES[variant]
    require(via(t, root, n, seq) == sites and via(t, seq, length, visitor) == [0xc2], 'caller')
    require(via(t, visitor, 560, item) == [0xc1] and t.fde[item] == item+size, 'element')
    require(via(t, visitor, 560, drop) == [0x160, 0x1df], 'element cleanup')
    require(t.read(visitor+0xa5, 11) == bytes.fromhex('b9 0d000000 41b9 13000000'), 'name and field counts')
    require(t.rel[0x64e6118] == 0x43bd1d0, 'grow_one')
    print(hex(root), *(hex(root+x) for x in sites), '->', hex(seq), '->', hex(visitor), '->', hex(item))


def definition(paths, obj, sym):
    if obj.referent(sym, 0):
        return obj, sym
    for path in paths:
        if sym.name.encode() not in path.read_bytes():
            continue
        other = census.Obj(path)
        for candidate in other.st.get_symbol_by_name(sym.name) or ():
            if other.referent(candidate, 0):
                return other, candidate
    raise ValueError(sym.name)


def compare_fields(t, paths, obj, sym, dst):
    obj, sym = definition(paths, obj, sym)
    i, off, _ = obj.referent(sym, 0)
    data = obj.bytes(i)
    require(off == 0 and len(data) == 19*16 and data == t.read(dst, len(data)), 'field lengths')
    fields = []
    for at in range(0, len(data), 16):
        kind, sub, add = obj.relocs[i][at]
        other, sub = definition(paths, obj, sub)
        j, pos, _ = other.referent(sub, add)
        n = struct.unpack_from('<Q', data, at+8)[0]
        b = other.bytes(j)[pos:pos+n]
        require(kind == 1 and len(b) == n and b == t.read(t.rel[dst+at], n), 'field bytes')
        fields.append(b.decode())
    require(fields[7:9] == ['bridge2_withdraw_fee', 'daily_exchange_scaled_and_raw_vlms'], 'field order')
    return fields


def compare_body(t, image, paths, path, obj, fn, start, variant):
    ident, body, rel, sec, pos = fn
    n = len(body)
    visitor = n == 560
    direct = calls(t, start, n)
    rows = census.rows_for(fn)
    links, destinations, data, edges = {}, {}, {}, []
    placed = bytearray(body)
    for r, (x, kind, s, add) in zip(rows, rel, strict=True):
        label = r['symbol'] = symbol(obj, s)
        require(kind in (2, 4, 9) and add == -4 and body[x:x+4] == bytes(4), 'RELA')
        base = start+x+4
        dst = base + struct.unpack('<i', t.read(start+x, 4))[0]
        require(destinations.setdefault(label, dst) == dst, 'inconsistent placement')
        struct.pack_into('<i', placed, x, dst-base)
        if kind == 9:
            role, = [key for key in list(GOT)+['memcpy', 'grow_one'] if key in label]
            require(dst == dict(GOT, memcpy=0x64df508, grow_one=0x64e6118)[role], 'GOT')
            if role == 'memcpy':
                continue
            dst = t.rel[dst]
        if kind == 4:
            edges.append((start+x-1, dst))
        if dst in t.fde:
            links[label] = dst
        elif label == '_Unwind_Resume':
            require(dst == 0x63f0a50, 'unwind PLT')
        elif visitor:
            require(kind == 2, 'record data')
            if x == 0xb6:
                source, key = definition(paths, obj, s)
                i, pos, _ = source.referent(key, 0)
                require(source.bytes(i)[pos:pos+13] == t.read(dst, 13) == b'Clearinghouse', 'name')
                data[dst] = 'Clearinghouse'
            else:
                require(x == 0xbd and dst == CASES[variant][-1], 'table')
                data[dst] = compare_fields(t, paths, obj, s, dst)
        else:
            i, off, _ = obj.referent(s, 0)
            b = obj.bytes(i)
            (at, (k, sub, a)), = obj.relocs[i].items()
            require(k == 1 and off == a == 0, 'descriptor')
            if at == 24:
                require(b == t.read(dst, 32) and t.rel[dst+24] == 0x38db620 and
                        any(v.startswith(b'a sequence') for v in census.expecting(t, dst)), 'Expected')
                data[dst] = 'a sequence'
                links[sub.name] = 0x38db620
            else:
                require(at == 0 and len(b) == 24 and t.read(dst+16, 8) == b[16:], 'Location')
                data[dst] = struct.unpack('<II', b[16:])
    require(edges == direct, 'direct calls')
    target = t.read(start, n)
    require(placed == target and placed != t.read(start+1, n), 'placement')
    for i in range(n):
        placed[i] ^= 1
        require(placed != target, 'byte flip')
        placed[i] ^= 1
    score = census.byte_progress.compare(body, target, rows)
    require(score['relocation_qualified'], 'unmasked byte mismatch')
    for i in range(len(rows)):
        require(not census.byte_progress.compare(body, target, rows[:i]+rows[i+1:])['relocation_qualified'], 'omitted field')
    frame = unwind.Object(path.read_bytes()).frame(sec, pos)
    require(unwind.cause(frame, image.frame(start)) == 'equal', 'unwind')
    counts, bad, _ = census.operand_check(t, obj, fn, start)
    require(not bad, 'referents')
    return dict(start=start, end=start+n, component='risk' if visitor else 'exchange',
                dependency='rust-core' if n == 254 else 'vendored-crates', symbol=census.demangle([ident])[0],
                compiled=ident, body_sha256=sha(body), target_body_sha256=sha(target),
                raw_equal_bytes=score['raw_equal_bytes'], relocations=rows, destinations=destinations, data=data,
                operands=counts, helpers=helpers(paths, (path, obj), links, t),
                fde=image.fdes[start]['fde'], cie=frame['cie'].hex(), cfa=frame['cfa'].hex(),
                lsda=frame['lsda'].hex())


def capture(t, image, directory, variant):
    paths = sorted((directory/'build/x86_64-unknown-linux-gnu/release/deps').glob('fam_a_decode_bin-*.rcgu.o'))
    match = {560: CASES[variant][5]}
    if variant:
        match.update({254: 0x3f28f40, 711: 0x3fcf3f0})
    out = {}
    for path in paths:
        if '.fam_a_decode-' not in path.name or b'7ClsItem' not in path.read_bytes():
            continue
        obj = census.Obj(path)
        for fn in obj.funcs:
            n = len(fn[1])
            if '7ClsItem' not in fn[0] or n not in match:
                continue
            start = match[n]
            require(start not in out, 'ambiguous match')
            out[start] = compare_body(t, image, paths, path, obj, fn, start, variant), fn[1]
    require(set(out) == set(match.values()), 'missing body')
    if variant:
        seq = out[0x3fcf3f0][0]
        for a in (0x38b1700, 0x3f28f40):
            require(seq['destinations'][out[a][0]['compiled']] == a, 'definition mismatch')
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('prefix', nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t, image = census.Target(), unwind.load_target()
    require(sha(t.raw) == sha(image.data) == SHA, 'identity')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    with open('artifacts/node/115/hl-node', 'rb') as handle:
        elf = ELFFile(handle)
        rela = elf.get_section_by_name('.rela.dyn')
        row, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64df508]
        require(row['r_info_type'] == 6 and elf.get_section(rela['sh_link']).get_symbol(
                row['r_info_sym']).name == 'memcpy', 'memcpy import')
    all_rows = {}
    for v, suffix in enumerate(['-first', '-second']):
        validate_path(t, v)
        dirs = [Path(p+suffix).resolve() for p in args.prefix]
        require(dirs[0] != dirs[1], 'independent directories')
        group = capture(t, image, dirs[0], v)
        require(group == capture(t, image, dirs[1], v), 'repeat build')
        all_rows.update(group)
    records, offsets, pool = [], {}, b''
    for start, (r, b) in sorted(all_rows.items()):
        if b not in offsets:
            offsets[b] = len(pool)
            pool += b
        r['offset'] = offsets[b]
        records.append(r)
        print(hex(start), hex(r['end']), 'FDE', hex(r['fde']), len(b), 'bytes', r['raw_equal_bytes'],
              'raw', len(b)-4*len(r['relocations']), 'fixed', 'LSDA', len(r['lsda'])//2,
              'helpers', dict(Counter(row['status'] for row in r['helpers'].values())))
    doc = dict(target_sha256=SHA, crate='fam_a_decode', windows=records, windows_total=len(records),
               bytes_total=sum(r['end']-r['start'] for r in records), unique_bodies=len(offsets),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records))
    print('Unique source bytes', len(pool), 'raw', doc['raw_equal_bytes'], '/', doc['bytes_total'])
    for f, b in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/f).write_bytes(b)
        require((HERE/f).read_bytes() == b, f)
    census.HERE = HERE
    census.verify()


if __name__ == '__main__':
    main()
