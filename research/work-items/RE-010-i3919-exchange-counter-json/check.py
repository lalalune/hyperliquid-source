"""RE-010 #3919. Locus.ctr and Locus.ctr.ac, JSON StrRead, node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from compare import GOT, SHA, calls, census, helpers, require, sha, symbol, unwind

HERE = Path(__file__).resolve().parent
# (parent, length, call offset, SeqAccess wrapper, reader, length, Expected, method)
CASES = [
    (0x1f77820, 5688, 0x7b4, 0x1d701e0, 0x1eb5990, 4552, 0x64252d0, 0x2420450),
    (0x1f7e100, 17793, 0xf34, 0x1d6f0b0, 0x1f77820, 5688, 0x6426c90, 0x2c7d490),
    (0x40c92d0, 5745, 0x7b4, 0x3ef0110, 0x4052350, 4584, 0x64807c0, 0x3c4d870),
    (0x4112920, 17726, 0xf11, 0x3eecff0, 0x40c92d0, 5745, 0x6481540, 0x3c4d2d0),
]
NAMES = ['AbstractionCounters', 'ExchangeCounters']
KEYS = [set('pmlLMbcst'), set('tn vn tc sc to so ac ad'.split())]


def trace(t, obj, fn, index):
    parent, size, call, wrapper, start, n, vt, fmt = CASES[index]
    outer = index % 2
    direct = calls(t, start, n)
    incoming = calls(t, parent, size)
    require([pc-parent for pc, dst in incoming if dst == start] == [call], 'direct edge')
    via, = [pc for pc, dst in incoming if dst == wrapper]
    via_call = wrapper + (0x4b if outer else 0x46)
    require((via_call, start) in calls(t, wrapper, 141 if outer else 133), 'sequence edge')
    data, dests, links, edges = {}, {}, {}, []
    placed = bytearray(fn[1])
    fields = fn[2]
    names = [symbol(obj, s) for _, _, s, _ in fields]
    for (x, kind, s, add), name, dem in zip(fields, names, census.demangle(names), strict=True):
        require(kind in (2, 4, 9) and add == -4 and placed[x:x+4] == bytes(4), 'unexpected relocation')
        base = start + x + 4
        dst = base + struct.unpack('<i', t.read(start+x, 4))[0]
        require(dests.setdefault(name, dst) == dst, 'inconsistent symbol')
        struct.pack_into('<i', placed, x, dst-base)
        require(struct.pack('<i', dst+1-base) != t.read(start+x, 4), 'shifted destination')
        if kind == 4:
            require(placed[x-1] == 0xe8, 'direct opcode')
            edges.append((start+x-1, dst))
        if kind == 9:
            role, = [k for k in GOT if k in dem]
            require(dst == GOT[role] and placed[x-2:x] == b'\xff\x15', 'indirect call')
            dst = t.rel[dst]
        if dst in t.fde:
            links[name] = dst
        elif name == '_Unwind_Resume':
            require(dst == 0x63f0a50 and kind == 4, 'PLT')
        else:
            require(kind == 2, 'data reference')
            ref = obj.referent(s, 0)
            if not ref:
                prefix = b'\x11duplicate field `'
                require(dst == 0x43351a and t.read(dst, len(prefix)) == prefix, 'duplicate error')
                data[dst] = dict(prefix=prefix.hex())
                continue
            i, off, _ = ref
            b = obj.bytes(i)
            require(off == 0, 'offset')
            if not obj.relocs.get(i):
                require(t.read(dst, len(b)) == b, 'literal')
                if len(b) == 12:
                    require(outer and b == struct.pack('<III', 1970 << 13 | 26, 0, 0), 'epoch')
                    data[dst] = dict(epoch=b.hex())
                else:
                    require(b.decode() in KEYS[outer], 'unexpected key')
                    data[dst] = dict(key=b.decode())
            elif len(b) in (164, 36):
                table = obj.relocs[i]
                require(len(b) == (36 if outer else 164) and len(table)*4 == len(b), 'switch extent')
                arms = []
                for at in range(0, len(b), 4):
                    k, to, a = table[at]
                    label = to['st_value'] + a - at - fn[4]
                    require(k == 2 and to['st_shndx'] == fn[3] and 0 <= label < n, 'switch label')
                    require(dst + struct.unpack('<i', t.read(dst+at, 4))[0] == start+label, 'switch arm')
                    arms.append(label)
                data[dst] = dict(arms=arms)
            else:
                (at, (k, sub, a)), = obj.relocs[i].items()
                require(k == 1 and a == 0, 'pointer')
                ptr = t.rel[dst+at]
                if len(b) == 24:
                    require(at == 0 and b[16:] == t.read(dst+16, 8), 'line/column')
                    length = struct.unpack('<Q', t.read(dst+8, 8))[0]
                    path = t.read(ptr, length)
                    require(path.endswith((b'/serde_json/src/read.rs', b'/serde_json/src/de.rs')), 'panic file')
                    data[dst] = dict(location=struct.unpack('<II', b[16:]), file=path.split(b'/')[-1].decode(),
                                     path_length=length)
                else:
                    require(len(b) == 32 and dst == vt and at == 24 and ptr == fmt and
                            b == t.read(vt, 32) and NAMES[outer] in sub.name, 'Expected vtable')
                    text = 'struct ' + NAMES[outer]
                    require(any(v.startswith(text.encode()) for v in census.expecting(t, vt)), 'Expected')
                    links[sub.name] = fmt
                    data[dst] = dict(method=fmt, expecting=text)
    if not outer:
        liquid, bucket = [(0x1e51aa0, 0x1ea6cb0), (0x3fe1dc0, 0x4075fc0)][index//2]
        for dst, count, token in [(liquid, 5, 'LiquidationCounters'), (bucket, 2, 'BucketCounter')]:
            label, = [key for key, addr in links.items() if addr == dst]
            require(token in label and sum(a == dst for _, a in direct) == count, 'nested counter')
    require(edges == direct, 'incomplete direct calls')
    require(vt in data and {v['key'] for v in data.values() if 'key' in v} == KEYS[outer], 'key set')
    require(sum('arms' in v for v in data.values()) == 1, 'switch')
    require(sum('epoch' in v for v in data.values()) == outer, 'default')
    target = t.read(start, n)
    require(placed == target and placed != t.read(start+1, n), 'placement')
    for i in range(n):
        placed[i] ^= 1
        require(placed != target, 'byte corruption')
        placed[i] ^= 1
    return dests, links, data, [parent+call, via, via_call]


def pair(directory, t, image, first, offset):
    paths = sorted((directory/'build/x86_64-unknown-linux-gnu/release/deps').glob('fam_a_decode_bin-*.rcgu.o'))
    path, = [p for p in paths if '.fam_a_decode-' in p.name and p.name.endswith('cgu.00.rcgu.o.rcgu.o')]
    obj = census.Obj(path)
    frames = unwind.Object(path.read_bytes())

    def reader(name):
        token = str(len(name)) + name
        fn, = [f for f in obj.funcs if token in f[0] and '18deserialize_struct' in f[0] and '7StrRead' in f[0]]
        return fn

    records, pool, targets = [], b'', {}
    for j, name in enumerate(NAMES):
        i = first + j
        parent, _, _, _, start, n, _, _ = CASES[i]
        fn = reader(name)
        ident, b, rel, sec, off = fn
        require(len(b) == n, 'body length ' + str(len(b)))
        caller = reader('Locus' if j else 'ExchangeCounters')
        edge, = [x-1 for x, k, s, a in caller[2] if k == 4 and symbol(obj, s) == ident]
        require(caller[1][edge] == 0xe8, 'compiler xref')
        frame = frames.frame(sec, off)
        require(image.fdes[start]['end'] == start+n and unwind.cause(frame, image.frame(start)) == 'equal', 'unwind')
        rows = census.rows_for(fn)
        for row, (_, _, s, _) in zip(rows, rel, strict=True):
            row['symbol'] = symbol(obj, s)
        candidates = [a for a in t.bylen[n] if census.byte_progress.compare(
            b, t.read(a, n), rows)['relocation_qualified']]
        require(candidates == [start], 'ambiguous or unmatched FDE ' + str(candidates))
        target = t.read(start, n)
        score = census.byte_progress.compare(b, target, rows)
        for idx in range(len(rows)):
            partial = rows[:idx] + rows[idx+1:]
            require(not census.byte_progress.compare(b, target, partial)['relocation_qualified'], 'omitted RELA')
        counts, bad, _ = census.operand_check(t, obj, fn, start)
        require(not bad, 'operand mismatch')
        destinations, links, data, xrefs = trace(t, obj, fn, i)
        for key, addr in links.items():
            require(targets.setdefault(key, addr) == addr, 'shared helper mismatch')
        records.append(dict(start=start, end=start+n, component='exchange', dependency=None,
                            offset=offset+len(pool), symbol=census.demangle([ident])[0], compiled=ident,
                            body_sha256=sha(b), target_body_sha256=sha(target), raw_equal_bytes=score['raw_equal_bytes'],
                            relocations=rows, destinations=destinations, operands=counts, data=data,
                            parent=parent, xrefs=xrefs, parent_source_size=len(caller[1]), source_call_offset=edge,
                            fde=image.fdes[start]['fde'], cie=frame['cie'].hex(), cfa=frame['cfa'].hex(),
                            lsda=frame['lsda'].hex()))
        pool += b
    require(targets[records[0]['compiled']] == records[0]['start'], 'inner call')
    return records, pool, helpers(paths, (path, obj), targets, t)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=4, help='first second first-rebuild second-rebuild')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(len({d.resolve() for d in args.dirs}) == 4, 'independent builds')
    t, image = census.Target(), unwind.load_target()
    require(sha(t.raw) == sha(image.data) == SHA, 'node identity')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    pool, rows, matches = b'', [], []
    for i in range(2):
        result = pair(args.dirs[i], t, image, 2*i, len(pool))
        require(result == pair(args.dirs[i+2], t, image, 2*i, len(pool)), 'two-build disagreement')
        records, bodies, found = result
        for r in records:
            n = r['end']-r['start']
            print(hex(r['start']), hex(r['end']), 'parent', hex(r['parent']), 'direct and sequence',
                  *(hex(x) for x in r['xrefs']), 'rebuilt parent', r['parent_source_size'], hex(r['source_call_offset']))
            print(n, 'bytes', r['raw_equal_bytes'], 'raw', n-4*len(r['relocations']), 'fixed',
                  dict(r['operands']), 'unwind equal, LSDA bytes', len(r['lsda'])//2)
        print('Helper definitions', dict(Counter(h['status'] for h in found.values())))
        matches.append(found)
        rows.extend(records)
        pool += bodies
    unique = len({r['body_sha256'] for r in rows})
    require(unique == len(rows), 'duplicate source')
    doc = dict(target_sha256=SHA, crate='fam_a_decode', windows=rows, windows_total=len(rows), helpers=matches,
               bytes_total=len(pool), unique_bodies=unique, raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows))
    print(doc['raw_equal_bytes'], '/', len(pool), 'raw. Displaced starts, shifted operands and byte flips rejected.')
    for f, b in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/f).write_bytes(b)
        require((HERE/f).read_bytes() == b, f)
    census.HERE = HERE
    census.verify()


if __name__ == '__main__':
    main()
