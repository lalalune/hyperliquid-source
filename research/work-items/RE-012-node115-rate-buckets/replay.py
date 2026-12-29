"""Replay both rate-limiter resets and distinguish their key types via call paths."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-tcp-stream-polls'))
from verify import (SHA256, Object, compare, cstring, displacement, load_image,
                    require, sha, stable, summarize)

PATH = 'net_utils/src/rate_limiter.rs'
# Reset entry, outgoing collector and key-hash helper in the target ELF.
ROUTES = {'ip': (0x59db990, 0x5b98500, 0x4e527a0),
          'key20': (0x59db700, 0x5b6e420, 0x4e52940)}
CALLS = {
    0x5617370: [0x5a5de24, 0x5a5fffe, 0x5a62fb8],
    0x5617fc0: [0x595ee07],
    0x59db990: [0x56173a8],
    0x59db700: [0x5617ff8],
    0x59db3a0: [0x5a5de3c, 0x5a60018, 0x5a62fcf],
    0x4ef76e0: [0x59db400],
    0x4ef7fb0: [0x59db54f, 0x59db624],
    0x4ef8bb0: [0x59db64a],
    0x4e3ecc0: [0x59db69e],
    0x4e527a0: [0x5b985b4, 0x5b9885a],
    0x4e52940: [0x595ee52, 0x5b6e4d8, 0x5b6e74e],
    0x4ef8440: [0x595f073, 0x595f167],
    0x4ef8a10: [0x595f199],
    0x4e3e440: [0x595f1f4],
    0x57d32a0: [0x59db924, 0x59dbbb4],
}
SITES = [
    (0x4784414, 0x478459b), (0x5a5ff8d, 0x5a60025),
    (0x5a5de17, 0x5a5de41), (0x5a62fa6, 0x5a62fd4),
    (0x595ed9a, 0x595ee57), (0x595f002, 0x595f078),
    (0x595f135, 0x595f199), (0x5617370, 0x56173ad), (0x5617fc0, 0x5617ffd),
    (0x59db3a0, 0x59db6f4), (0x4ef8c66, 0x4ef8c71), (0x4ef8d10, 0x4ef8d1c),
    (0x4ef8da9, 0x4ef8dcc), (0x4ef8184, 0x4ef8190), (0x4ef81cc, 0x4ef81f2),
    (0x57d32a0, 0x57d3365), (0x57d33ed, 0x57d3447),
    (0x5b98572, 0x5b985b9), (0x5b98604, 0x5b98692), (0x5b98754, 0x5b9877f),
    (0x5b6e492, 0x5b6e4dd), (0x5b6e536, 0x5b6e56a), (0x5b6e636, 0x5b6e65d),
    (0x4e52986, 0x4e52993),
]


def read(im, pc, n):
    pos = im.offset(pc)
    return im.blob[pos:pos+n]


def static_evidence(im):
    edges, sites = [], []
    for callee, callers in CALLS.items():
        for pc in callers:
            op = read(im, pc, 5)
            require(op[0] == 0xe8 and displacement(pc, op, 1) == callee, f'wrong call {pc:#x}')
            edges.append(dict(pc=pc, data=op.hex(), caller=im.fde(pc), target=im.exact_fde(callee)))
    for a, b in SITES:
        fde = im.fde(a)
        require(b <= fde[1], f'range outside FDE {a:#x}')
        sites.append(dict(pc=a, fde=fde, data=read(im, a, b-a).hex()))
    slots = []
    for pc, target in [(0x57d32c3, 0x1629690), (0x57d32cf, 0x154ce40),
                       (0x57d32f0, 0x15027d0), (0x59db67b, 0x14c2c50)]:
        op = read(im, pc, 6)
        slot = displacement(pc, op, 2)
        require(op[:2] == b'\xff\x15' and im.relative()[slot] == target, 'helper call')
        slots.append(dict(pc=pc, slot=slot, fde=im.exact_fde(target)))
    for pc, data in [(0x59db52f, '7623'), (0x59db55b, '480f44c5'), (0x59db5ff, '7028'),
                     (0x59db604, '7623'), (0x59db62d, '7678'), (0x59db655, '7552'),
                     (0x5a5ffeb, '0f97'), (0x5a6000b, 'ba01000000b9e8030000'),
                     (0x5a5de31, 'b910270000'), (0x5a62fc2, 'ba01000000b901000000'),
                     (0x4784548, 'bab0000000')]:
        require(read(im, pc, len(data)//2).hex() == data, f'site {pc:#x}')
    require(struct.unpack('<Q', read(im, 0x478442d, 8)) == (0x757b12c00,), 'bucket origin')
    require(read(im, 0x938671, 14) == b'reset_counters', 'counter name')
    return dict(target_sha256=SHA256, calls=edges, slots=slots, sites=sites, records=[])


def routes(directory):
    deps = directory / 'release/deps'
    root, = (f.name for f in deps.glob('rate_buckets-????????????????')
             if f.samefile(deps.parent / 'rate-buckets'))
    functions = {}
    for path in sorted(deps.glob(root + '.rate_buckets.*.o')):
        obj = Object(path)
        for name, sec, at, size, kind in obj.symbols:
            if kind == 2 and sec.startswith('.text.') and any(x in name for x in
                    ['5reset', '9from_iter', '8hash_one', '4next17h', 'Hash$GT$4hash']):
                require(at == 0 and len(obj.data[sec]) == size and name not in functions, 'symbol extent')
                functions[name] = (obj, sec)

    def child(name, part):
        obj, sec = functions[name]
        called, = {n for _, _, _, (n, *_) in obj.rela(sec) if part in n}
        return called.removeprefix('.text.')

    selected = {}
    for name in functions:
        if '5reset' not in name:
            continue
        collect = child(name, '9from_iter')
        obj, sec = functions[collect]
        path = [name, collect]
        if any('4next17h' in sym[0] for _, _, _, sym in obj.rela(sec)):
            path.append(child(collect, '4next17h'))
        path.append(child(path[-1], '8hash_one'))
        obj, sec = functions[path[-1]]
        code = obj.data[sec]
        # Confirm the IP hash by a full body comparison below. The second
        # hash includes a twenty-byte write. Never pick by reset order.
        if len(code) == 404:
            key = 'ip'
        else:
            if b'\xba\x14\x00\x00\x00' not in code:
                helper = child(path[-1], 'Hash$GT$4hash')
                obj, sec = functions[helper]
                require('Key20' in helper and b'\xba\x14\x00\x00\x00' in obj.data[sec], '20-byte hash input')
            key = 'key20'
        require(key not in selected, 'duplicate key path')
        selected[key] = path
    require(selected.keys() == ROUTES.keys(), 'incomplete reset paths')
    return functions, selected


def bindings(im, start, body, obj, sec, collector):
    rows = []
    for off, kind, add, (sym, s, pos, _, _) in obj.rela(sec):
        require(add == -4 and kind in [2, 4, 9], 'unexpected fixup')
        dest = displacement(start, body, off)
        row = dict(offset=off, symbol=stable(sym), operand=dest)
        if kind == 2:
            require(dest == 0x64b6f68 and im.location(dest, im.relative()) == (PATH, 131, 20), 'Location')
            require(obj.data[s][pos+8:pos+24] == struct.pack('<QII', len(PATH), 131, 20), 'object Location')
            (o, k, a, (_, path, v, _, _)), = obj.rela(s)
            require((o, k) == (pos, 1) and obj.data[path][v+a:v+a+len(PATH)] == PATH.encode(), 'file path')
            row['location'] = [PATH, 131, 20]
        elif kind == 4:
            if '9from_iter' in sym:
                require(dest == collector, 'collector')
            else:
                require('7refresh' in sym and dest == 0x57d32a0, 'refresh')
            row['callee'] = im.exact_fde(dest)
        elif sym == 'memset':
            require(dest == 0x64df750, 'memset operand')
            idx, = (i for p, k, _, i in im.relocations() if k == 6 and p == dest)
            pos = struct.unpack_from('<I', im.blob, im.named['.dynsym']['offset'] + idx*24)[0]
            require(cstring(im.blob, im.named['.dynstr']['offset']+pos) == sym, 'import')
        else:
            require(sym == '_rjem_sdallocx' and im.relative().get(dest) == 0x635de30, 'free operand')
            row['target'] = im.relative()[dest]
        rows.append(row)
    require(len(rows) == 10, 'missing fixup')
    return rows


def replay(directory):
    im = load_image()
    report = static_evidence(im)
    functions, selected = routes(directory)
    chunks, offset = [], 0
    for key, (start, collector, hash_pc) in ROUTES.items():
        path = selected[key]
        for i, (pc, name) in enumerate([(start, path[0]), (collector, path[1]), (hash_pc, path[-1])]):
            obj, sec = functions[name]
            code = obj.data[sec]
            _, end = im.exact_fde(pc)
            body = read(im, pc, end-pc)
            row = dict(key=key, start=pc, end=end, symbol=stable(name), source_offset=offset,
                       source_size=len(code), source_body_sha256=sha(code), target_body_sha256=sha(body),
                       comparison=None)
            if i == 0:
                row['object_path'] = [stable(n) for n in path]
                row['bindings'] = bindings(im, pc, body, obj, sec, collector)
            if len(code) == len(body):
                masks = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in obj.rela(sec)]
                row.update(comparison=compare(code, body, masks), relocations=masks)
                require(row['comparison']['relocation_qualified'], 'unmatched instructions')
                if i == 0:
                    for location in [0x8e, 0x121, 0x217]:
                        bad = bytearray(body)
                        bad[location] ^= 1
                        require(not compare(code, bad, masks)['relocation_qualified'], 'instruction edit')
                    for off in [0x5e, 0x220, 0x225]:
                        bad = bytearray(body)
                        bad[off] ^= 1
                        require(compare(code, bad, masks)['relocation_qualified'], 'mask')
                        try:
                            bindings(im, pc, bad, obj, sec, collector)
                        except ValueError:
                            continue
                        raise ValueError('modified operand passed')
            else:
                require(i == 1 or (i == 2 and key == 'key20'), 'unexpected extent mismatch')
            chunks.append(code.hex() + '\n')
            offset += len(code)
            report['records'].append(row)
    report['resets'] = summarize([r['comparison'] for r in report['records'] if r['start'] in (0x59db700, 0x59db990)])
    return report, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = replay(args.directory)
    for filename, data in [('records.json', json.dumps(report, indent=2) + '\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / filename).write_text(data, encoding="utf-8")
        else:
            require((HERE / filename).read_text(encoding="utf-8") == data, filename + ' differs')
    print(SHA256, report['resets'])
    print(len(report['calls']), 'direct calls, four indirect calls, 12 mutations verified')
    for r in report['records']:
        print(hex(r['start']), r['key'], r['end']-r['start'], r['source_size'],
              r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')
