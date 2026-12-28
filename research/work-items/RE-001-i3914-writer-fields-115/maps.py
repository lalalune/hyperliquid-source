"""RE-001 #3914. Distinguish the 630-byte UniqueKeyState writers via both ValueState paths."""
from collections import Counter
import csv
import json
import lzma
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
W = runpy.run_path(str(HERE/'verify.py'))
C, V, uc, R, require, encoded, sha = (W[k] for k in ('C', 'V', 'uc', 'R', 'require', 'encoded', 'sha'))
ARCHIVE = HERE/'maps.json.xz'
COPIES = {0x5369f10: 0x28a4d20, 0x36799d0: 0x289ced0, 0x5366180: 0x289ced0, 0x5369540: 0x289dea0}
# Offsets are measured at the first byte of the displacement, including for tail jumps.
ROUTES = {
    0x536d0f0: ((571, 0x3a1), (571, 0x23c, 0x139)),
    0x536deb0: ((571, 0x306, 0xe3), (571, 0x24c, 0x8e, 0xe3)),
    0x536f000: ((571, 0x306, 0xe3), (571, 0x24c, 0x8e, 0xe3)),
}
ENDS = {0x536d0f0: (0x5366d20, 0x53669c0), 0x536deb0: (0x5366180, 0x5368ac0),
        0x536f000: (0x53685f0, 0x53697e0)}


def source():
    path = HERE.parent/'RE-008-node115-consensus-identity-batch-31'
    doc = json.loads((path/'records.json').read_bytes())
    require(doc['target_sha256'] == uc.SHA256, 'original writer target')
    with (HERE.parent/'RE-001-node115-l1-shared-binary-inventory/operands.tsv').open() as f:
        old = {int(r['start'], 16): int(r['not_recorded']) for r in csv.DictReader(f, delimiter='\t')}
    refs = {r['start']: r for r in doc['records'] if old.get(r['start'])}
    require(len(refs) == 36 and not refs.keys() & COPIES.keys(), 'original set')
    refs.update({a: refs[b] for a, b in COPIES.items()})
    return {a: ('units12' if a >= 0x5300000 else 'b31',
                dict(r, source_body_sha256=r['source']['body_sha256']), old[a]) for a, r in refs.items()}


def follow(defs, pos, item):
    if pos[-1] != 630:
        return

    def step(pos, off, symbol):
        o, sec, b, _ = pos
        k, idx, add = o.relocations(sec)[b+off]
        name, child = defs.resolve(o, idx)
        require((k, add) == (4, -4) and child and symbol in name, 'writer specialization')
        return child

    collect = step(pos, 571, '11collect_seq')
    require(sha(encoded(C['helper'](*collect))) == item['links']['571'][1], 'collector')
    if collect[-1] == 1572:
        pair = step(collect, 588, '9serialize')
        item['path'] = [C['helper'](*p) for p in
                        (pair, step(collect, 945, 'ValueState'), step(pair, 313, 'ValueState'))]


def route(t, a, offsets):
    path = [a]
    for off in offsets:
        start = path[-1]
        require(start+off+4 <= t.fdes[start]['end'], 'caller boundary')
        op, delta = struct.unpack('<Bi', t.body(start+off-1, 5))
        dest = start+off+4+delta
        require(op == (0xe9 if off == 0xe3 else 0xe8) and dest in t.fdes, 'direct edge')
        path.append(dest)
    return path


def distinguish(t, a, choices, table):
    direct, buffered = [route(t, a, offsets) for offsets in ROUTES[a]]
    require((direct[-1], buffered[-1]) == ENDS[a], 'value destinations')
    require(len(choices) == 3, 'three unit-key instances')
    found = []
    for f in choices:
        pair, live, buf = f['path']
        require([313, 4, -4] in pair['fields'] and len(pair['code']) == 2*573, 'buffered pair')
        verdicts = []
        for path, rec in ((direct, live), (buffered, buf)):
            result, _ = C['compare'](t, path[-1], rec)
            verdicts.append(result)
            table.append('\t'.join([hex(a), 'direct' if path is direct else 'buffered',
                                    ' '.join(map(hex, path)), str(len(rec['code'])//2), result]))
        require(verdicts in (['match']*2, ['extent']*2), 'inconsistent routes')
        if verdicts == ['match']*2:
            found.append(f)
    require(len(found) == 1, 'ambiguous endpoints')
    return found[0]


def check(doc, rows, nd, t):
    require(doc['target_sha256'] == uc.SHA256 and
            all(sha(encoded(v)) == k for k, v in doc['children'].items()), 'archive')
    old = W['audit'](rows)
    counts, outcomes = Counter(), Counter()
    paths = ['start\tmode\taddresses\tcompiled\tverdict']
    data = ['start\toffset\taddress\tkey\tprior']
    calls = ['start\toffset\tdestination\tcompiled\tnode\tverdict\tdifferences\trole']
    for a, (build, r, missing) in sorted(rows.items()):
        choices = doc['functions'][build+'/'+r['source_body_sha256']]
        f = choices[0]
        code = bytes.fromhex(f['code'])
        n = len(code)
        require(sha(code) == r['source_body_sha256'] and f['symbol'] == W['short'](r['symbol']) and
                f['unwind'] == V['frame'](t.frame(a)), 'caller')
        for c in choices:
            require(all(c[k] == f[k] for k in ('fields', 'symbol', 'code', 'unwind')), 'different writer')
        _, placed = R['place'](nd, a, code, f['fields'], {})
        if a in ROUTES:
            f = distinguish(t, a, choices, paths)
        else:
            # Select on the actual write_map_len body, never on symbol order.
            off = str(placed[0]['offset'])
            _, dest = C['destination'](t, nd.i, a, placed[0], f['fields'][0])
            f, = [c for c in choices if C['compare'](t, dest, doc['children'][c['links'][off][1]])[0] == 'match']
        counts.update(size=n, fixed=n-4*len(placed), raw=sum(b == c for b, c in zip(code, t.body(a, n), strict=True)))
        seen = set()
        for field, op in zip(f['fields'], placed, strict=True):
            off, _, _, desc = field
            if desc[0] != 'call':
                require(desc[0] == 'bytes' and op['content'] == R['N'].EQUAL, 'literal')
                key = bytes.fromhex(desc[1]).decode()
                data.append('\t'.join([hex(a), str(off), hex(op['destination']), key, old[a][off]]))
                seen.add(off)
                continue
            _, dest = C['destination'](t, nd.i, a, op, field)
            name, digest = f['links'][str(off)]
            child = doc['children'][digest]
            result, diff = C['compare'](t, dest, child)
            require(result in ('match', 'extent', 'body'), 'child')
            if 'write_map_len' in name or 'write_array_len' in name:
                require(result == 'match', 'header')
                counts['headers'] += 1
            outcomes[result] += 1
            calls.append('\t'.join(map(str, [hex(a), off, hex(dest), len(child['code'])//2,
                                            t.fdes[dest]['end']-dest, result, ','.join(map(str, diff)), name])))
        require(seen == old[a].keys() and sum(old[a][i].startswith('not recorded') for i in seen) == missing,
                'operand history')
        counts['unrecorded'] += missing
    print('node #115', uc.SHA256, sha(encoded(doc)))
    print(len(rows), 'writers', len(data)-1, 'data', dict(sorted(counts.items())))
    print(len(calls)-1, 'code references', dict(sorted(outcomes.items())))
    print('three direct and three buffered paths, twelve crossed endpoints rejected')
    return ['\n'.join(x)+'\n' for x in (data, calls, paths)]


def run(folder=None):
    rows = source()
    raw = lzma.decompress(ARCHIVE.read_bytes())
    if folder is not None:
        require(encoded(W['extract'](folder, rows, waves=('b31', 'units12'), follow=follow)) == raw, 'objects')
    tables = check(json.loads(raw), rows, R['N'].Node(R['E'].Image()), uc.load_target())
    for name, table in zip(('maps', 'map-edges', 'map-paths'), tables, strict=True):
        require((HERE/(name+'.tsv')).read_text() == table, name)


if __name__ == '__main__':
    run(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
