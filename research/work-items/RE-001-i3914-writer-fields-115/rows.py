"""RE-001 #3914. Which UniqueKeyState does each of 25 buffered trackers write?"""
from collections import Counter
import csv
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE/'quorum.py'))
V, R, F, C, uc, encoded, require = (Q[k] for k in ('V', 'R', 'F', 'C', 'uc', 'encoded', 'require'))
route = runpy.run_path(str(HERE/'maps.py'))['route']
ARCHIVE = HERE/'rows.json.xz'
POLICY = {'base': 0x2757cd0, 'policy': 0x420ccf0, 'vectors': 0x58dcc10}
# Caller, collector, displacement of the direct element call, element.
PATHS = (
    (0x28a6990, 0x22242b0, 899, 0x28a4aa0),
    (0x28a6bf0, 0x220afb0, 937, 0x28a5430),
    (0x28a7570, 0x224c890, 899, 0x28a4d20),
    (0x28a7a80, 0x2252540, 899, 0x28a17a0),
    (0x28a7cd0, 0x222c4e0, 883, 0x28a05e0),
    (0x28a81d0, 0x22551f0, 899, 0x28a0b10),
    (0x28a8c20, 0x224a8e0, 899, 0x28a3b60),
    (0x28a8ea0, 0x223d050, 899, 0x28a1040),
    (0x28a90f0, 0x2258ef0, 899, 0x28a3490),
    (0x28a9370, 0x221e1c0, 899, 0x28a2830),
    (0x3684050, 0x4136270, 937, 0x367d890),
    (0x3684750, 0x413ab50, 883, 0x3680a10),
    (0x3685130, 0x418a200, 899, 0x367f100),
    (0x3686090, 0x417db60, 899, 0x3683170),
    (0x3686540, 0x4174db0, 899, 0x3681fb0),
    (0x5370490, 0x52b4d30, 939, 0x536a470),
    (0x53706e0, 0x5298980, 945, 0x536d0f0),
    (0x5370950, 0x5276f10, 939, 0x536b800),
    (0x53716c0, 0x52e35f0, 923, 0x536a1f0),
    (0x5371910, 0x52d1000, 939, 0x536eab0),
    (0x5371b90, 0x52a6f50, 939, 0x536f000),
    (0x5372500, 0x52eb9f0, 907, 0x5369f10),
    (0x5372990, 0x52cc2e0, 939, 0x536e3e0),
    (0x53730f0, 0x52b6560, 955, 0x536c740),
    (0x53735b0, 0x52ed6c0, 939, 0x536deb0),
)
GROUPS = {
    tag: sorted([POLICY[tag]] + [x for a, _, _, b in PATHS if lo < a < hi for x in (a, b)])
    for tag, lo, hi in (('base', 0x2800000, 0x2900000), ('policy', 0x3600000, 0x3700000),
                        ('vectors', 0x5300000, 0x5400000))
}


def capture(path, nd, t):
    return {k: Q['capture'](path, nd, t, k, group=group) for k, group in GROUPS.items()}


def bind(t, nd, a, f, g, key, log):
    _, placed = R['place'](nd, a, bytes.fromhex(f['code']), f['fields'], {})
    calls = [(field, p) for field, p in zip(f['fields'], placed, strict=True) if field[3][0] == 'call']
    candidates = g['copies'][key]
    targets, counts = {}, Counter()
    viable = 0
    for i, copy in enumerate(candidates):
        results = []
        for (field, p), (off, name, digest) in zip(calls, copy, strict=True):
            require(field[0] == off and field[3][1] in (name, '?'), 'caller symbol')
            form, dest = C['destination'](t, nd.i, a, p, field)
            rec = g['helpers'][digest]
            status, delta = C['compare'](t, dest, rec)
            if not results:
                require('write_map_len' in name, 'map header')
                if status != 'match':
                    require(status == 'extent' and len(rec['code']) == 2*307, 'map control')
                    results = None
                    break
            results.append((off, name, dest, len(rec['code'])//2, status, delta, form))
        if not results:
            continue
        viable += 1
        for off, name, dest, size, status, delta, form in results:
            require(targets.setdefault(off, dest) == dest, 'edge')
            counts[status] += 1
            log.append('\t'.join(map(str, [hex(a), i, off, form, hex(dest), size, t.fdes[dest]['end']-dest,
                                         status, ','.join(map(str, delta)), name])))
    require(viable in (1, 2) and len(targets) == len(calls), 'header selection')
    counts['discarded'] = len(candidates)-viable
    counts['extra'] = viable-1
    return targets, counts


def trace(t, edges, sizes, builds):
    paths = ['start\tbytes\thsc\touter_field\tcollector\tinner_field\tinner\tinner_bytes']
    pairs = Counter()
    for a, collector, call, child in PATHS:
        outer = edges[a]
        last = max(outer)
        require(outer[last] == collector and route(t, a, (last, call)) == [a, collector, child],
                'direct state writer')
        # The no-op policy writes [] using the same array header as the tuple form.
        if sizes[a] in (624, 636, 645):
            policy = outer[237]
            require(policy == POLICY[builds[a]] and sizes[policy] in (275, 312), 'policy writer')
        else:
            policy = outer[231]
            require(policy == list(outer.values())[1], 'empty array header')
        pairs[sizes[a], sizes[child]] += 1
        paths.append('\t'.join(map(str, (hex(a), sizes[a], hex(policy), last, hex(collector),
                                         call, hex(child), sizes[child]))))
    require(pairs == {(585, 664): 2, (585, 710): 2, (600, 630): 4, (624, 630): 3, (636, 664): 6,
                      (645, 710): 2, (583, 630): 3, (597, 730): 3}, 'tracker classes')
    return paths


def check(doc, nd, t):
    with (HERE.parent/'RE-001-node115-l1-shared-binary-inventory/operands.tsv').open() as src:
        prior = {int(r['start'], 16): int(r['not_recorded']) for r in csv.DictReader(src, delimiter='\t')}
    with (HERE/'maps.tsv').open() as src:
        seen = {int(r['start'], 16) for r in csv.DictReader(src, delimiter='\t')}
    rows = ['start\tbuild\tbytes\tfixed\tnot_recorded\tkeys\taddresses']
    calls = ['start\tcandidate\toffset\tform\tdestination\tcompiled\tnode\tresult\tdifferences\tsymbol']
    builds, sizes, edges = {}, {}, {}
    total, results = Counter(), Counter()
    for tag, addresses in GROUPS.items():
        g = doc[tag]
        require(all(F['sha'](encoded(r)) == k for k, r in g['helpers'].items()), 'helper digest')
        for a, key, f, stats, data in V['check_group'](g['parent'], nd, t, tag, addresses):
            builds[a] = tag
            sizes[a] = stats['size']
            total.update(stats)
            fields = [bytes.fromhex(d[1]).decode('ascii') for _, _, _, d in f['fields'] if d[0] == 'bytes']
            require(len(data) == len(fields) == prior[a], 'data count')
            if a in POLICY.values():
                require(fields == ['q', 'i'], 'policy fields')
            elif a in {row[0] for row in PATHS}:
                require(fields == ['name', 'hsc', 'i'], 'tracker fields')
            else:
                require(set(fields)-{'QuorumStatus'} == {'qst', 'vts', 'Q', 'N'}, 'state fields')
            new = 0 if a in seen else len(data)
            total.update(new=new, fresh=int(bool(new)))
            rows.append('\t'.join(map(str, (hex(a), tag, sizes[a], stats['fixed'], new,
                                            ' '.join(fields), ' '.join(map(hex, data.values()))))))
            edges[a], counts = bind(t, nd, a, f, g, key, calls)
            results.update(counts)
    require(len(sizes) == 53 and len({p[1] for p in PATHS}) == 25, 'writer population')
    paths = trace(t, edges, sizes, builds)
    print('node #115', uc.SHA256)
    print('53 FDEs', F['sha'](encoded(doc)))
    print(dict(sorted(total.items())))
    print(dict(sorted(results.items())))
    return {'rows.tsv': rows, 'rows-paths.tsv': paths, 'rows-edges.tsv': calls}


if __name__ == '__main__':
    node = R['N'].Node(R['E'].Image())
    target = uc.load_target()
    write = len(sys.argv) == 3 and sys.argv[1] == '--write'
    if len(sys.argv) > 1:
        packed = lzma.compress(encoded(capture(Path(sys.argv[-1]), node, target)))
        if write:
            ARCHIVE.write_bytes(packed)
        require(ARCHIVE.read_bytes() == packed, 'rebuild')
    for filename, records in check(json.loads(lzma.decompress(ARCHIVE.read_bytes())), node, target).items():
        path = HERE/filename
        raw = ('\n'.join(records)+'\n').encode()
        if write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, filename)
