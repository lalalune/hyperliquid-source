"""RE-005 #3912. Place the BTreeSet<u32> comparator called by three vote predicates."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(HERE.parent / 'RE-005-global-vote-4d3bbe0'))
import compare as G
from byte_progress import load_registry, require
import register_census_delta

L, V = G.L, G.V
WINDOW_PREFIX = 'node115-aw-vote-tree-'
SHARD = ROOT / 'research/byte-windows/dep-rust-alloc-02.json'
CALLERS = {0x4d3dcd0: (0x4d3bbe0, 0x4d3c0d6),
           0x4ef6a20: (0x4ecbb50, 0x4ecbffb),
           0x4fb7650: (0x4fb0590, 0x4fb0a3b)}
TARGETS = tuple(CALLERS)


def extract(folder):
    V.rows.MINIMUM = 74
    fs = V.scan(folder.resolve())
    name, = [n for n in fs if '8BTreeMapm' in n and 'SetValZST' in n and '3Ord3cmp' in n]
    body, fields, frame = L.rebuild(folder, [name])[name]
    helper, = {f['symbol'] for f in fields}
    code, rels, lsda = V.describe(fs[helper])
    require('8Iterator4next' in helper and len(code) == 471, 'iterator')
    return dict(symbol=name, code=body.hex(), fields=fields, frame=frame,
                iterator=dict(symbol=helper, code=code.hex(), fields=rels, lsda=lsda.hex()))


def predict(t, obj):
    # Use the independent fourth copy and three calls in collect_seq.
    _, peer = G.check_child(t, 0x5857e60, obj)
    dest, = {int(r['destination'], 16) for r in peer}
    require({G.read_branch(t, 0x5022e60, p) for p in
             (0x5022ee4, 0x5022f13, 0x5022f88)} == {dest}, 'serializer witness')
    _, child = G.check_child(t, dest, obj['iterator'])
    require([r.get('destination') for r in child if 'slot' in r] == ['0x1680c10']*2,
            'unwrap_failed')
    require([r['offset'] for r in obj['fields']] == [196, 211, 235], 'three calls')
    placements = {}
    for a in TARGETS:
        code = bytearray.fromhex(obj['code'])
        require(len(code) == 265, 'object extent')
        for f in obj['fields']:
            i = f['offset']
            require(f['kind'] == 4 and f['addend'] == -4 and
                    f['symbol'] == obj['iterator']['symbol'] and
                    code[i-1:i+4] == b'\xe8'+bytes(4), 'PLT32')
            struct.pack_into('<i', code, i, dest-a-i-4)
        placements[a] = bytes(code)
    return dest, child, placements


def compare(t, obj):
    original = t.data
    trials = []
    try:
        for pad in (0, 255):
            t.data = bytearray(original)
            for a in TARGETS:
                require(len(t.body(a)) == 265, 'FDE extent')
                at = t.offset(a)
                t.data[at:at+265] = bytes([pad])*265
            trials.append(predict(t, obj))
    finally:
        t.data = original
    require(trials[0] == trials[1], 'unstable placement')
    dest, child, placements = trials[0]
    candidates = []
    for a, f in sorted(t.fdes.items()):
        if f['end'] - a != 471:
            continue
        try:
            G.check_child(t, a, obj['iterator'])
        except ValueError:
            continue
        candidates.append(a)
    require(dest in candidates and len(candidates) > 1, 'iterator alternatives')
    print('iterator', hex(dest), 'matching FDEs', *map(hex, candidates))
    doc = dict(target_sha256=V.insert.SHA, compiler=obj, iterator=dest,
               alternatives=candidates, iterator_references=child, records=[])
    output = bytearray()
    for a, placed in placements.items():
        require(G.read_branch(t, *CALLERS[a]) == a, 'caller')
        target, sites = G.check_child(t, a, obj)
        require(placed == target == t.body(a), 'placed bytes')
        require(L.frame(original, t.fdes[a], 265) == obj['frame'], 'CFI')
        raw = sum(x == y for x, y in zip(target, bytes.fromhex(obj['code']), strict=True))
        for other in candidates:
            if other == dest:
                continue
            bad = bytearray(placed)
            for f in obj['fields']:
                i = f['offset']
                struct.pack_into('<i', bad, i, other-a-i-4)
            require(bad != target, 'wrong iterator accepted')
        for i in (0, 196, 211, 235, 264):
            bad = bytearray(placed)
            bad[i] ^= 1
            require(bad != target, 'mutation')
        require(placed[:-1] != target and placed+bytes(1) != target, 'extent control')
        print(hex(a), hex(a+265), 'object', raw, 'placed', len(placed), 'fields', len(sites))
        doc['records'].append(dict(start=a, end=a+265, sha256=L.digest(placed),
                                   raw=raw, sites=sites, offset=len(output)))
        output.extend(placed)
    require(len({r['sha256'] for r in doc['records']}) == 3, 'distinct placements')
    print('Withheld 00/ff. CIE and CFI agree, no LSDA. Rejected alternate iterators, endpoints, fields and +/-1 lengths.')
    return doc, output


def build_delta(records, bodies_sha, census_sha):
    pins = {REL+'/bodies.bin': bodies_sha, REL+'/census.json': census_sha}
    windows = []
    require(tuple(r['start'] for r in records) == TARGETS, 'scope')
    for r in records:
        a = r['start']
        require(r['end'] == a+265, 'bounds')
        source = dict(path=REL+'/bodies.bin', encoding='binary', offset=r['offset'],
                      length=265, body_sha256=r['sha256'])
        windows.append(dict(id=WINDOW_PREFIX+format(a, 'x'), component='action-wire', dependency='rust-alloc', target='node115',
                            label=f'BTreeMap<u32, SetValZST>::cmp in vote ordering ({a:#x})',
                            start=a, end=r['end'], target_body_sha256=r['sha256'], source=source,
                            source_kind='rustc 1.95.0 alloc monomorphization with three target ranges withheld',
                            boundary_basis='Complete .text FDE, matching STT_FUNC, CIE and CFI, no LSDA',
                            evidence=REL+'/census.json'))
    return dict(windows=windows, evidence_sha256=pins)


def register(records):
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(SHARD.read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(shard, evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(L.INDEX.read_bytes())['evidence_sha256']
    L.replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', V.insert.SHA)
    t = V.insert.Target()
    if args.builds:
        a, b = args.builds
        obj = extract(a)
        require(a.resolve() != b.resolve() and obj == extract(b), 'compiler records')
        print('Two builds agree including iterator record.')
    else:
        require(not args.write and not args.register, 'need two builds')
        obj = json.loads((HERE/'census.json').read_bytes())['compiler']
    doc, output = compare(t, obj)
    for name, data in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', output)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    if args.register:
        register(doc['records'])


if __name__ == '__main__':
    main()
