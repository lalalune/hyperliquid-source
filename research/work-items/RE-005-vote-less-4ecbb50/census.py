"""RE-005 #3912. Two vote less-than predicate instances, one Rust symbol."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(ROOT).as_posix()
PRIOR = HERE.parent/'RE-005-global-vote-4d3bbe0'
sys.path.insert(0, str(PRIOR))
import compare as G
from byte_progress import load_registry, require
import register_census_delta

L, V = G.L, G.V
TARGETS = (0x4ecbb50, 0x4fb0590)
WINDOW_PREFIX = 'node115-aw-global-vote-less-'


def extract(folder):
    V.rows.MINIMUM = 74
    fs = V.scan(folder.resolve())
    name, = [n for n in fs if n.endswith('13vote_ordering4less')]
    code, fields, frame = L.rebuild(folder, [name])[name]
    require(len(code) == 3358 and len(fields) == 40, 'predicate')
    helpers = {}
    for n in sorted({r['symbol'] for r in fields if r['kind'] == 4}):
        b, r, l = V.describe(fs[n])
        helpers[n] = dict(code=b.hex(), fields=r, lsda=l.hex())
    return dict(symbol=name, code=code.hex(), fields=fields, frame=frame, helpers=helpers)


def map_calls(t):
    # Match instantiations by type, ignoring the final instantiating crate.
    prior = json.loads((PRIOR/'comparison.json').read_bytes())['compiler']
    obj = prior['objects'][prior['names'][str(G.CMP)]]
    _, rows = G.check_child(t, 0x542ad20, obj)
    maps = {}
    for r, row in zip(obj['fields'], rows, strict=True):
        n = r['symbol']
        if '5L1Map' in n:
            dest = int(row['destination'], 16)
            G.check_child(t, dest, prior['objects'][n])
            maps[n.split('3Ord3cmp')[0]] = dest
    require(len(maps) == 12, 'map set')
    return maps


def predict(t, obj):
    maps = map_calls(t)
    base, ro = L.section(t.data, '.rodata')
    got, slots = L.section(t.data, '.got')
    memcmp, = [a for a, n in t.imports.items() if n == 'memcmp' and got <= a < got+len(slots)]
    pool = {}
    for a, f in sorted(t.fdes.items()):
        if 0x471fa30 <= a < 0x5122670 and a not in TARGETS:
            pool.setdefault(f['end']-a, []).append(a)
    matches = {}
    for name, h in obj['helpers'].items():
        if '5L1Map' in name:
            matches[name] = [maps[name.split('3Ord3cmp')[0]]]
        elif 'SliceOrd' in name:
            dest = G.read_branch(t, 0x57d5580, 0x57d5c97)
            require(dest == G.read_branch(t, 0x57d5580, 0x57d5cbf), 'slice sites')
            G.check_child(t, dest, h)
            matches[name] = [dest]
        else:
            matches[name] = []
            for a in pool[len(h['code'])//2]:
                try:
                    G.check_child(t, a, h)
                except ValueError:
                    continue
                matches[name].append(a)
    results = {}
    for start in TARGETS:
        out = bytearray.fromhex(obj['code'])
        sites = []
        for f in obj['fields']:
            i, n = f['offset'], f['symbol']
            require(f['addend'] == -4 and out[i:i+4] == bytes(4), 'relocation')
            if f['kind'] == 9:
                require(n == 'memcmp', 'import')
                dest = memcmp
            elif f['kind'] == 2:
                dest, = L.locate_switch(ro, base, start, f['constant']['switch'])
            else:
                require(f['kind'] == 4 and matches[n], n)
                dest = min(matches[n], key=lambda a: abs(a-start))
            struct.pack_into('<i', out, i, dest-start-i-4)
            sites.append(dict(offset=i, destination=dest))
        results[start] = bytes(out), sites
    return matches, results


def compare(t, obj):
    original = t.data
    trials = []
    try:
        for pad in (0, 255):
            t.data = bytearray(original)
            for a in TARGETS:
                require(len(t.body(a)) == 3358, 'extent')
                at = t.offset(a)
                t.data[at:at+3358] = bytes([pad])*3358
            trials.append(predict(t, obj))
    finally:
        t.data = original
    require(trials[0] == trials[1], 'held out text affected prediction')
    matches, predictions = trials[0]
    doc = dict(target_sha256=V.insert.SHA, compiler=obj, matches=matches, records=[])
    output = bytearray()
    for a, (placed, sites) in predictions.items():
        target = t.body(a)
        require(placed == target, 'placement')
        G.check_child(t, a, obj)
        require(L.frame(original, t.fdes[a], len(target)) == obj['frame'], 'frame')
        raw = sum(x == y for x, y in zip(target, bytes.fromhex(obj['code']), strict=True))
        rejected = 0
        for site, f in zip(sites, obj['fields'], strict=True):
            i = site['offset']
            for alt in matches.get(f['symbol'], []):
                if alt != site['destination']:
                    bad = bytearray(placed)
                    struct.pack_into('<i', bad, i, alt-a-i-4)
                    require(bad != target, 'alternate')
                    rejected += 1
        for i in [0, len(placed)-1] + [s['offset'] for s in sites]:
            bad = bytearray(placed)
            bad[i] ^= 1
            require(bad != target, 'mutation')
        require(placed[:-1] != target and placed+bytes(1) != target, 'extent control')
        print(hex(a), hex(a+len(placed)), 'object', raw, 'placed', len(placed),
              'fields', len(sites), 'alternatives rejected', rejected)
        doc['records'].append(dict(start=a, end=a+len(placed), sha256=L.digest(placed),
                                   raw=raw, sites=sites, offset=len(output)))
        output.extend(placed)
    require(len({r['sha256'] for r in doc['records']}) == 2, 'distinct placements')
    print('Both withheld with 00/ff. CIE and CFI agree, no LSDA. Rejected endpoints, fields and +/-1 lengths.')
    return doc, output


def build_delta(records, bodies_sha, census_sha):
    pins = {REL+'/bodies.bin': bodies_sha, REL+'/census.json': census_sha}
    windows = []
    require(tuple(r['start'] for r in records) == TARGETS, 'scope')
    for r in records:
        a = r['start']
        require(r['end'] == a+3358, 'bounds')
        source = dict(path=REL+'/bodies.bin', encoding='binary', offset=r['offset'],
                      length=3358, body_sha256=r['sha256'])
        windows.append(dict(id=WINDOW_PREFIX+format(a, 'x'), component='action-wire', target='node115',
                            label=f'VoteGlobalAction::cmp == Less ({a:#x})',
                            start=a, end=r['end'], target_body_sha256=r['sha256'], source=source,
                            source_kind='independent Rust predicate with paired text withheld for placement',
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
    shard = json.loads(L.SHARD.read_bytes())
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
    L.SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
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
        print('Two builds agree including all direct child records.')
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
