"""Node 115. Resolve three action comparison dispatchers with their text withheld."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'research/work-items/RE-005-vote-compare-4d3ae00'))
import link as L
from byte_progress import require

V = L.V
CMP, EQ, VALIDATOR = 0x4d3bbe0, 0x4e08ed0, 0x4e0b6a0
SCOPE = {CMP: ('16VoteGlobalAction', '3Ord3cmp', 3504),
         EQ: ('16VoteGlobalAction', '9PartialEq2eq', 2691),
         VALIDATOR: ('21ValidatorL1VoteAction', '9PartialEq2eq', 449)}
# Pairs of disjoint call sites in 0x4e41510 and 0x5378220. Mapping to
# the object relocation is a hypothesis, checked against each helper below.
WITNESS = {
    0xb9: (0x4e41fce, 0x5378f10),
    0x1d0: (0x4e4201c, 0x5378fa1),
    0x1e2: (0x4e42a84, 0x5378fc7),
    0x1f4: (0x4e42035, 0x5378fb4),
    0x206: (0x4e42d2f, 0x5378f8e),
    0x406: (0x4e42a9d, 0x53793d4),
    0x44a: (0x4e42b5c, 0x53796fa),
    0x4eb: (0x4e42a0e, 0x53793c1),
    0x4fd: (0x4e42c81, 0x53793ae),
    0x5d1: (0x4e42beb, 0x5379432),
    0x6a2: (0x4e440d8, 0x537a0b9),
    0x6c2: (0x4e44103, 0x537a0cf),
    0x6d4: (0x4e43213, 0x537941f),
}


def extract(folder):
    V.rows.MINIMUM = 74
    fs = V.scan(folder.resolve())
    names = {}
    for addr, (kind, trait, _) in SCOPE.items():
        names[str(addr)], = [n for n in fs if kind+'NtNt' in n and n.endswith(trait)]
    main = L.rebuild(folder, names.values())
    objects = {}
    for n, (b, r, frame) in main.items():
        objects[n] = dict(code=b.hex(), fields=r, frame=frame)
    children = {f['symbol'] for _, fields, _ in main.values() for f in fields if f['kind'] == 4}
    for n in sorted(children - set(main)):
        b, r, lsda = V.describe(fs[n])
        objects[n] = dict(code=b.hex(), fields=r, lsda=lsda.hex())
    return dict(names=names, objects=objects)


def check_child(t, addr, obj):
    return V.compare(t, addr, bytes.fromhex(obj['code']), obj['fields'], bytes.fromhex(obj.get('lsda', '')))


def read_branch(t, parent, site):
    require(parent <= site and site+5 <= t.fdes[parent]['end'], 'witness extent')
    ins = t.read(site, 5)
    require(ins[0] in (0xe8, 0xe9), 'branch opcode')
    dest = site+5+struct.unpack_from('<i', ins, 1)[0]
    require(dest in t.fdes, 'branch destination')
    return dest


def tree_peers(t, peer, pool):
    # The older comparison calls an outlined tree iterator at three sites.
    def signature(a):
        body = bytearray(t.body(a))
        calls = [read_branch(t, a, a+i) for i in (195, 210, 234)]
        require(len(set(calls)) == 1, 'iterator')
        for i in (195, 210, 234):
            body[i+1:i+5] = bytes(4)
        return body
    require(len(t.body(peer)) == 265, 'peer tree')
    want = signature(peer)
    hits = []
    for a in pool[265]:
        if t.body(a)[:195] == want[:195] and signature(a) == want:
            hits.append(a)
    return hits


def predict(t, build):
    pool = {}
    for a, f in sorted(t.fdes.items()):
        if 0x471fa30 <= a < 0x5122670 and a not in SCOPE:
            pool.setdefault(f['end']-a, []).append(a)
    base, ro = L.section(t.data, '.rodata')
    got, slots = L.section(t.data, '.got')
    objs = build['objects']
    cmp_obj = objs[build['names'][str(CMP)]]
    peers = {}
    for a in (0x542ad20, 0x1d68ec0):
        _, rows = check_child(t, a, cmp_obj)
        peers[a] = {r['offset']: int(r['destination'], 16) for r in rows if 'destination' in r}
    result = {}
    for start in SCOPE:
        obj = objs[build['names'][str(start)]]
        out = bytearray.fromhex(obj['code'])
        sites = []
        for r in obj['fields']:
            i, n = r['offset'], r['symbol']
            require(r['addend'] == -4 and out[i:i+4] == bytes(4), 'displacement')
            options = []
            if r['kind'] == 9:
                require(n in ('memcmp', 'bcmp'), 'import')
                dest, = [a for a, name in t.imports.items() if name == n and got <= a < got+len(slots)]
                method = 'GOT'
            elif r['kind'] == 2:
                dest, = L.locate_switch(ro, base, start, r['constant']['switch'])
                method = 'complete switch'
            else:
                require(r['kind'] == 4, 'direct relocation')
                h = objs[n]
                size = len(h['code'])//2
                if start == CMP and '5L1Map' in n:
                    dest = peers[0x542ad20][i]
                    method = 'same map as ordering peer'
                elif start == CMP and 'btree3map' in n:
                    options = tree_peers(t, peers[0x1d68ec0][i], pool)
                    dest = min(options, key=lambda a: abs(a-start))
                    require((size, len(t.body(dest))) == (199, 265), 'tree control')
                    method = 'nearest tree peer only'
                elif start == CMP and 'SliceOrd' in n:
                    dest = read_branch(t, 0x57d5580, 0x57d5c97)
                    require(read_branch(t, 0x57d5580, 0x57d5cbf) == dest, 'slice witnesses')
                    method = 'paired slice callers'
                elif start == EQ and i in WITNESS:
                    a, b = WITNESS[i]
                    dest = read_branch(t, 0x4e41510, a)
                    require(dest == read_branch(t, 0x5378220, b), 'paired references')
                    method = 'paired map callers'
                    if i == 0x44a:
                        require('btree3map' in n and (size, len(t.body(dest))) == (933, 1001), 'tree control')
                        method = 'paired tree callers only'
                elif n == build['names'][str(VALIDATOR)]:
                    dest = VALIDATOR
                    method = 'joint build'
                else:
                    candidates = pool.get(size, [])
                    method = 'nearest lane match'
                    if 'SlicePartialEq' in n:
                        candidates = [a for a, f in t.fdes.items() if f['end']-a == size]
                        method = 'highest matching slice instance'
                    for a in candidates:
                        try:
                            check_child(t, a, h)
                        except ValueError:
                            continue
                        options.append(a)
                    dest = max(options) if 'SlicePartialEq' in n else min(options, key=lambda a: abs(a-start))
                if not method.endswith('only') and dest != VALIDATOR:
                    check_child(t, dest, h)
            struct.pack_into('<i', out, i, dest-start-i-4)
            sites.append(dict(offset=i, destination=dest, method=method, candidates=sorted(options)))
        result[start] = bytes(out), sites
    return result


def compare(t, build):
    original = t.data
    trials = []
    try:
        for fill in (0, 255):
            t.data = bytearray(original)
            for a, (_, _, size) in SCOPE.items():
                require(len(t.body(a)) == size, 'FDE length')
                i = t.offset(a)
                t.data[i:i+size] = bytes([fill])*size
            trials.append(predict(t, build))
    finally:
        t.data = original
    require(trials[0] == trials[1], 'withholding')
    doc = dict(target_sha256=V.insert.SHA, compiler=build, records=[])
    output = bytearray()
    for start, (placed, sites) in trials[0].items():
        name = build['names'][str(start)]
        obj = build['objects'][name]
        check_child(t, start, obj)
        require(L.frame(original, t.fdes[start], len(placed)) == obj['frame'], 'frame')
        target = t.body(start)
        require(placed == target, 'raw placement')
        code = bytes.fromhex(obj['code'])
        raw = sum(a == b for a, b in zip(code, target, strict=True))
        require(placed[:-1] != target and placed+bytes(1) != target, 'extent')
        for i in [0, len(placed)-1] + [s['offset'] for s in sites]:
            bad = bytearray(placed)
            bad[i] ^= 1
            require(bad != target, 'mutation')
        rejected = 0
        for s in sites:
            for other in s['candidates']:
                if other != s['destination']:
                    bad = bytearray(placed)
                    i = s['offset']
                    struct.pack_into('<i', bad, i, other-start-i-4)
                    require(bad != target, 'alternative')
                    rejected += 1
        print(hex(start), hex(start+len(placed)), 'object', raw, 'placed', len(placed),
              'fields', len(sites), 'alternatives rejected', rejected)
        doc['records'].append(dict(start=start, end=start+len(placed), symbol=name,
                                   offset=len(output), object_sha256=L.digest(code),
                                   placed_sha256=L.digest(placed), raw=raw, sites=sites))
        output.extend(placed)
    require(len(output) == 6644, 'scope')
    print('All three jointly withheld, 00/ff stable. CIE and CFI equal, no LSDA.')
    print('Rejected changed fields, endpoints, truncation and extension.')
    return doc, output


def register(records, pins):
    rel = HERE.relative_to(ROOT).as_posix()
    require(rel == 'research/work-items/RE-005-global-vote-4d3bbe0', 'install packet first')
    index = json.loads(L.INDEX.read_bytes())
    current = {w['start']: w for w in json.loads(L.SHARD.read_bytes())['windows']}
    changes = {}
    for row in records:
        w = current[row['start']]
        if w['evidence'] == rel+'/comparison.json':
            w = w['prior_candidate']
        require(w['component'] == 'action-wire' and not w.get('dependency') and
                w['evidence'] == (L.BASE/'records.json').relative_to(ROOT).as_posix() and
                w['source']['body_sha256'] == row['object_sha256'] and w['end'] == row['end'] and
                w['target_body_sha256'] == row['placed_sha256'], 'changed candidate')
        source = dict(path=rel+'/placed.bin', encoding='binary', offset=row['offset'],
                      length=w['end']-w['start'], body_sha256=row['placed_sha256'])
        changes[w['id']] = dict(w, source=source, prior_candidate=w, evidence=rel+'/comparison.json',
                                relocations=None, boundary_basis=w['boundary_basis']+
                                '; joint text withholding, placed fields and matching CIE/CFI')
    L.replace_windows(ROOT, changes, {**index['evidence_sha256'], **pins})
    after = json.loads(L.SHARD.read_bytes())['windows']
    require(all(w in after for w in changes.values()), 'shard update')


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
        build = extract(a)
        require(a.resolve() != b.resolve() and build == extract(b), 'build reproducibility')
        print('Compiler records agree including all direct children.')
    else:
        require(not args.write and not args.register, 'need build pair')
        build = json.loads((HERE/'comparison.json').read_bytes())['compiler']
    doc, output = compare(t, build)
    pins = {}
    for name, data in [('comparison.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('placed.bin', output)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        pins[path.relative_to(ROOT).as_posix()] = L.digest(data)
    if args.register:
        register(doc['records'], pins)


if __name__ == '__main__':
    main()
