#!/usr/bin/env python3
"""RE-002 #11387: why does #115 contain the crates that src/hl-node/Cargo.lock lacks? MIT, offline.

  parents.py            write rows.json and print the summary
  parents.py --check    rebuild rows.json, compare it and run the controls
  parents.py --extract DIR   rebuild manifests.json from cached package archives in DIR

Two sources, kept apart in rows.json:
- `needed_by`: package manifests. Known crates of #115 (RE-002-i11387-lock-feature-join), one more crate that a
  byte match proves, and the public bases of two private forks.
- `code`: functions of #115 that hold a panic Location of the crate, and functions that call or load the address
  of such a function. The Locations of the other function tell whose code it is.
"""
import collections
import hashlib
import json
from multiprocessing import get_context
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / 'RE-002-i11387-lock-feature-join'))
sys.path.insert(1, str(ITEMS / 'RE-002-i11391-object-order'))
import bounds as B  # noqa: E402
import objects as O  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FORKS = {'revm-precompile': 'revm-precompile-41.0.0', 'hyper-fork': 'hyper-0.14.16'}
PROVEN = {'ed25519-consensus-2.1.0': 'RE-009-node115-ed25519-consensus-verify'}
REQUIRED = {'revm-41.0.0': 'alloy-evm 0.37.x always asks for it; the crate only re-exports the others and has no Location'}
EXTRA = [*FORKS.values(), *PROVEN, *REQUIRED, 'alloy-evm-0.37.1', 'alloy-trie-0.9.5', 'idna_adapter-1.2.0', 'icu_normalizer-1.5.0']


def owner(path):
    m = re.search(r'(?:^|/)z_(vendor|forks)/([^/]+)/', path)
    if m:
        return ('fork:' if m[1] == 'forks' else '') + m[2]
    m = re.match(r'([a-z0-9_]+)/src/', path)
    return 'first-party:' + m[1] if m else None


class Node:
    """Locations of the binary, and per function the Locations and functions that its code refers to."""
    def __init__(self, data):
        self.data = data
        s = O.C.sections(data)
        self.text = s['.text'][1:3]
        self.functions = O.functions(data)
        self.starts = {a for a, _ in self.functions}
        (_, ra, ro, rz), (_, da, do, dz), (_, sa, so, sz) = s['.rela.dyn'], s['.data.rel.ro'], s['.rodata']
        self.locations = {}
        for off, info, add in struct.iter_unpack('<QQq', data[ro:ro + rz]):
            if info == 8 and da <= off <= da + dz - 24 and sa <= add < sa + sz:
                n, line, _ = struct.unpack_from('<QII', data, off - da + do + 8)
                path = data[add - sa + so:add - sa + so + n] if 5 < n < 300 and line else b''
                if path.endswith(b'.rs') and path.isascii():
                    self.locations[off] = owner(path.decode())


def scan(item):
    a, z = item
    ta, to = NODE.text
    md, owners, refs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), set(), set()
    for ad, size, mn, op in md.disasm_lite(NODE.data[a - ta + to:a - ta + to + z], a):
        if '[rip' in op:
            m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+|\d+)\]', op)
            t = ad + size + int(m[2], 0) * (1 if m[1] == '+' else -1)
            if t in NODE.locations:
                owners.add(NODE.locations[t])
        elif mn in ('call', 'jmp') and op.startswith('0x'):
            t = int(op, 16)
        else:
            continue
        if t in NODE.starts and t != a and mn in ('call', 'jmp', 'lea'):
            refs.add(t)
    return a, sorted(owners - {None}), sorted(refs)


def code(data, wanted):
    """{crate directory: {functions, same: {owner: [count, first]}, callers: {owner: [count, from, to]}, via: {..}}}

    `via` is a caller of a caller, where the function between them has no Location: [count, from, between, to]."""
    global NODE
    NODE = Node(data)
    with get_context('fork').Pool(4) as pool:   # the workers read the globals; Python 3.14 no longer forks by default
        got = pool.map(scan, NODE.functions, chunksize=500)
    owns = {a: set(o) for a, o, _ in got if o}
    out = {w: {'functions': 0, 'same': {}, 'callers': {}, 'via': {}} for w in wanted}
    for a, o in sorted(owns.items()):
        for w in o & wanted:
            out[w]['functions'] += 1
            for x in o - {w}:
                out[w]['same'].setdefault(x, [0, hex(a)])[0] += 1
    for a, o, refs in got:
        for t in refs:
            for w in (owns.get(t, set()) & wanted) - set(o):
                for x in o:
                    out[w]['callers'].setdefault(x, [0, hex(a), hex(t)])[0] += 1
    middle = {a: [t for t in refs if owns.get(t, set()) & wanted] for a, o, refs in got if not o}
    for a, o, refs in got:
        for b in refs if o else ():
            for t in middle.get(b, ()):
                for w in (owns[t] & wanted) - set(o):
                    for x in o:
                        out[w]['via'].setdefault(x, [0, hex(a), hex(b), hex(t)])[0] += 1
    return out


def from_manifests(rows, extra):
    """{directory: {always, possible}}: a known release always asks for the crate, or can ask for it."""
    man, _, nodes = B.load()
    man = {**man, **extra}
    low, out, _, _, present, versions, _ = B.bounds(man, nodes)
    known = [(k[0], versions[k], low[k], set(out[k])) for k in sorted(present)]
    known += [(k.rpartition('-')[0], [k.rpartition('-')[2]], None, set()) for k in [*PROVEN, *REQUIRED] if k in man]
    known += [('fork:' + n, [k.rpartition('-')[2]], None, set()) for n, k in FORKS.items()]
    res = {r['directory']: {'always': {}, 'possible': {}} for r in rows}
    for name, vs, on, off in known:
        base = FORKS.get(name[5:], '').rpartition('-')[0] if name.startswith('fork:') else name
        have = [(v, m) for v, m in B.forms(man, base, vs) if m]
        for r in rows:
            hits = collections.defaultdict(list)
            for v, m in have:
                want = {f for f in (on if on is not None else {'default'}) if f in B.declared(m)}
                asked = B.requests(m, want)[1]
                for _, package, req, _, _, _, target in m['deps']:
                    if package != r['crate'] or B.cfg(target) is not True:
                        continue
                    fit = [x for x in r['versions'] if B.satisfies(x, req)]
                    if fit:
                        # A requirement that spans ranges leaves the choice of the release to the lock.
                        sure = (package, req) in asked and B.single_range(req) is not None
                        hits['always' if sure else 'possible'].append([v, req, fit])
            for kind, h in hits.items():
                if kind == 'always' and len(h) < len(have):  # not every candidate, or not both neighbours of one
                    kind = 'possible'
                res[r['directory']][kind][name] = {'releases': sorted({x[0] for x in h}, key=vs.index), 'of': len(vs), 'requires': sorted({x[1] for x in h}),
                                                   'fit': [v for v in r['versions'] if any(v in x[2] for x in h)]}
    return res


def verdict(m, c):
    """A parent that can ask for the crate counts once code of #115 that belongs to the parent contains the crate's code."""
    sure = {*m['always'], *(set(m['possible']) & {*c['same'], *c['via']})}
    if any(not k.startswith('fork:') for k in sure):
        return 'known_crate'
    if sure:
        return 'private_fork'
    if any(k.startswith('first-party:') for k in [*c['same'], *c['callers']]):
        return 'first_party_code'
    if any(k.startswith('first-party:') for k in c['via']):
        return 'first_party_via'
    return 'optional_only' if m['possible'] else 'open'


def build(data, extra, forget=()):
    join = json.loads((ITEMS / 'RE-002-i11387-lock-feature-join/join.json').read_text())
    absent = [r for r in join['node_rows'] if r['lock'] is None]
    seen = code(data, {r['directory'] for r in absent})
    rows = [r for r in absent if not r['needed_by']]
    mans = from_manifests(rows, {k: v for k, v in extra.items() if k not in forget})
    if forget:
        for r in rows:
            mans[r['directory']]['always'] = {k: v for k, v in mans[r['directory']]['always'].items() if k not in
                                              {f.rpartition('-')[0] for f in forget}}
    res = []
    for r in rows:
        m, c = mans[r['directory']], seen[r['directory']]
        res.append({'directory': r['directory'], 'versions': r['versions'], 'verdict': verdict(m, c), 'needed_by': m, 'code': c})
    with_parent = [r['directory'] for r in absent if r['needed_by']]
    first = [d for d in with_parent if any(k.startswith('first-party:') for k in [*seen[d]['same'], *seen[d]['callers']])]
    return {'absent_rows': len(absent), 'without_function': sorted(d for d in seen if not seen[d]['functions']),
            'first_party_code_among_rows_with_a_known_parent': [len(first), len(with_parent), first],
            'verdicts': dict(sorted(collections.Counter(r['verdict'] for r in res).items())), 'rows': res}


def dump(doc):
    head = {k: v for k, v in doc.items() if k != 'rows'}
    return (json.dumps(head)[:-1] + ',\n"rows": [\n' + ',\n'.join(json.dumps(r, sort_keys=True) for r in doc['rows']) + '\n]}\n')


def extract(folder):
    import tarfile
    import tomllib
    import extract as E
    out = {}
    for k in EXTRA:
        f = Path(folder) / f'{k}.crate'
        with tarfile.open(f) as t:
            out[k] = {**E.from_toml(tomllib.loads(t.extractfile(f'{k}/Cargo.toml').read().decode())),
                      'sha256': hashlib.sha256(f.read_bytes()).hexdigest()}
    (HERE / 'manifests.json').write_text('{\n' + ',\n'.join(f'{json.dumps(k)}: {json.dumps(v)}' for k, v in out.items()) + '\n}\n')


def main():
    if '--extract' in sys.argv:
        return extract(sys.argv[-1])
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET:
        raise SystemExit('wrong target')
    extra = json.loads((HERE / 'manifests.json').read_text())
    doc = build(data, extra)
    if '--check' not in sys.argv:
        (HERE / 'rows.json').write_text(dump(doc))
    same = (HERE / 'rows.json').read_text() == dump(doc)
    print('rows.json reproduced:', same)
    print(json.dumps({k: v for k, v in doc.items() if k != 'rows'}))
    for r in doc['rows']:
        fp = sorted({k[12:] for k in [*r['code']['same'], *r['code']['callers']] if k.startswith('first-party:')})
        print(f"{r['directory']:20s} {r['verdict']:17s} always={','.join(r['needed_by']['always']) or '-'} "
              f"possible={','.join(r['needed_by']['possible']) or '-'} first-party={','.join(fp) or '-'}")
    if '--check' not in sys.argv:
        return None
    # Controls: a hidden manifest and a changed path in the binary must both show up.
    ok, of = same, {r['directory']: r for r in doc['rows']}
    k = 'ed25519-consensus-2.1.0'
    hid = {r['directory']: r['verdict'] for r in build(data, extra, forget=(k,))['rows']}
    moved = [d for d in hid if hid[d] != of[d]['verdict']]
    print(f'control: without {k} these rows change: {moved}')
    ok &= moved == ['curve25519-dalek-ng', 'sha2-0.9.9']
    path = b'z_forks/hyper-fork/src/client/connect/http.rs'
    bad = data.replace(path, path.replace(b'hyper-fork', b'hyper-fake'))
    got = next(r for r in build(bad, extra)['rows'] if r['directory'] == 'socket2-0.4.10')['code']['same']
    print('control: with the fork path changed in the binary, socket2-0.4.10 shares a function with', sorted(got))
    ok &= 'fork:hyper-fork' in of['socket2-0.4.10']['code']['same'] and sorted(got) == ['fork:hyper-fake']
    print('OK' if ok else 'FAILED')
    return sys.exit(not ok)


if __name__ == '__main__':
    main()
