"""RE-001 #3914. Distinguish qst readers through their compiled enum visitors."""
from collections import Counter
from copy import deepcopy
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE/'tracker.py'))
F, R, C, uc, require, encoded, sha = (T[k] for k in ('F', 'R', 'C', 'uc', 'require', 'encoded', 'sha'))
SCOPE = {
    'units8': (0x1b22ea0, 0x1b57560, 0x3124800, 0x3139540, 0x31942c0, 0x31a2bd0, 0x4a0c190, 0x4b00e60),
    'pair': (0x1be9010, 0x3146380, 0x48e07b0),
    'vote2': (0x1874830, 0x1874ae0, 0x1874fd0, 0x1875280, 0x1875770, 0x2ffbfd0, 0x2ffc280,
              0x2ffc530, 0x2ffc7e0, 0x2ffca90, 0x2ffcd40, 0x2ffcff0, 0x30edd40, 0x32d2730,
              0x3342410, 0x48494d0, 0x4849780, 0x4849a30, 0x484a160, 0x484a410),
}
ARCHIVE = HERE/'votes.json.xz'


def normalize(d):
    T['normalize'](d)
    if d[0] == 'call' and d[1].startswith('_R'):
        # Keep source-specific names and code in the separate edge lists.
        d[1] = '?'


short, callee = T["short"], C["helper"]


def extract(folder, nd, t, additional=None):
    defs = C['Definitions'](folder, 'units8')
    objects = {o.data: o for o, _, _ in defs.positions}
    paths = {}

    def follow(build, key, raw, sym, fields):
        if additional is not None:
            additional(build, key, raw, sym, fields)
        if build != 'units8' or sym[5] != 6374:
            return
        obj = objects[raw.data]
        path = []
        for off in (871, 1181):
            k, idx, add = obj.relocations(sym[3])[sym[4]+off]
            name, visitor = defs.resolve(obj, idx)
            require((k, add) == (4, -4) and 'QuorumStatus' in name, 'quorum decoder')
            path.append(visitor)
        require(path[0] == path[1], 'sequence and map qst')
        o, sec, b, _ = path[0]
        k, idx, add = o.relocations(sec)[b+107]
        second, child = defs.resolve(o, idx)
        require((k, add) == (4, -4), 'visitor edge')
        item = dict(enum=T['short'](name), first=C['helper'](*path[0]),
                    inner=T['short'](second), second=C['helper'](*child))
        if child[-1] == 328:
            inner, section, begin, _ = child
            kind, slot, addend = inner.relocations(section)[begin+156]
            _, _, target, at, size = inner.syms[slot]
            require((kind, addend) == (2, -4) and target, 'type symbol')
            n = int.from_bytes(inner.section(section)[begin+164:begin+168], 'little')
            require(n in (6, 10), 'type length')
            item['literal'] = inner.section(target)[at:at+n].decode('ascii')
        parent = T['short'](sym[0])
        require(paths.setdefault(parent, item) == item, 'different visitor paths')

    doc = F['extract'](folder, nd, t, follow, selection=SCOPE, method=T['method'], normalize=normalize)
    doc['paths'] = paths
    return doc


def branch(t, a, h, off):
    require([off, 4, -4] in [r[:3] for r in h['fields']] and
            bytes.fromhex(h['code'])[off-1] == 232 and t.body(a+off-1, 1) == b'\xe8', 'call')
    return a+off+4+int.from_bytes(t.body(a+off, 4), 'little', signed=True)


def probe(nd, t, a, record, paths):
    first = branch(t, a, record, 871)
    require(first == branch(t, a, record, 1181), 'shared qst target')
    verdicts = []
    for parent, p in sorted(paths.items()):
        ty, = [x for x in ('L1Hash', 'AbciDigest', 'Hash32') if x in parent]
        require(all(ty in p[key] for key in ('enum', 'inner')), 'visitor type')
        status, diff = C['compare'](t, first, p['first'])
        inner, result, label = '-', '-', '-'
        if status == 'match':
            dest = branch(t, first, p['first'], 107)
            inner = hex(dest)
            result, diff = C['compare'](t, dest, p['second'])
            if result == 'match':
                code = t.body(dest, 328)
                require(code[153:156].hex() == '488d15' and code[163] == 185, 'name and size')
                va = dest+160+int.from_bytes(code[156:160], 'little', signed=True)
                n = int.from_bytes(code[164:168], 'little')
                require(n == len(ty) and nd.i.read(va, n) == ty.encode() and p['literal'] == ty, 'type name')
                label = hex(va)
        variant = ty + ('+Signature' if ty == 'Hash32' and 'Signature' in parent else '')
        verdicts.append([hex(a), variant, hex(first), status, inner, len(p['second']['code'])//2,
                         result, ','.join(map(str, diff)) or '-', label])
    return verdicts


def check(doc, nd, t):
    builds = {hex(a): b for b, group in SCOPE.items() for a in group}
    inputs, history = F['candidates'](), F['history']()
    functions, matches = doc['functions'], doc['matches']
    require(doc['target_sha256'] == uc.SHA256 and matches.keys() == builds.keys(), 'scope')
    require({m['key'] for m in matches.values()} == functions.keys() and
            all(sha(encoded(r)) == key for key, r in functions.items()), 'body records')
    rows = ['start\tbuild\tbytes\tfixed\traw\tdata\tunrecorded\tmethods\tsources\tobject']
    probes = ['start\ttype\tfirst\tstatus\tinner\tcompiled_bytes\tresult\tdifferences\tliteral']
    total, old = Counter(), Counter()
    for va, m in sorted(matches.items()):
        a = int(va, 16)
        src, record = inputs[a], functions[m['key']]
        require({b for b, _ in m['sources']} == {builds[va]}, 'build')
        stats, data = T['compare'](nd, t, a, record)
        require(stats['size'] == int(src['bytes']), 'extent')
        if src['audited'] == 'yes':
            require(data.keys() == history[va].keys(), f'audit offsets {va}')
            old.update(history[va].values())
        else:
            require(len(data) == int(src['not_recorded']), 'inventory')
            old['outside audit'] += len(data)
        total.update(stats)
        rows.append('\t'.join(map(str, [va, builds[va], stats['size'], stats['fixed'], stats['raw'],
                                        len(data), src['not_recorded'], stats['methods'], len(m['sources']), m['key']])))
        if builds[va] == 'units8' and stats['size'] == 6374:
            require({T['short'](name) for _, name in m['sources']} == doc['paths'].keys(), 'all variants')
            probes.extend('\t'.join(map(str, row)) for row in probe(nd, t, a, record, doc['paths']))
    print('node #115', uc.SHA256)
    print(len(matches), 'FDEs', len(functions), 'objects', sha(encoded(doc)))
    print(dict(sorted(total.items())))
    print(dict(sorted(old.items())))
    return ['\n'.join(lines)+'\n' for lines in (rows, probes)]


def controls(doc, nd, t):
    parent = doc['functions'][doc['matches']['0x1b22ea0']['key']]
    bad = deepcopy(parent)
    field = next(d for _, _, _, d in bad['fields'] if d == ['bytes', b'qst'.hex()])
    field[1] = b'vts'.hex()
    try:
        T['compare'](nd, t, 0x1b22ea0, bad)
    except SystemExit as exc:
        require('differs (bytes)' in str(exc), str(exc))
    else:
        raise ValueError('accepted swapped fields')
    paths = doc['paths']
    l1, = [p for p in paths.values() if 'L1Hash' in p['enum']]
    abci, = [p for p in paths.values() if 'AbciDigest' in p['enum']]
    for a, good, wrong in [(0x2889ec0, l1, abci), (0x288a010, abci, l1)]:
        require(C['compare'](t, a, good['second']) == ('match', []) and
                C['compare'](t, a, wrong['second']) == ('body', [164]), 'swapped inner types')
    print('swapped qst/vts rejected, opposite visitor differs at +164 in both directions')


def run(folder=None):
    edges = runpy.run_path(str(HERE/'edges.py'))
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    blob = lzma.decompress(ARCHIVE.read_bytes())
    doc = json.loads(blob)
    if folder is not None:
        require(encoded(extract(folder, nd, t)) == blob, 'parent extraction')
    rows, probes = check(doc, nd, t)
    require(rows == (HERE/'votes.tsv').read_text() and probes == (HERE/'quorum.tsv').read_text(), 'readers')
    controls(doc, nd, t)
    helpers = lzma.decompress((HERE/'vote-helpers.json.xz').read_bytes())
    if folder is not None:
        require(encoded(edges['extract'](folder, doc, nd, t, tracker=globals())) == helpers, 'edge extraction')
    table = edges['check'](nd, t, doc, json.loads(helpers), tracker=globals(), expected=834)
    require(table == (HERE/'vote-edges.tsv').read_text(), 'calls')


if __name__ == '__main__':
    run(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
