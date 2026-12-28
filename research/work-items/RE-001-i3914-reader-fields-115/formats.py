"""RE-001 #3914. Check the Debug paths from Context and the hash newtypes on #115."""
from collections import Counter
from copy import deepcopy
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE/'tracker.py'))
F, C, R, uc, require, encoded, sha = (T[k] for k in ('F', 'C', 'R', 'uc', 'require', 'encoded', 'sha'))
OWNED = (0x27726a0, 0x2787580, 0x27876b0, 0x2c7c910, 0x2d487c0, 0x2d498f0, 0x2e2ff10,
         0x2e39420, 0x4d99280, 0x4e05de0, 0x53d4fc0, 0x564d0d0, 0x5966390, 0x5aa78c0, 0x5aaaf60)
FOLLOW = (0x2786fb0, 0x26a11e0, 0x2787940, 0x292c620, 0x57d1260, 0x5bb77e0)
ARCHIVE = HERE/'formats.json.xz'


def normalize(d):
    T['normalize'](d)
    if d[0] == 'call' and d[1] == '':
        d[1] = '?'


def extract(folder, nd, t):
    defs = C['Definitions'](folder, 'format')
    objects = {o.data: o for o, _, _ in defs.positions}
    helpers, calls = {}, {}

    def follow(build, key, raw, sym, fields):
        o = objects[raw.data]
        links = []
        for off, kind, add, desc in fields:
            if desc[0] != 'call':
                continue
            k, idx, delta = o.relocations(sym[3])[sym[4]+off]
            require((k, delta) == (kind, add) and add == -4, 'object field')
            name, pos = defs.resolve(o, idx)
            name = T['short'](name)
            require(desc[1] in ('?', name) and pos, 'callee')
            body = C['helper'](*pos)
            digest = sha(encoded(body))
            helpers[digest] = body
            links.append([off, name, digest])
        require(calls.setdefault(key, links) == links, 'ambiguity')

    doc = F['extract'](folder, nd, t, follow, selection={'format': OWNED+FOLLOW},
                       extra=FOLLOW, normalize=normalize)
    return dict(**doc, calls=calls, helpers=helpers)


def check(doc, nd, t):
    functions, matches, helpers = (doc[k] for k in ('functions', 'matches', 'helpers'))
    require(doc['target_sha256'] == uc.SHA256 and matches.keys() == set(map(hex, OWNED+FOLLOW)), 'scope')
    require({m['key'] for m in matches.values()} == functions.keys() == doc['calls'].keys(), 'records')
    for group in (functions, helpers):
        require(all(sha(encoded(r)) == k for k, r in group.items()), 'object digest')
    source, history = F['candidates'](), F['history']()
    totals, used, reached = {True: Counter(), False: Counter()}, set(), set()
    rows = ['start\trole\tbytes\tfixed\traw\tdata\tunrecorded\tmethods\tcalls\tobject']
    edges = ['start\toffset\tform\taddress\tdestination\tsize\tstatus\tdifferences']
    counts = Counter()

    def linked(addr, obj):
        if addr in FOLLOW or addr in OWNED:
            nested = functions[matches[hex(addr)]['key']]
            require(obj == dict(code=nested['code'], unwind=nested['unwind'],
                                fields=[r[:3] for r in nested['fields']]), 'nested definition')
            reached.add(addr)

    for va, m in sorted(matches.items()):
        a, key = int(va, 16), m['key']
        require({b for b, _ in m['sources']} == {'format'}, 'build')
        f = functions[key]
        stats, data = T['compare'](nd, t, a, f)
        totals[a in OWNED].update(stats)
        if a in OWNED:
            require(int(source[a]['not_recorded']) == len(data) and history[va].keys() == data.keys() and
                    set(history[va].values()) == {'not recorded in the evidence'}, 'audit')
        rows.append('\t'.join(map(str, [va, 'owned' if a in OWNED else 'helper', stats['size'],
                                        stats['fixed'], stats['raw'], len(data), len(data) if a in OWNED else 0,
                                        stats['methods'], stats['call'], key])))
        code, fields = bytes.fromhex(f['code']), f['fields']
        node, places = R['place'](nd, a, code, fields, {})
        links = iter(doc['calls'][key])
        for field, op in zip(fields, places, strict=True):
            off, kind, add, desc = field
            address = op['destination']
            if desc[0] == 'obj':
                for delta, sub in desc[2]:
                    if sub[0] == 'fn':
                        linked(nd.i.relative(address+delta), sub[5])
            if desc[0] != 'call':
                continue
            site, name, digest = next(links)
            require(site == off and desc[1] in ('?', name), 'edge')
            used.add(digest)
            child = helpers[digest]
            loads = {0x27726a0: (378, '488b1d', 0x64dfad0, 'DebugStruct5field'),
                     0x2787940: (77, '4c8b3d', 0x64dfad0, 'DebugStruct5field'),
                     0x5bb77e0: (67, '4c8b3d', 0x64df6f0, 'fmt5write')}
            if kind == 9 and a in loads:
                offset, prefix, slot, token = loads[a]
                require((off, code[off-3:off].hex(), address) == (offset, prefix, slot) and
                        token in name and add == -4 and
                        a+off+4+int.from_bytes(node[off:off+4], 'little', signed=True) == address, 'field slot')
                form, dest = 'load', nd.i.got[address]
                require(t.slots[address] == hex(dest), 'slot target')
            else:
                form, dest = C['destination'](t, nd.i, a, op, field)
            linked(dest, child)
            status, diff = C['compare'](t, dest, child)
            require(status == 'match' and not diff, 'format helper')
            counts[status] += 1
            edges.append('\t'.join(map(str, [va, off, form, hex(address), hex(dest), len(child['code'])//2,
                                             status, ','.join(map(str, diff)) or '-'])))
        require(next(links, None) is None, 'extra call')
    require(used == helpers.keys() and set(FOLLOW) <= reached, 'reachable methods')
    print('node #115', uc.SHA256, sha(encoded(doc)))
    for owned in (True, False):
        print('owned' if owned else 'nested', dict(sorted(totals[owned].items())))
    print(len(helpers), 'compiled helper bodies', dict(sorted(counts.items())))
    return ['\n'.join(lines)+'\n' for lines in (rows, edges)]


def controls(doc, nd, t):
    record = doc['functions'][doc['matches']['0x2d487c0']['key']]
    nonce = doc['functions'][doc['matches']['0x2c7c910']['key']]
    require(record['code'] == nonce['code'], 'Round and Nonce reference bodies')
    changed = deepcopy(record)
    field, = [d for _, _, _, d in changed['fields'] if d == ['bytes', b'Round'.hex()]]
    field[1] = b'Nonce'.hex()
    try:
        T['compare'](nd, t, 0x2d487c0, changed)
    except SystemExit as exc:
        require('differs (bytes)' in str(exc), str(exc))
    else:
        raise ValueError('accepted wrong type')
    frame = deepcopy(record)
    frame['unwind']['cfa'] += '00000000'
    try:
        T['compare'](nd, t, 0x2d487c0, frame)
    except ValueError as exc:
        require(str(exc) == 'unwind', 'wrong rejection')
    else:
        raise ValueError('accepted altered CFA')
    print('same-code Round/Nonce swap and extra four zero CFA bytes rejected')


def run(folder=None):
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    data = lzma.decompress(ARCHIVE.read_bytes())
    if folder is not None:
        require(encoded(extract(folder, nd, t)) == data, 'compiled objects')
    doc = json.loads(data)
    rows, edges = check(doc, nd, t)
    require(rows == (HERE/'formats.tsv').read_text() and edges == (HERE/'format-edges.tsv').read_text(), 'tables')
    controls(doc, nd, t)


if __name__ == '__main__':
    run(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
