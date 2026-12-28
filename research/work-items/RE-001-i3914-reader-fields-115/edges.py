"""RE-001 #3914. Resolve first-hop references on every accepted compiler copy."""
from collections import Counter, defaultdict
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
F = runpy.run_path(str(HERE/'verify.py'))
C, R, uc = F['C'], F['R'], F['uc']
require, sha, encoded = F['require'], F['sha'], F['encoded']


def extract(directory, doc, nd, t, *, tracker=None):
    methods, copies = {}, defaultdict(set)
    seen = {}
    prior = defs = names = None

    def follow(build, key, raw, sym, fields):
        nonlocal prior, defs, names
        if prior != build:
            defs = C['Definitions'](directory, build)
            names = {p[0].data: p[0] for p in defs.positions}
            prior = build
        o = names[raw.data]
        edges = []
        for off, kind, add, desc in fields:
            if desc[0] != 'call' or kind == 22:
                continue
            k, idx, delta = o.relocations(sym[3])[sym[4]+off]
            require((k, delta) == (kind, add) and add == -4, 'edge field')
            if tracker and desc[1] == 'memcpy':
                require(o.text(o.syms[idx][0]) == 'memcpy', 'memcpy symbol')
                name, pos = 'memcpy', None
            else:
                name, pos = defs.resolve(o, idx)
            if tracker:
                name = tracker['short'](name)
            require(desc[1] in ('?', name), 'symbol')
            if pos and pos not in seen:
                record = tracker['callee'](*pos) if tracker else C['helper'](*pos)
                digest = sha(encoded(record))
                methods[digest] = record
                seen[pos] = digest
            edges.append((off, name, seen.get(pos)))
        copies[key].add(tuple(edges))

    readers = tracker if tracker else F
    require(encoded(readers['extract'](directory, nd, t, follow)) == encoded(doc), 'caller extraction')
    return dict(target_sha256=uc.SHA256, readers=sha(encoded(doc)), helpers=methods,
                copies={k: sorted(v) for k, v in copies.items()})


def check(nd, t, doc, data, *, tracker=None, expected=None):
    methods, copies = data['helpers'], data['copies']
    require(data['target_sha256'] == uc.SHA256 and data['readers'] == sha(encoded(doc))
            and copies.keys() == doc['functions'].keys(), 'reader set')
    require(all(sha(encoded(r)) == k for k, r in methods.items()), 'helper records')
    stats, kinds = Counter(), Counter()
    covered, matched = set(), {}
    rows = ['start\toffset\tform\taddress\tdestination\tverdict\tcandidates(size:status:diffs)']
    for va, m in sorted(doc['matches'].items()):
        a, key = int(va, 16), m['key']
        f = doc['functions'][key]
        code = bytes.fromhex(f['code'])
        _, places = R['place'](nd, a, code, f['fields'], {})
        fields = [(x, r) for x, r in zip(f['fields'], places, strict=True) if x[3][0] == 'call' and x[1] != 22]
        for ((off, k, add, d), op), options in zip(fields, zip(*copies[key], strict=True), strict=True):
            address = op['destination']
            if tracker and d[1] == 'memcpy':
                require(k == 9 and nd.i.got[address] == 'import:memcpy', 'memcpy slot')
                if code[off-2:off].hex() == 'ff15':
                    form = 'indirect'
                else:
                    require(code[off-3:off].hex() == '488b2d', 'memcpy load into rbp')
                    form = 'load'
                dest = address
            elif tracker and k == 9 and code[off-3:off].hex() in ('4c8b25', '4c8b2d', '4c8b3d', '488b2d', '488b1d'):
                form, dest = 'load', nd.i.got[address]
                require(d[1] == '_rjem_sdallocx' and t.slots[address] == hex(dest), 'agent allocator')
            elif k == 9 and code[off-3:off] == bytes.fromhex('4c8b3d'):
                form, dest = 'load', nd.i.got[address]
                require(off == 343 and a in (0x2679b10, 0x38a0fb0) and
                        t.slots[address] == hex(dest), 'allocator address')
            else:
                form, dest = C['destination'](t, nd.i, a, op, [off, k, add, d])
            kinds[form] += 1
            results, spans = set(), set()
            for site, name, digest in options:
                require(off == site and d[1] in ('?', name), 'edge')
                size, delta = 0, []
                if digest is None:
                    if tracker and name == 'memcpy':
                        require(d[1] == name and address == 0x64df508, 'memcpy call')
                        status = 'import'
                    elif name == '_Unwind_Resume':
                        require(form == 'direct' and nd.i.plt[dest] == 'import:'+name, 'unwind')
                        status = 'import'
                    else:
                        require(name == '_rjem_sdallocx' and form in ('indirect', 'load') and
                                (address, dest) == (0x64df4a0, 0x635de30), 'allocator')
                        status = 'allocator'
                else:
                    covered.add(digest)
                    record = methods[digest]
                    size = len(record['code'])//2
                    if tracker and 'sequence' in record and t.fdes[dest]['end']-dest != size:
                        status, delta = 'extent', []
                    elif tracker and 'sequence' in record:
                        tracker['sequence'](t, dest, record, doc)
                        status, delta = 'match', []
                    else:
                        try:
                            status, delta = C['compare'](t, dest, record)
                        except ValueError as exc:
                            if expected is None or str(exc) != 'callee frame':
                                raise
                            # Only a four-byte CFA padding discrepancy is recorded here.
                            # It is a negative result even when the instructions agree.
                            node = C['V']['frame'](t.frame(dest))
                            frame = record['unwind']
                            if (a, off, dest, size) == (0x3678140, 356, 0x4730610, 6707):
                                require(node == dict(frame, cfa=frame['cfa']+'00000000'), 'action frame')
                            else:
                                require(size in (19, 938) and
                                        frame == dict(node, cfa=node['cfa']+'00000000'), 'callee frame')
                            status = 'unwind'
                    if status == 'match':
                        spans.add((size, len(record['fields']), len(record['unwind']['sites'] or [])))
                results.add((status, size, tuple(delta)))
            statuses = {x[0] for x in results}
            verdict = next(iter(statuses)) if len(statuses) == 1 else 'mixed'
            if verdict == 'match':
                span, = spans
                require(matched.setdefault(dest, span) == span, 'different field counts')
            stats[verdict] += 1
            report = ';'.join(f'{size}:{status}:' + ','.join(map(str, diff))
                              for status, size, diff in sorted(results))
            rows.append('\t'.join(map(str, [va, off, form, hex(address), hex(dest), verdict, report])))
    require(covered == methods.keys() and sum(stats.values()) == (expected or (1694 if tracker else 4600)), 'coverage')
    print('node #115', uc.SHA256)
    print(len(methods), 'helpers', sum(map(len, copies.values())), 'distinct edge lists across records')
    print(dict(sorted(kinds.items())), dict(sorted(stats.items())))
    n, rel, sites = map(sum, zip(*matched.values()))
    relax = 0
    if tracker:
        relax = 3*sum(k == 22 for addr in matched.keys() & {0x180fd00, 0x2f94e10, 0x47e7620}
                      for _, k, _, _ in doc['functions'][doc['matches'][hex(addr)]['key']]['fields'])
    print(len(matched), 'destinations', n, 'bytes', n-4*rel-relax, 'fixed', rel, 'fields', sites, 'sites')
    return '\n'.join(rows)+'\n'


if __name__ == '__main__':
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress(F['PATH'].read_bytes()))
    data = json.loads(lzma.decompress((HERE/'helpers.json.xz').read_bytes()))
    if len(sys.argv) == 2:
        require(encoded(extract(Path(sys.argv[1]), doc, nd, t)) == encoded(data), 'fresh helpers')
    rows = check(nd, t, doc, data)
    require(rows == (HERE/'edges.tsv').read_text(), 'edge report')
