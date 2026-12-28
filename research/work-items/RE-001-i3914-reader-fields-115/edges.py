"""RE-001 #3914. Resolve first-hop references on every accepted compiler copy."""
from collections import Counter, defaultdict
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

F = runpy.run_path(str(HERE/'verify.py'))
C, R, uc = F['C'], F['R'], F['uc']
require, sha, encoded = F['require'], F['sha'], F['encoded']


def extract(directory, doc, nd, t):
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
            if desc[0] != 'call':
                continue
            k, idx, delta = o.relocations(sym[3])[sym[4]+off]
            require((k, delta) == (kind, add) and add == -4, 'edge field')
            name, pos = defs.resolve(o, idx)
            require(desc[1] in ('?', name), 'symbol')
            if pos and pos not in seen:
                record = C['helper'](*pos)
                digest = sha(encoded(record))
                methods[digest] = record
                seen[pos] = digest
            edges.append((off, name, seen.get(pos)))
        copies[key].add(tuple(edges))

    require(encoded(F['extract'](directory, nd, t, follow)) == encoded(doc), 'caller extraction')
    return dict(target_sha256=uc.SHA256, readers=sha(encoded(doc)), helpers=methods,
                copies={k: sorted(v) for k, v in copies.items()})


def check(nd, t, doc, data):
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
        fields = [(x, r) for x, r in zip(f['fields'], places, strict=True) if x[3][0] == 'call']
        for ((off, k, add, d), op), options in zip(fields, zip(*copies[key], strict=True), strict=True):
            address = op['destination']
            if k == 9 and code[off-3:off] == bytes.fromhex('4c8b3d'):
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
                    if name == '_Unwind_Resume':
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
                    status, delta = C['compare'](t, dest, record)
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
    require(covered == methods.keys() and sum(stats.values()) == 4600, 'coverage')
    print('node #115', uc.SHA256)
    print(len(methods), 'helpers', sum(map(len, copies.values())), 'distinct edge lists across records')
    print(dict(sorted(kinds.items())), dict(sorted(stats.items())))
    n, rel, sites = map(sum, zip(*matched.values()))
    print(len(matched), 'destinations', n, 'bytes', n-4*rel, 'fixed', rel, 'fields', sites, 'sites')
    return '\n'.join(rows)+'\n'


if __name__ == '__main__':
    check_manifest()
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress(F['PATH'].read_bytes()))
    data = json.loads(lzma.decompress((HERE/'helpers.json.xz').read_bytes()))
    if len(sys.argv) == 2:
        require(encoded(extract(Path(sys.argv[1]), doc, nd, t)) == encoded(data), 'fresh helpers')
    rows = check(nd, t, doc, data)
    require(rows == (HERE/'edges.tsv').read_text(), 'edge report')
