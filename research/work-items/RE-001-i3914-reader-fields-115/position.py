"""RE-001 #3914. Follow the 207 vs 102 byte JSON error references from both L1 batches."""
from collections import Counter, defaultdict
import csv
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
C, V, R, uc = F['C'], F['V'], F['R'], F['uc']
require, sha, encoded = F['require'], F['sha'], F['encoded']
BASE = F['READERS']
DROPS = {0x3ef1a90: 0x3f3c090, 0x1d75420: 0x1daeb80, 0x5259050: 0x525c020}
POSITION = 0x5c56920


def readers():
    doc = json.loads(lzma.decompress(F['PATH'].read_bytes()))
    prior = json.loads((BASE/'comparison.json').read_bytes())
    funcs = {int(a, 16): doc['functions'][m['key']] for a, m in doc['matches'].items()}
    names = {int(a, 16): m['sources'] for a, m in doc['matches'].items()}
    for r in V['source']():
        a = r['start']
        require(a not in funcs, 'overlap')
        f = funcs[a] = prior['functions'][r['compiled_body_sha256']]
        names[a] = [[f['build'], f['symbol']]]
    groups = defaultdict(dict)
    for path in (BASE/'calls.tsv', HERE/'edges.tsv'):
        with path.open() as table:
            rows = csv.reader(table, delimiter='\t')
            next(rows)
            for r in rows:
                dest = int(r[4], 16)
                if dest in DROPS:
                    require(r[2] == 'direct' and r[5] == 'extent' and r[6].split(':')[0] == '207',
                            'earlier error comparison')
                    groups[int(r[0], 16)][int(r[1])] = dest
    require(len(groups) == 61 and sum(map(len, groups.values())) == 362, 'scope')
    return funcs, names, groups


def extract(folder, nd):
    funcs, names, groups = readers()
    sources = defaultdict(set)
    helpers = {}
    for build in ['trading-state', 'p05-second']:
        defs = C['Definitions'](folder, build)
        built = R['Built']([(p.name, p.read_bytes()) for p in sorted((folder/(build+'.objects')).glob('*.o'))])
        raw = {o.data: o for o, _, _ in defs.positions}
        positions = {(raw[o.data], s[3], s[4], s[5]): (o, s) for o in built.objs for _, s in o.funcs}
        cache = {}

        def resolve(pos, off):
            o, sec, start, _ = pos
            k, idx, add = o.relocations(sec)[start+off]
            require(k in (4, 9) and add == -4, 'branch kind')
            return defs.resolve(o, idx)

        def save(pos, descend):
            if pos in cache:
                return cache[pos]
            h = C['helper'](*pos)
            if descend:
                obj, sym = positions[pos]
                code, fields = built.function(obj, sym)
                require(code.hex() == h['code'], 'method code')
                calls = {}
                for off, _, _, d in fields:
                    V['normalize'](d)
                    if d[0] == 'got':
                        d[1] = V['lib'].short(d[1])
                        V['normalize'](d[2])
                    elif d[0] == 'call':
                        name, child = resolve(pos, off)
                        calls[str(off)] = [name, save(child, off == 39) if child else None]
                h.update(rel=fields, calls=calls)
            key = sha(encoded(h))
            helpers[key] = h
            cache[pos] = key
            return key

        for a, edges in groups.items():
            f = funcs[a]
            for obj, s in built.size[len(f['code'])//2]:
                source = [build, V['lib'].short(s[0])]
                if source not in names[a]:
                    continue
                code, fields = built.function(obj, s)
                if code.hex() != f['code']:
                    continue
                parent = raw[obj.data], s[3], s[4], s[5]
                require(V['frame'](parent[0].frame(s[3], s[4])) == f['unwind'], 'caller frame')
                _, rows = R['place'](nd, a, code, fields, {})
                require(all(r['content'] != R['N'].PATHLINE for r in rows), 'caller data')
                calls = []
                for off in sorted(edges):
                    name, pos = resolve(parent, off)
                    require(name.endswith('10peek_error') and pos, 'constructor')
                    calls.append((off, save(pos, True)))
                sources[hex(a)].add((build, source[1], tuple(calls)))
    return dict(target_sha256=uc.SHA256, helpers=helpers,
                readers={a: sorted(s) for a, s in sources.items()})


def check(doc, nd, t):
    funcs, names, groups = readers()
    helpers = doc['helpers']
    require(doc['target_sha256'] == uc.SHA256 and set(doc['readers']) == set(map(hex, groups)),
            'reader addresses')
    require(all(sha(encoded(r)) == k for k, r in helpers.items()), 'record digest')
    visited, summaries = set(), {}
    counts = Counter()

    def compare(key, dest, role):
        if (key, dest) in summaries:
            return summaries[key, dest]
        visited.add(key)
        h = helpers[key]
        verdict, diff = C['compare'](t, dest, h)
        if 'rel' in h:
            require(verdict == 'match' and h['fields'] == [f[:3] for f in h['rel']], 'constructor body')
            _, placed = R['place'](nd, dest, bytes.fromhex(h['code']), h['rel'], {})
            for (off, _, _, d), r in zip(h['rel'], placed, strict=True):
                address = r['destination']
                if d[0] != 'call':
                    require(d[0] in ('obj', 'got') and nd.judge(d, address, dest)[0] == R['N'].EQUAL,
                            'source location or dispatch')
                    continue
                name, child = h['calls'][str(off)]
                target = nd.i.got.get(address, address)
                if child is None:
                    require(name == '_Unwind_Resume' and nd.i.plt[target] == 'import:'+name, 'resume')
                    continue
                if dest in DROPS and off == 39:
                    require(target == POSITION and name.endswith('17position_of_index'), 'index')
                if dest in DROPS and off == 84:
                    require(target == DROPS[dest] and 'ErrorCode' in name, 'cleanup')
                child_result = compare(child, target, name)
                if dest not in DROPS or off != 84:
                    require(child_result[1] == 'match', 'non-cleanup callee')
        summaries[key, dest] = (role, verdict, len(h['code'])//2, diff)
        return summaries[key, dest]

    rows = ['caller\toffset\tpeek_error\tcleanup\tmatching_builds\tdiffering_builds']
    for a, edges in sorted(groups.items()):
        f = funcs[a]
        code = bytes.fromhex(f['code'])
        require(V['frame'](t.frame(a)) == f['unwind'], 'caller unwind')
        _, placed = R['place'](nd, a, code, f['fields'], {})
        for off, dest in sorted(edges.items()):
            field, = [r for r in placed if r['offset'] == off]
            require(field['kind'] == 4 and code[off-1] == 232 and field['destination'] == dest,
                    'caller edge')
            success, different = set(), set()
            for build, symbol, calls in doc['readers'][hex(a)]:
                require([build, symbol] in names[a] and [p[0] for p in calls] == sorted(edges), 'copy')
                key = dict(calls)[off]
                require(compare(key, dest, 'peek_error')[1] == 'match', 'peek_error')
                drop = helpers[key]['calls']['84'][1]
                result = summaries[drop, DROPS[dest]][1]
                (success if result == 'match' else different).add(build)
            require(success, 'no agreeing cleanup')
            counts[hex(dest), bool(success), bool(different)] += 1
            rows.append('\t'.join(map(str, [hex(a), off, hex(dest), hex(DROPS[dest]),
                                            ','.join(sorted(success)) or '-', ','.join(sorted(different)) or '-'])))
    require(visited == helpers.keys(), 'unreached helper')
    print('node #115', uc.SHA256)
    print(len(groups), 'readers', len(rows)-1, 'fields', len(helpers), 'records')
    print('cleanup (destination, any match, any mismatch)', dict(sorted(counts.items())))
    for (key, va), (role, verdict, n, diff) in sorted(summaries.items(), key=lambda r: (r[0][1],r[0][0])):
        print(hex(va), role, n, t.fdes[va]['end']-va, verdict, diff[:5])
    return '\n'.join(rows)+'\n'


if __name__ == '__main__':
    check_manifest()
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress((HERE/'positions.json.xz').read_bytes()))
    if len(sys.argv) == 2:
        require(encoded(extract(Path(sys.argv[1]), nd)) == encoded(doc), 'fresh position records')
    require(check(doc, nd, t) == (HERE/'positions.tsv').read_text(), 'position results')

    # Keep the other build for one call whose constructor also matches.
    # The cleanup is the first place the two alternatives disagree.
    key = '0x1ded290'
    doc['readers'][key] = [r for r in doc['readers'][key] if r[0] == 'p05-second']
    require(doc['readers'][key], 'missing alternative')
    try:
        check(doc, nd, t)
    except ValueError as error:
        if str(error) != 'no agreeing cleanup':
            raise
        print('rejected mismatched cleanup at', key)
    else:
        raise ValueError('accepted mismatched cleanup')
