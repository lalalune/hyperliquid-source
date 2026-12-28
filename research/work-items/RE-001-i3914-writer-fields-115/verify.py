"""RE-001 #3914. Compare L1 serializer keys, source locations and actual callees on #115."""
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

ITEMS = HERE.parent
C = runpy.run_path(str(ITEMS/'RE-001-i3914-reader-operands-115/calls.py'))
V, uc, require, encoded, sha = (C[k] for k in ('V', 'uc', 'require', 'encoded', 'sha'))
R, short = V['R'], C['short']
ARCHIVE = HERE/'comparison.json.xz'


def source():
    inv = ITEMS/'RE-001-node115-l1-shared-binary-inventory'
    with (inv/'operands.tsv').open() as f:
        inventory = {int(r['start'], 16): int(r['not_recorded']) for r in csv.DictReader(f, delimiter='\t')}
    rows = {}
    for wave in (2, 3, 4):
        path = ITEMS/f'RE-001-node115-first-party-serialize-wave{wave}-census'
        doc = json.loads((path/'records.json').read_bytes())
        require(doc['target']['sha256'] == uc.SHA256, 'original digest')
        for r in doc['records']:
            a = r['start']
            if inventory.get(a):
                require(a not in rows, 'overlap')
                rows[a] = (f'wave{wave}', r, inventory[a])
    require(len(rows) == 98, 'scope')
    return rows


def extract(directory, rows):
    records, children = {}, {}
    for wave in ('wave2', 'wave3', 'wave4'):
        files = sorted((directory/(wave+'.objects')).glob('*.o'))
        defs = C['Definitions'](directory, wave)
        raw = {o.data: o for o, _, _ in defs.positions}
        built = R['Built']([(p.name, p.read_bytes()) for p in files])
        seen = {}
        for tag, r, _ in rows.values():
            key = tag + '/' + r['source_body_sha256']
            if tag != wave or key in records:
                continue
            same = []
            for o, s in built.size[r['size']]:
                code, fields = built.function(o, s)
                if sha(code) != r['source_body_sha256']:
                    continue
                obj = raw[o.data]
                links = {}
                for off, kind, add, d in fields:
                    V['normalize'](d)
                    if d[0] != 'call' or d[1] == 'memcpy':
                        continue
                    k, idx, delta = obj.relocations(s[3])[s[4]+off]
                    name, pos = defs.resolve(obj, idx)
                    require((k, delta) == (kind, add) and pos and d[1] in ('?', name), 'object edge')
                    if pos not in seen:
                        child = C['helper'](*pos)
                        digest = seen[pos] = sha(encoded(child))
                        children[digest] = child
                    links[str(off)] = [name, seen[pos]]
                same.append(dict(symbol=short(s[0]), code=code.hex(), fields=fields, links=links,
                                 unwind=V['frame'](obj.frame(s[3], s[4]))))
            yes = [f for f in same if f['symbol'] == short(r['symbol'])]
            no = [f for f in same if f['symbol'] != short(r['symbol'])]
            require(len(yes) == 1 and len(no) <= 1, 'candidate count')
            records[key] = yes + no
    return dict(functions=records, children=children, target_sha256=uc.SHA256)


def audit(rows):
    path = ITEMS/'RE-001-node115-five-operand-audit/findings.tsv.xz'
    out = defaultdict(dict)
    with lzma.open(path, 'rt') as f:
        for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
            a = int(r['window'], 16)
            if a in rows and r['component'] == 'l1-shared':
                out[a][int(r['field'])] = r['class']
    return out


def replay(current, baseline, rows, nd, t):
    totals, locations, outcomes = Counter(), Counter(), Counter()
    for doc in (current, baseline):
        require(doc['target_sha256'] == uc.SHA256 and
                all(sha(encoded(v)) == k for k, v in doc['children'].items()), 'compiler archive')
    old = audit(rows)
    data = ['start\tfield\tdestination\tprior\tbaseline\tcurrent']
    calls = ['start\tfield\tdestination\trole\tcompiled_bytes\tnode_bytes\tresult']
    types, destinations = set(), set()
    for a, (tag, r, missing) in sorted(rows.items()):
        key = tag + '/' + r['source_body_sha256']
        choices = current['functions'][key]
        f, original = choices[0], baseline['functions'][key][0]
        code = bytes.fromhex(f['code'])
        n = len(code)
        require(f['symbol'] == original['symbol'] == short(r['symbol']) and
                sha(code) == r['source_body_sha256'] and code.hex() == original['code'] and
                f['unwind'] == original['unwind'] == V['frame'](t.frame(a)), 'caller and frame')
        require(sha(t.body(a, n)) == r['target_body_sha256'], 'node body')
        _, prior = R['place'](nd, a, code, original['fields'], {})
        _, placed = R['place'](nd, a, code, f['fields'], {})
        if len(choices) == 2:
            wrong = choices[1]
            require(wrong['code'] == f['code'] and f['unwind'] == wrong['unwind'] and
                    wrong['symbol'] != f['symbol'], 'same code and frame')
            x, y = (next(d for off, _, _, d in g['fields'] if off == 87) for g in choices)
            address = next(p['destination'] for p in placed if p['offset'] == 87)
            require(x == ['bytes', b'vks'.hex()] and y == ['bytes', b'vas'.hex()] and
                    nd.judge(y, address, a)[0] != R['N'].EQUAL, 'reject other tracker')
            totals['wrong'] += 1
        types.add((tag, r['family_idx']))
        totals['bytes'] += n
        totals['fixed'] += n - 4*len(placed)
        totals['raw'] += sum(x == y for x, y in zip(code, t.body(a, n), strict=True))
        fields = {}
        for op, prev, field, before in zip(placed, prior, f['fields'], original['fields'], strict=True):
            off, kind, add, desc = field
            va = op['destination']
            require(field[:3] == before[:3] and prev['destination'] == va, 'field order')
            if desc[0] != 'call':
                require(op['content'] == R['N'].EQUAL, 'current data')
                if desc[0] == 'bytes':
                    text = bytes.fromhex(desc[1]).decode().encode('unicode_escape').decode()
                    require(desc == before[3], 'literal changed')
                    totals['literal'] += 1
                    first = text
                else:
                    require(desc[0] == 'obj' and prev['content'] == R['N'].PATHLINE, 'source line')
                    def location(d):
                        raw = bytes.fromhex(d[1])
                        require(len(raw) == 24 and len(d[2]) == 1 and d[2][0][0] == 0 and
                                bytes.fromhex(d[2][0][1][1]).rstrip(b'\0').endswith(b'/serde_json/src/ser.rs'),
                                'JSON location')
                        return '%d:%d' % (int.from_bytes(raw[16:20], 'little'), int.from_bytes(raw[20:], 'little'))
                    first, text = location(before[3]), location(desc)
                    locations[first, text] += 1
                fields[off] = old[a][off]
                data.append('\t'.join([hex(a), str(off), hex(va), fields[off], first, text]))
                continue
            if desc[1] == 'memcpy':
                require(kind == 9 and add == -4 and nd.i.got[va] == 'import:memcpy', 'import')
                dest, role, size, real, result = va, desc[1], '-', '-', 'import'
            else:
                _, dest = C['destination'](t, nd.i, a, op, field)
                role, digest = f['links'][str(off)]
                child = current['children'][digest]
                result, diff = C['compare'](t, dest, child)
                require(result in ('match', 'extent') and not diff and desc[1] in ('?', role), 'child')
                size, real = len(child['code'])//2, t.fdes[dest]['end']-dest
            outcomes[result] += 1
            destinations.add((result, dest))
            calls.append('\t'.join(map(str, [hex(a), off, hex(dest), role, size, real, result])))
        require(fields == old[a] and sum(v.startswith('not recorded') for v in fields.values()) == missing,
                'historical offsets')
        totals['missing'] += missing
    print('node #115', uc.SHA256)
    print(len(rows), 'callers', len(types), 'families', len(current['functions']), 'object records')
    print('caller totals', dict(sorted(totals.items())))
    print('data', len(data)-1, 'locations', dict(sorted(locations.items())))
    print('code references', len(calls)-1, dict(outcomes), 'unique', dict(sorted(Counter(k for k, _ in destinations).items())))
    return {'fields.tsv': '\n'.join(data)+'\n', 'calls.tsv': '\n'.join(calls)+'\n'}


if __name__ == '__main__':
    check_manifest()
    rows = source()
    if len(sys.argv) == 2:
        fresh = [extract(Path(sys.argv[1])/name, rows) for name in ('current', 'baseline')]
        require(encoded(fresh) == lzma.decompress(ARCHIVE.read_bytes()), 'fresh records')
    docs = json.loads(lzma.decompress(ARCHIVE.read_bytes()))
    tables = replay(*docs, rows, R['N'].Node(R['E'].Image()), uc.load_target())
    for name, contents in tables.items():
        require(contents == (HERE/name).read_text(), name)
