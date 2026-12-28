"""RE-010 #3914. Verify nonce reader operands and first calls against node #115."""
from collections import Counter
import json
import lzma
from pathlib import Path
import runpy
import struct
import sys


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/nonce_decode_115.rs', '../../../src/l1-shared/src/nonce_set/msgpack.rs'})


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
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
W = runpy.run_path(str(HERE.parent/'RE-001-i3914-agent-wire-copies-115/verify.py'))
C, F, T, R, E, uc, encoded, require = (
    W[k] for k in ('C', 'F', 'T', 'R', 'E', 'uc', 'encoded', 'require'))
D = runpy.run_path(str(HERE/'decode.py'))
PACK, JSON = D['PACK'], D['JSON']
BUILDS = {'control': {'rmp': PACK, 'json': JSON}, 'typed': {'unit2': PACK, 'depth': JSON}}


def capture(folder, nd, t, scope):
    def extract(directory, node, target, follow=None):
        return F['extract'](directory, node, target, follow, selection=scope, normalize=T['normalize'])

    parent = extract(folder, nd, t)
    calls = E['extract'](folder, parent, nd, t, tracker=dict(T, extract=extract, callee=C['helper']))
    return dict(parent=parent, calls=calls)


def compare(nd, t, doc, variant, inventory, history):
    parent = doc['parent']
    functions, matches = parent['functions'], parent['matches']
    builds = {hex(a): b for b, group in BUILDS[variant].items() for a in group}
    require(parent['target_sha256'] == uc.SHA256 and builds.keys() == matches.keys(), 'scope')
    require({r['key'] for r in matches.values()} == functions.keys() and
            all(F['sha'](encoded(r)) == k for k, r in functions.items()), 'object records')
    total = Counter()
    rows = ['start\tbuild\tbytes\tfixed\traw\tsites\tcalls\tobject']
    refs = ['start\toffset\taddress\tcontent']
    for va, m in sorted(matches.items()):
        a, build = int(va, 16), builds[va]
        require({b for b, _ in m['sources']} == {build}, 'build')
        record = functions[m['key']]
        stats, data = T['compare'](nd, t, a, record)
        require(int(inventory[a]['not_recorded']) == len(data) and history[va].keys() == data.keys()
                and set(history[va].values()) == {'not recorded in the evidence'}, 'inventory')
        strings = []
        for off, _, _, d in record['fields']:
            if d[0] == 'call':
                continue
            if d[0] == 'bytes':
                text = bytes.fromhex(d[1]).decode()
                strings.append(text)
            else:
                path = b'l1/src/nonce_set.rs'
                require(data[off] == 0x6483ff8 and d == [
                    'obj', struct.pack('<QQII', 0, len(path), 141, 13).hex(),
                    [[0, ['bytes', (path+b'\0').hex()]]]], 'location')
                text = 'l1/src/nonce_set.rs:141:13'
            refs.append(f'{va}\t{off}\t{data[off]:#x}\t{text}')
        require(strings == (['NonceSetDe'] if a in PACK else []) + ['nonce invariant'], 'literals')
        total.update(stats)
        rows.append('\t'.join(map(str, [va, build, stats['size'], stats['fixed'], stats['raw'],
                                        stats['sites'], stats['call'], m['key']])))
    require((total['size'], total['fixed'], total['sites'], total['call'], total['slices']) ==
            (1685, 1553, 15, 20, 5), 'totals')
    print(variant, dict(sorted(total.items())))
    edges = E['check'](nd, t, parent, doc['calls'], tracker=T, expected=20)
    first = {}
    for row in edges.splitlines()[1:]:
        va, off, _, _, dest, status, _ = row.split('\t')
        if int(off) in (16, 30):
            first[int(va, 16)] = (int(dest, 16), status)
    require(first == {a: (dest, 'match' if a in PACK and variant == 'typed' else 'extent')
                      for a, dest in (PACK | JSON).items()}, 'first calls')
    return '\n'.join(rows)+'\n', '\n'.join(refs)+'\n', edges


def run(directory=None):
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    inventory, history, tables = F['candidates'](), F['history'](), {}
    for variant, scope in BUILDS.items():
        prefix = 'provider-'+variant
        doc = json.loads(lzma.decompress((HERE/(prefix+'.json.xz')).read_bytes()))
        if directory:
            require(encoded(capture(directory, nd, t, scope)) == encoded(doc), prefix+' rebuild')
        rows, refs, edges = compare(nd, t, doc, variant, inventory, history)
        require(tables.setdefault('provider-data.tsv', refs) == refs, 'same operands')
        tables[prefix+'.tsv'] = rows
        tables[prefix+'-calls.tsv'] = edges
    return tables


if __name__ == '__main__':
    check_manifest()
    for name, text in run(Path(sys.argv[1]) if len(sys.argv) == 2 else None).items():
        require((HERE/name).read_text() == text, name)
