"""RE-001 #3914. Check the derived Context writer, its fields and three levels of callees."""
from collections import Counter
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

W = runpy.run_path(str(HERE/'verify.py'))
C, V, uc, R = (W[k] for k in ('C', 'V', 'uc', 'R'))
require, encoded, sha = W['require'], W['encoded'], W['sha']
PATH = HERE/'context.json.xz'
ROOTS = (0x276a740, 0x4d92d00)
COLLECT = (0x2506190, 0x4fcd720)
ALLOC = {'_rjem_malloc': 0x6355830, '_rjem_rallocx': 0x635a790, '_rjem_realloc': 0x635a7a0,
         '_rjem_mallocx': 0x63577f0, '_rjem_sdallocx': 0x635de30}


def extract(directory):
    defs = C['Definitions'](directory, 'ctx')
    files = sorted((directory/'ctx.objects').glob('*.o'))
    built = R['Built']([(p.name, p.read_bytes()) for p in files])
    raw = {o.data: o for o, _, _ in defs.positions}
    loc = {(raw[o.data], s[3], s[4], s[5]): (o, s) for o in built.objs if o.data in raw for _, s in o.funcs}
    entry, = [(*p, n) for p, (n, names) in defs.positions.items()
              if n == 812 and 'wave4_census..Context$' in names[0]]
    records, seen, todo = {}, {}, [(entry, 0)]
    for pos, depth in todo:
        if pos in seen:
            continue
        o, sec, b, n = pos
        key = str(len(records))
        seen[pos] = key
        item = records[key] = C['helper'](*pos)
        item['symbol'] = C['short'](defs.positions[pos[:3]][1][0])
        if depth == 3 or item['symbol'].endswith('11collect_str'):
            continue
        code, fields = built.function(*loc[pos])
        require(code.hex() == item['code'], 'object code')
        links = {}
        for off, k, add, d in fields:
            V['normalize'](d)
            if d[0] == 'got':
                d[1] = C['short'](d[1])
                V['normalize'](d[2])
            if d[0] != 'call' or d[1] in (*ALLOC, 'memcpy', '_Unwind_Resume'):
                continue
            kind, idx, delta = o.relocations(sec)[b+off]
            name, child = defs.resolve(o, idx)
            require((kind, delta) == (k, add) and child and d[1] in ('?', name), 'child symbol')
            todo.append((child, depth+1))
            links[str(off)] = child
        item.update(rel=fields, links=links)
    for item in records.values():
        if 'links' in item:
            item['links'] = {off: seen[pos] for off, pos in item['links'].items()}
    return dict(target=uc.SHA256, functions=records)


def check(doc, nd, t):
    functions = doc['functions']
    require(doc['target'] == uc.SHA256, 'target')
    require(C['compare'](t, 0x421d730, functions['0']) == ('body', [556]), 'nonce argument control')
    reached, mismatch = {}, set()
    stats = Counter()
    table = ['caller\toffset\tvia\tdestination\tsource']
    todo = [('0', a) for a in ROOTS]
    for key, a in todo:
        h = functions[key]
        if a in reached:
            require(functions[reached[a]] == h, 'one destination')
            continue
        reached[a] = key
        code = bytes.fromhex(h['code'])
        state, delta = C['compare'](t, a, h)
        if a in COLLECT:
            require(state == 'extent' and len(code) == 306 and t.fdes[a]['end'] == a+316 and
                    h['symbol'].endswith('11collect_str'), 'collect mismatch')
            mismatch.add(a)
            continue
        require(state == 'match', f'node body {a:#x} {delta[:5]}')
        stats['bytes'] += len(code)
        stats['fixed'] += len(code) - 4*len(h['fields'])
        stats['raw'] += sum(x == y for x, y in zip(code, t.body(a, len(code)), strict=True))
        if 'rel' not in h:
            stats['terminal'] += 1
            continue
        require(h['fields'] == [f[:3] for f in h['rel']], 'relocation fields')
        _, placed = R['place'](nd, a, code, h['rel'], {})
        for field, row in zip(h['rel'], placed, strict=True):
            off, kind, add, desc = field
            addr = row['destination']
            dest = nd.i.got.get(addr, addr)
            if desc[0] != 'call':
                require(desc[0] in ('bytes', 'obj', 'got') and
                        nd.judge(desc, addr, a)[0] == R['N'].EQUAL, 'data content')
                role = V['lib'].show(desc).replace('\n', r'\n').replace('\t', r'\t')
                stats[desc[0]+' operands'] += 1
            else:
                require(add == -4, 'call addend')
                role = desc[1]
                if role == 'memcpy':
                    require(kind == 9 and dest == 'import:memcpy', 'copy')
                    stats['import'] += 1
                elif role == '_Unwind_Resume':
                    require(kind == 4 and nd.i.plt[dest] == 'import:'+role, 'unwind')
                    stats['import'] += 1
                elif role in ALLOC:
                    require(dest == ALLOC[role], 'allocator')
                    stats['allocator'] += 1
                else:
                    next_key = h['links'][str(off)]
                    symbol = functions[next_key]['symbol']
                    require(role in ('?', symbol), 'symbol binding')
                    role = symbol
                    todo.append((next_key, dest))
                    stats['calls'] += 1
                    if a in ROOTS:
                        stats['root calls'] += 1
            table.append('\t'.join([hex(a), str(off), hex(addr), hex(dest) if isinstance(dest, int) else dest, role]))
    require(set(reached.values()) == functions.keys() and mismatch == set(COLLECT), 'reachability')
    print('node #115', uc.SHA256)
    print('Rust records', len(functions), 'node addresses', len(reached), 'matching', len(reached)-len(mismatch))
    print(dict(sorted(stats.items())))
    print('306 vs 316 bytes', *map(hex, sorted(mismatch)))
    print('other nonce convention at 0x421d730 rejected at +556')
    return '\n'.join(table)+'\n'


if __name__ == '__main__':
    check_manifest()
    if len(sys.argv) == 2:
        require(encoded(extract(Path(sys.argv[1]))) == lzma.decompress(PATH.read_bytes()), 'fresh compiler records')
    doc = json.loads(lzma.decompress(PATH.read_bytes()))
    result = check(doc, R['N'].Node(R['E'].Image()), uc.load_target())
    require(result == (HERE/'context.tsv').read_text(), 'linked fields')
