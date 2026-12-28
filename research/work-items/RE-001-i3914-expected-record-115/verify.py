"""RE-001 #3914. Bind the MultiSigVecData Expected slot to its actual reader and visitors."""
from collections import Counter
from copy import deepcopy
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
C = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-operands-115/calls.py'))
V, uc, require, encoded, short = (C[k] for k in ('V', 'uc', 'require', 'encoded', 'short'))
R = V['R']
ENTRY, NUMBER, TABLE, METHOD = 0x31fe860, 0x347c600, 0x64747f8, 0x3c4d070
ARCHIVE = HERE/'comparison.json.xz'
EXTERN = ('_rjem_sdallocx', '_Unwind_Resume', 'memcpy')


def extract(directory, tag='native'):
    defs = C['Definitions'](directory, tag)
    files = sorted((directory/(tag+'.objects')).glob('*.o'))
    built = R['Built']([(p.name, p.read_bytes()) for p in files])
    raw = {o.data: o for o, _, _ in defs.positions}
    loc = {(raw[o.data], s[3], s[4], s[5]): (o, s) for o in built.objs if o.data in raw for _, s in o.funcs}
    entry, = [(*p, n) for p, (n, names) in defs.positions.items()
              if n == 10349 and '9any_inner' in names[0]]
    records, seen, todo = {}, {}, [(entry, True)]
    for pos, expand in todo:
        if pos in seen:
            continue
        o, sec, b, n = pos
        key = str(len(records))
        seen[pos] = key
        item = records[key] = C['helper'](*pos)
        item['symbol'] = short(defs.positions[pos[:3]][1][0])
        item['aliases'] = sorted({short(s) for s in defs.positions[pos[:3]][1]})
        if not expand:
            continue
        code, fields = built.function(*loc[pos])
        require(code.hex() == item['code'], 'object code')
        links = {}
        for off, k, add, d in fields:
            if d[0] == 'obj' and d[2] and 'serde_core2de7Visitor' in item['symbol']:
                (slot, method), = d[2]
                require(slot == 24 and method[0] == 'fn', 'Expected slot')
                child, = [(*p, size) for p, (size, names) in defs.positions.items() if method[1] in names]
                todo.append((child, True))
                links[str(off)] = child
            V['normalize'](d)
            if d[0] != 'call' or d[1] in EXTERN:
                continue
            kind, idx, delta = o.relocations(sec)[b+off]
            name, child = defs.resolve(o, idx)
            require((kind, delta) == (k, add) and child and d[1] in ('?', name), 'child symbol')
            # The field-name visitor and the record visitor have distinct numeric readers.
            follow = ((pos == entry and off == 194) or
                      ('serde_core2de7Visitor' in name and
                       (item['symbol'].endswith('7any_num') or 120 <= child[-1] <= 135)))
            todo.append((child, follow))
            links[str(off)] = child
        item.update(rel=fields, links=links)
    for item in records.values():
        if 'links' in item:
            item['links'] = {off: seen[pos] for off, pos in item['links'].items()}
    return dict(target=uc.SHA256, functions=records)


def check(doc, nd, t):
    require(doc['target'] == uc.SHA256, 'node digest')
    for caller, pc, callee in [(0x38d96c0, 0x38d98a1, 0x3c262a0), (0x3c262a0, 0x3c26300, ENTRY)]:
        insn = t.body(pc, 5)
        require(caller <= pc <= t.fdes[caller]['end']-5 and insn[0] == 0xe8 and
                pc+5+int.from_bytes(insn[1:], 'little', signed=True) == callee, 'caller')
    require([k for k, v in t.slots.items() if v == hex(METHOD)] == [TABLE+24], 'method pointer')
    functions = doc['functions']
    stats = Counter()
    seen, errors, visitors, linked = set(), [], set(), set()
    rows = ['key\tfunction\tobject_bytes\tnode_bytes\tfixed_equal\tfixed\traw_equal\tstatus\tdifference_offsets\tsymbol']
    links = ['caller\toffset\ttarget\tresolved\trole']
    todo = [('0', ENTRY)]
    for key, a in todo:
        if (key, a) in seen:
            continue
        seen.add((key, a))
        h = functions[key]
        code = bytes.fromhex(h['code'])
        node_size = t.fdes[a]['end']-a
        state, delta = C['compare'](t, a, h)
        fixed = len(code)-4*len(h['fields'])
        raw = sum(x == y for x, y in zip(code, t.body(a, node_size))) if node_size == len(code) else '-'
        equal = fixed-len(delta) if state != 'extent' else '-'
        rows.append('\t'.join(map(str, (key, hex(a), len(code), node_size, equal, fixed, raw, state,
                                       ','.join(map(str, delta)), h['symbol']))))
        if state != 'match':
            errors.append((a, len(code), node_size, delta))
            continue
        stats['bytes'] += len(code)
        stats['fixed'] += fixed
        stats['raw'] += raw
        if 'rel' not in h:
            continue
        require(h['fields'] == [f[:3] for f in h['rel']], 'relocations')
        _, placed = R['place'](nd, a, code, h['rel'], {})
        visitor = a not in (ENTRY, NUMBER, METHOD)
        if visitor:
            require('serde_core2de7Visitor' in h['symbol'], 'visitor symbol')
            visitors.add(a)
        for field, row in zip(h['rel'], placed, strict=True):
            off, kind, add, d = field
            addr = row['destination']
            dest = nd.i.got.get(addr, addr)
            if d[0] == 'call':
                require(add == -4, 'call addend')
                role = d[1]
                if role == 'memcpy':
                    require(kind == 9 and dest == 'import:memcpy', 'copy')
                elif role == '_Unwind_Resume':
                    require(kind == 4 and nd.i.plt[dest] == 'import:'+role, 'unwind')
                elif role == '_rjem_sdallocx':
                    require(kind == 9 and dest == 0x635de30, 'allocator')
                else:
                    child = h['links'][str(off)]
                    symbol = functions[child]['symbol']
                    require(role == '?' or role in functions[child]['aliases'], 'symbol')
                    if role == '?':
                        role = symbol
                    todo.append((child, dest))
                    if visitor:
                        require(dest in (0x5c4f380, 0x452a050, 0x3046740), 'error target')
                    if a == ENTRY:
                        stats['parent Rust calls'] += 1
                stats['calls'] += 1
            else:
                require(row['content'] == R['N'].EQUAL, 'data')
                stats['data'] += 1
                role = row['compiled'].replace('\t', r'\t').replace('\n', r'\n')
                if visitor and d[0] == 'obj':
                    child = h['links'][str(off)]
                    require(addr == TABLE and t.slots[addr+24] == hex(METHOD) and
                            d[2][0][1][1] == functions[child]['symbol'], 'formatter slot')
                    linked.add(a)
                    todo.append((child, METHOD))
                if visitor and d[0] == 'bytes':
                    require(addr == 0x44f07a, 'error literal')
                if a == METHOD:
                    require(off == 14 and d == ['bytes', b'struct MultiSigVecData'.hex()], 'record name')
            links.append('\t'.join((hex(a), str(off), hex(addr), hex(dest) if isinstance(dest, int) else dest, role)))
    require(not errors, f'body differences {errors}')
    require(len({functions['0']['links'][str(off)] for off in (554, 1516, 2022, 2207)}) == 1,
            'different hex visitors')
    require({key for key, _ in seen} == functions.keys(), 'reachability')
    require(visitors == linked and len(visitors) == 15, 'distinct visitors')
    require(sum(dest in visitors for _, dest in todo) == 18, 'visitor edges')
    print('node #115', uc.SHA256)
    print(len(seen), 'object/address pairs,', len({a for _, a in seen}), 'addresses,', len(errors), 'residuals')
    print('18 incoming edges to 15 visitors, one Expected method', hex(METHOD))
    print(dict(sorted(stats.items())))
    return {'bodies.tsv': '\n'.join(rows)+'\n', 'links.tsv': '\n'.join(links)+'\n'}


def controls(doc, nd, t):
    for how, failure in [('slot', 'formatter slot'), ('branch', 'body differences')]:
        copy = deepcopy(doc)
        funcs = copy['functions']
        numeric = funcs[funcs['0']['links']['194']]
        visitor = funcs[numeric['links']['595']]
        off, = [str(k) for k, _, _, d in visitor['rel'] if d[0] == 'obj']
        if how == 'slot':
            visitor['links'][off] = visitor['links'][next(k for k in visitor['links'] if k != off)]
        else:
            method = funcs[visitor['links'][off]]
            body = bytearray.fromhex(method['code'])
            body[0] ^= 1
            method['code'] = body.hex()
        try:
            check(copy, nd, t)
        except ValueError as exc:
            require(str(exc).startswith(failure), str(exc))
        else:
            raise ValueError('accepted '+how)
    print('wrong formatter binding and changed formatter instruction rejected')


if __name__ == '__main__':
    check_manifest()
    raw = lzma.decompress(ARCHIVE.read_bytes())
    if len(sys.argv) == 2:
        require(encoded(extract(Path(sys.argv[1]))) == raw, 'fresh build')
    params = json.loads(raw), R['N'].Node(R['E'].Image()), uc.load_target()
    for name, text in check(*params).items():
        require((HERE/name).read_text() == text, name)
    controls(*params)
