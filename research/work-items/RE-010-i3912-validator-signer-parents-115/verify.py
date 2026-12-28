"""RE-010 #3912. Fourteen variant_seed functions for the validator and signer actions."""
from collections import Counter
from copy import deepcopy
import csv
from hashlib import sha256
import json
import lzma
from pathlib import Path
import runpy
import sys


MANIFEST_EXTERNAL = frozenset(set())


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
BASE = HERE.parent
R = runpy.run_path(str(BASE / 'RE-010-i3912-nested-action-readers-115/verify.py'))
F, P, C, records, uc, require = (R[k] for k in ('F', 'P', 'C', 'records', 'uc', 'require'))

previous = runpy.run_path(str(BASE / 'RE-010-i3912-four-action-readers-115/verify.py'))
selectors = runpy.run_path(str(BASE / 'RE-010-i3912-validator-signer-selectors-115/verify.py'))
with (BASE / 'RE-001-node115-ownership-rules/answers-round-3.tsv').open() as file:
    OWNERS = {int(r['address'], 16): r for r in csv.DictReader(file, delimiter='\t')
              if r['type'] in selectors['NAMES'] and r['owner_on_main'] == 'foundation/vendored-crates'}
SCOPE = {a: r['type'] for a, r in OWNERS.items()}
require(len(SCOPE) == 14, 'ownership review')
READERS = ('StrRead', 'SliceRead')


def originals():
    for build, wave in [('buffered', ''), ('json', '-wave2')]:
        path = BASE / f'RE-002-node115-serde-monomorph{wave}-census/census.json'
        rows = json.loads(path.read_bytes())['records']
        yield build, {r['start']: r for r in rows if r['start'] in SCOPE}


def capture(root, reader):
    rows, calls = {}, {}
    for build, inputs in originals():
        files = {f.name: f.read_bytes() for f in sorted((root/(build+'.objects')).glob('*.o'))}
        require(files, build)
        defs = C['Definitions'](root, build)
        built = P['Built'](files.items())
        methods = {}

        class WithMethods(P['Compiled']):
            def function(self, obj, sym):
                desc = super().function(obj, sym)
                if obj.name not in methods:
                    methods[obj.name] = uc.Object(files[obj.name])
                desc.append(C['helper'](methods[obj.name], sym[3], sym[4], sym[5]))
                return desc

        built.c = WithMethods(built.objs)
        for a, old in inputs.items():
            size = old['end']-a
            (obj, sym), = [(o, s) for o, s in built.size[size]
                           if sha256(built.spans(o, s)[0]).hexdigest() == old['source_body_sha256']
                           and (build == 'buffered' or any(d[0] == 'call' and reader in d[1]
                                                            for _, _, _, d in built.function(o, s)[1]))]
            code, fields = built.function(obj, sym)
            (o, sec, b), = defs.names[sym[0]]
            raw = C['helper'](o, sec, b, size)
            require(raw['code'] == code.hex() and raw['fields'] == [list(f[:3]) for f in fields], 'object')
            frame = records.record(o, sym[0], sec, b, a, size-4*len(fields), 'equal', HERE.name)
            refs = {}
            for at, kind, _, d in fields:
                F['V']['normalize'](d)
                if d[0] == 'call':
                    name, pos = defs.resolve(o, o.relocations(sec)[at+b][1])
                    digest = None
                    if pos:
                        helper = C['helper'](*pos)
                        digest = sha256(F['encoded'](helper)).hexdigest()
                        calls[digest] = helper
                    refs[str(at)] = [name, digest]
            rows[hex(a)] = dict(code=code.hex(), fields=fields, frame=frame, unwind=raw['unwind'], refs=refs)
    return dict(target_sha256=uc.SHA256, objects=rows, helpers=calls)



def compare(nd, target, a, row, record):
    fields, code = row['fields'], bytes.fromhex(row['code'])
    require(F['V']['frame'](target.frame(a)) == row['unwind'], 'unwind')
    _, placed = P['place'](nd, a, code, fields, {})
    entries, hoisted = F['compare_tables'](code, fields, placed)
    stats = Counter(size=len(code), fixed=len(code)-4*len(fields), table_entries=entries,
                    sites=len(row['unwind']['sites'] or []))
    names = selectors['NAMES'][SCOPE[a]]
    require(record['strings'] == [s.decode() for s in names], 'census variants')
    table = record['table_va']
    require(OWNERS[a]['shows'] == f'array:{table:#x}=' + b','.join(names).decode(), 'review table')
    tables, last = [], 0
    for (at, kind, add, d), op in zip(fields, placed, strict=True):
        dst = op['destination']
        require(last <= at and code[at:at+4] == bytes(4) and kind in (2, 4, 9), 'field')
        last = at+4
        stats[d[0]] += 1
        if add != -4:
            # The second load of a long name points inside that same byte string.
            require(kind == 2 and d[0] == 'bytes' and any(
                add+4 == len(name)-len(bytes.fromhex(d[1])) and name[add+4:].hex() == d[1]
                and nd.i.read(dst-add-4, len(name)) == name for name in names), 'string offset')
            stats['suffixes'] += 1
        if d[0] == 'call':
            require(op['content'].startswith('filled:'), 'branch destination')
            continue
        require(op['content'] == P['N'].EQUAL and d[0] in ('table', 'bytes', 'obj'), 'data')
        if d[0] != 'obj':
            continue
        if dst == table:
            require([(off, sub) for off, sub in d[2]] ==
                    [(16*i, ['bytes', name.hex()]) for i, name in enumerate(names)], 'ordered names')
            tables.append(at)
        for delta, sub in d[2]:
            ptr = nd.i.relative(dst+delta)
            require(ptr and sub[0] in ('fn', 'bytes'), 'object reference')
            if sub[0] == 'fn':
                require(len(sub) == 6 and sub[4] and C['compare'](target, ptr, sub[5]) == ('match', []),
                        'method')
                stats['methods'] += 1
    require(len(tables) == (2 if entries else 1) and entries in (0, 15) and not hoisted, 'tables')
    wrong = deepcopy(fields)
    off = tables[0]
    obj, = (d for at, _, _, d in wrong if at == off)
    obj[2][0][1], obj[2][1][1] = obj[2][1][1], obj[2][0][1]
    try:
        P['place'](nd, a, code, wrong, {})
    except SystemExit as exc:
        require(f'{a:#x}+{off}: differs' in str(exc), 'unexpected control failure')
    else:
        raise ValueError('accepted variant exchange')
    return stats


def check(node, image, doc, reader):
    nd = P['N'].Node(image)
    require(doc['target_sha256'] == uc.SHA256, 'target')
    children = selectors['scope']()
    for k, helper in doc['helpers'].items():
        require(sha256(F['encoded'](helper)).hexdigest() == k, 'callee digest')
    old = {a: rec for build, group in originals() for a, rec in group.items()
           if build == 'json' or reader == READERS[0]}
    require(set(doc['objects']) == set(map(hex, old)), 'scope')
    output, total, calls = {}, Counter(), Counter()
    print('node #115', uc.SHA256, reader)
    for a, r in sorted(old.items()):
        row, owner = doc['objects'][hex(a)], OWNERS[a]
        code, fields = bytes.fromhex(row['code']), row['fields']
        target = node.body(a, node.ends[a])
        require(sha256(code).hexdigest() == r['source_body_sha256']
                and sha256(target).hexdigest() == r['target_body_sha256']
                and [f[:3] for f in fields] == [[f['offset'], f['kind'], f['addend']]
                                              for f in r['relocations']], 'original census')
        require(owner['owner_under_rules'] == 'action-wire' and owner['rule'] == 'R1'
                and owner['answer'] == 'yes' and owner['strength'] == 'probable'
                and owner['body'] == r['target_body_sha256'][:12], 'ownership')
        require(row['frame']['start'] == a and records.verdict(node, row['frame']) == 'equal', 'frame')
        stats = compare(nd, node.unwind, a, row, r)
        ops = node.operands(a, node.ends[a])
        require(sorted(ops) == [f[0] for f in fields], 'operands')
        records.close.check_fields(node, a, r['relocations'], ops)
        edges, outcome = [], Counter()
        for at, k, _, d in fields:
            if d[0] != 'call':
                continue
            name, key = row['refs'][str(at)]
            dest = ops[at][1]
            if key is None:
                require((name, dest) in (('_rjem_sdallocx', 0x64df4a0), ('_Unwind_Resume', 0x63f0a50)), 'external')
                outcome[name] += 1
                continue
            if k == 9:
                dest = image.got[dest]
            require(dest in node.ends, 'callee start')
            callee = doc['helpers'][key]
            status, _ = C['compare'](node.unwind, dest, callee)

            if 'visit_bytes' in name:
                require(status == 'match' and dest in children
                        and children[dest]['shows'] == owner['shows'], 'selector destination')
                edges.append(dest)
            if 'parse_str' in name:
                require(reader in name and dest == 0x5c56b60, 'JSON scanner')
                edges.append(dest)
            outcome[status] += 1
        require(len(set(edges)) == 1 and len(edges) == (2 if stats['table'] else 1), 'child references')
        require(sum(outcome.values()) == len(row['refs']) == stats['call'], 'reference count')
        reloc = [(i, add, ops[i][1]-4-add) for i, _, add, _ in fields]
        placed = R['J']['fill'](a, code, reloc)
        require(placed == target, 'placement')
        for j, (i, add, base) in enumerate(reloc):
            changed = reloc.copy()
            changed[j] = (i, add+1, base)
            require(R['J']['fill'](a, code, changed) != placed, 'addend')

        print(hex(a), SCOPE[a], 'unwind equal', len(fields), 'fields', len(edges), 'to', hex(edges[0]),
              dict(outcome))
        output[a] = placed
        total.update(stats)
        calls.update(outcome)
    print('total', dict(sorted(total.items())), 'addend controls', (total['size']-total['fixed'])//4,
          'variant swaps', len(old))
    print('function operands', dict(sorted(calls.items())))
    return output


def capture_both(root):
    first, second = (capture(root, reader) for reader in READERS)
    second['objects'] = {a: row for a, row in second['objects'].items() if row != first['objects'][a]}
    keys = {key for row in second['objects'].values() for _, key in row['refs'].values()}
    second['helpers'] = {k: h for k, h in second['helpers'].items() if k in keys}
    return [first, second]


def verify(node, image, data):
    a, b = (check(node, image, doc, reader) for doc, reader in zip(data, READERS, strict=True))
    require(a.keys() == SCOPE.keys() and len(b) == 4 and all(a[k] == v for k, v in b.items()), 'two readers')
    return b''.join(a.values())


if __name__ == '__main__':
    check_manifest()
    node = records.close.Node()
    image = P['E'].Image()
    objects, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    if sys.argv[1:2] == ['--write']:
        raw = F['encoded'](capture_both(Path(sys.argv[2])))
        output = verify(node, image, json.loads(raw))
        objects.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    else:
        saved = json.loads(lzma.decompress(objects.read_bytes()))
        if len(sys.argv) > 1:
            rebuilt = json.loads(F['encoded'](capture_both(Path(sys.argv[1]))))
            require(verify(node, image, rebuilt) == bodies.read_bytes(), 'rebuild placement')
            for left, right in zip(saved, rebuilt, strict=True):
                require(previous['comparable'](left) == previous['comparable'](right), 'rebuild records')
        require(verify(node, image, saved) == bodies.read_bytes(), 'placed record')
