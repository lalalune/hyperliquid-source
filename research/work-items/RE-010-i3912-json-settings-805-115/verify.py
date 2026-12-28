"""RE-010 #3912. Rebuild both 805-byte settings readers and verify placement against #115."""
from collections import Counter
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
V = runpy.run_path(str(HERE.parent/'RE-010-i3912-vote-json-dispatch-115/verify.py'))
F, P, C, M, R, records, require, uc = (V[k] for k in ('F', 'P', 'C', 'M', 'R', 'records', 'require', 'uc'))
MODES = {address: (key, M['ARMS'][key][1]) for key, (address, _) in R['MODES'].items()}


def extract(node, root):
    files = {f.name: f.read_bytes() for f in sorted((root/'settings.objects').glob('*.o'))}
    defs = C['Definitions'](root, 'settings')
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
    rows = {}
    for a, (key, label) in MODES.items():
        (obj, sym), = [(o, s) for o, s in built.size[805] if label+'$GT$11deserialize' in s[0]]
        code, fields = built.function(obj, sym)
        (o, sec, b), = defs.names[sym[0]]
        require(o.body(sec, b, 805)[0] == code, 'object binding')
        raw = C['helper'](o, sec, b, 805)
        require(raw['fields'] == [list(r[:3]) for r in fields], 'compiler fields')
        frame = records.record(o, sym[0], sec, b, a, 805-4*len(fields), 'equal', HERE.name)
        refs = {}
        ops = node.operands(a, a+805)
        for at, kind, _, desc in fields:
            F['V']['normalize'](desc)
            if kind != 4:
                continue
            _, idx, _ = o.relocations(sec)[b+at]
            name, ref = defs.resolve(o, idx)
            dst = ops[at][1]
            if ref is None:
                require(name == '_Unwind_Resume' and dst == 0x63f0a50, 'external')
                continue
            callee, cs, cb, n = ref
            record = dict(name=name, size=n)
            if node.ends[dst]-dst == n:
                record['body'] = C['helper'](callee, cs, cb, n)
            refs[str(at)] = record
        rows[hex(a)] = dict(code=code.hex(), fields=fields, unwind=raw['unwind'], frame=frame, refs=refs)
    return dict(target_sha256=uc.SHA256, objects=rows)


def compare(node, image, doc):
    require(doc['target_sha256'] == uc.SHA256 and set(doc['objects']) == set(map(hex, MODES)), 'scope')
    nd = P['N'].Node(image)
    output, source, entries = bytearray(), bytearray(), []
    for a, (key, label) in sorted(MODES.items()):
        rec = doc['objects'][hex(a)]
        fields, code = rec['fields'], bytes.fromhex(rec['code'])
        frame = rec['frame']
        require(frame['start'] == a and frame['literal'] == 717 and records.verdict(node, frame) == 'equal',
                'compiler unwind')
        stats, data = F['compare'](nd, node.unwind, a, rec)
        require(stats['table_entries'] == 10 and data[151] == M['ARMS'][key][-1]
                and data[251] == data[151]+20, 'tables')
        ops = node.operands(a, node.ends[a])
        require(len(ops) == len(fields) == 22 and len(code) == 805, 'extent')
        rows = [dict(offset=i, kind=k, addend=add, width=4) for i, k, add, _ in fields]
        require(not records.close.check_fields(node, a, rows, ops), 'unexpected TLS')
        refs = rec['refs']
        require(set(map(int, refs)) == {i for i, (use, dst) in ops.items() if use == 'call' and dst in node.ends},
                'direct calls')
        calls = Counter()
        for pos, helper in sorted(refs.items(), key=lambda pair: int(pair[0])):
            addr = ops[int(pos)][1]
            if helper['size'] == node.ends[addr]-addr:
                require(C['compare'](node.unwind, addr, helper['body']) == ('match', []), 'callee')
                calls['equal'] += 1
            else:
                require('body' not in helper, 'unexpected helper record')
                print(hex(a), '+'+pos, hex(addr), 'helper lengths', helper['size'], node.ends[addr]-addr)
                calls['extent'] += 1
        rel = [(i, add, ops[i][1]-4-add) for i, _, add, _ in fields]
        placed = V['fill'](a, code, rel)
        require(placed == node.body(a, node.ends[a]), 'placement')
        for j, (i, add, base) in enumerate(rel):
            changed = rel.copy()
            changed[j] = i, add+1, base
            require(V['fill'](a, code, changed) != placed, 'addend mutation')
        print(hex(a), key, label, 'placed', dict(stats), 'calls', dict(calls), len(rel), 'controls, exact unwind')
        entries.append(dict(start=a, end=a+805, type=label, source_offset=len(source), relocations=rows,
                            source_body_sha256=sha256(code).hexdigest(), target_body_sha256=sha256(placed).hexdigest()))
        output.extend(placed)
        source.extend(code)
    return {'placed.bin': bytes(output), 'unlinked.bin': bytes(source),
            'census.json': (json.dumps(dict(target_sha256=uc.SHA256, records=entries), indent=2)+'\n').encode()}


def main():
    check_manifest()
    print('node #115', uc.SHA256)
    node, image = records.close.Node(), P['E'].Image()
    M['paths'](node.unwind, image)
    require(R['replay'](image) == json.loads((V['PRIOR']/'cases.json').read_bytes()), 'case transcript')
    R['controls'](image)
    path = HERE/'objects.json.xz'
    write = sys.argv[1:2] == ['--write']
    if write:
        raw = F['encoded'](extract(node, Path(sys.argv[2])))
    else:
        raw = lzma.decompress(path.read_bytes())
        for root in sys.argv[1:]:
            require(F['encoded'](extract(node, Path(root))) == raw, 'compiler records')
    files = compare(node, image, json.loads(raw))
    if write:
        path.write_bytes(lzma.compress(raw))
    for name, data in files.items():
        if write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)


if __name__ == '__main__':
    main()
