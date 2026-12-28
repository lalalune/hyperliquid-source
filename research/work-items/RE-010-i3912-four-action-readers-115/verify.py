"""RE-010 #3912. Three direct readers and the remaining buffered vault reader of node #115."""
from collections import Counter
from copy import deepcopy
import csv
from hashlib import sha256
import json
import lzma
from pathlib import Path

MANIFEST_EXTERNAL = frozenset({'../RE-010-i3925-vault-modification-readers/census.json', '../RE-010-alt-trading-state-json-decoders/census.json', '../RE-002-node115-harness-rematch-07/census.json'})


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
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
R = runpy.run_path(str(BASE / 'RE-010-i3912-nested-action-readers-115/verify.py'))
F, P, C, records, uc, require = (R[k] for k in ('F', 'P', 'C', 'records', 'uc', 'require'))
DEPLOY, VAULT, GAS = (R[k] for k in ('DEPLOY', 'VAULT', 'GAS'))
LIST, ITEM, CONFIG, RESTART = 0x38a0bb0, 0x404a470, 0x39a25e0, 0x3f95240
SCOPE = {LIST: DEPLOY, ITEM: DEPLOY, CONFIG: VAULT, RESTART: GAS}
RECIPES = {
    'trading-state': ('RE-010-alt-trading-state-json-decoders', [LIST, ITEM]),
    'direct': ('RE-002-node115-harness-rematch-07', [RESTART]),
    'vault': ('RE-010-i3925-vault-modification-readers', [CONFIG]),
}


def originals():
    for build, (packet, addresses) in RECIPES.items():
        doc = json.loads((BASE/packet/'census.json').read_bytes())
        rows = doc['records'] if build == 'direct' else doc['windows']
        yield build, {r['start']: r for r in rows if r['start'] in addresses}


def body_hash(r):
    return r.get('body_sha256', r.get('source_body_sha256'))


def capture(root):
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
                           if sha256(built.spans(o, s)[0]).hexdigest() == body_hash(old)]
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


def evidence(row, a):
    plain, nested = [], []
    for i, _, _, d in row['fields']:
        if d[0] == 'bytes':
            plain.append(bytes.fromhex(d[1]))
        elif d[0] == 'obj':
            nested.extend(bytes.fromhex(sub[1]) for _, sub in d[2] if sub[0] == 'bytes')
    name = SCOPE[a]
    keys = [k.encode() for k in R['TYPES'][name][0]]
    if a == LIST:
        require(plain == [name.encode()] and nested == keys, 'list element type')
    else:
        expected = 'struct ' + ('variant ' if a == RESTART else '') + name + f' with {len(keys)} elements'
        require(expected.encode() in nested and set(keys) <= set(plain), 'reader type')


def controls(nd, doc):
    for a in (LIST, ITEM, RESTART):
        row = doc['objects'][hex(a)]
        fields = deepcopy(row['fields'])
        for offset, _, _, d in fields:
            if d[0] != 'obj':
                continue
            if a == LIST:
                identity = d[2][1][1]
                require(bytes.fromhex(identity[1]) == b'user', 'field')
                identity[1] = b'uses'.hex()
                break
            if d[2] and d[2][0][1][0] == 'bytes' and bytes.fromhex(d[2][0][1][1]).endswith(b'/read.rs'+bytes(1)):
                blob = bytearray.fromhex(d[1])
                require(struct.unpack_from('<II', blob, 16) == (570, 9), 'source position')
                struct.pack_into('<I', blob, 16, 597)
                d[1] = blob.hex()
                break
        else:
            raise ValueError('missing operand for control')
        try:
            _, placed = P['place'](nd, a, bytes.fromhex(row['code']), fields, {})
        except SystemExit as exc:
            require(f'{a:#x}+{offset}: differs' in str(exc), 'control failure')
        else:
            require(a != LIST and any(op['offset'] == offset and op['content'] == P['N'].PATHLINE
                                      for op in placed), 'control accepted')
    wrong = deepcopy(doc['objects'][hex(LIST)])
    wrong['refs']['230'] = doc['objects'][hex(LIST)]['refs']['168']
    try:
        binding(wrong, doc)
    except ValueError as exc:
        require(str(exc) == 'list to item', 'wrong rejection')
    else:
        raise ValueError('wrong list helper accepted')
    print('rejected a changed user key, two line 597 locations and a swapped list helper')


def binding(row, doc):
    callee = doc['helpers'][row['refs']['230'][1]]
    item = doc['objects'][hex(ITEM)]
    require(item['code'] == callee['code'] and item['unwind'] == callee['unwind']
            and callee['fields'] == [f[:3] for f in item['fields']], 'list to item')


def check(node, image, doc):
    require(doc['target_sha256'] == uc.SHA256 and set(doc['objects']) == set(map(hex, SCOPE)), 'scope')
    nd = P['N'].Node(image)
    with R['OWNERS'].open() as f:
        owners = {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    for k, helper in doc['helpers'].items():
        require(sha256(F['encoded'](helper)).hexdigest() == k, 'callee digest')
    old = {a: rec for _, group in originals() for a, rec in group.items()}
    output, total, calls = bytearray(), Counter(), Counter()
    print('node #115', uc.SHA256)
    for a in sorted(SCOPE):
        row, r, owner = doc['objects'][hex(a)], old[a], owners[a]
        code, fields = bytes.fromhex(row['code']), row['fields']
        target = node.body(a, node.ends[a])
        require(sha256(code).hexdigest() == body_hash(r) and sha256(target).hexdigest() == r['target_body_sha256']
                and [f[:3] for f in fields] == [[f['offset'], f.get('kind', f.get('type')), f['addend']]
                                              for f in r['relocations']], 'original census')
        require(owner['owner_under_rules'] == 'action-wire' and owner['rule'] == 'R1'
                and owner['answer'] == 'agree' and SCOPE[a] in owner['reason']
                and owner['body'] == r['target_body_sha256'][:12], 'ownership')
        require(row['frame']['start'] == a and records.verdict(node, row['frame']) == 'equal', 'frame')
        evidence(row, a)
        stats, _ = F['compare'](nd, node.unwind, a, row)
        ops = node.operands(a, node.ends[a])
        require(sorted(ops) == [f[0] for f in fields], 'operands')
        records.close.check_fields(node, a, [dict(offset=i, kind=k) for i, k, _, _ in fields], ops)
        outcome = Counter()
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
            if a == LIST and at == 230:
                require(dest == ITEM and status == 'match', 'list edge')
                binding(row, doc)
            outcome[status] += 1
        require(sum(outcome.values()) == len(row['refs']) == stats['call'], 'reference count')
        reloc = [(i, add, ops[i][1]-4-add) for i, _, add, _ in fields]
        placed = R['J']['fill'](a, code, reloc)
        require(placed == target, 'placement')
        for j, (i, add, base) in enumerate(reloc):
            changed = reloc.copy()
            changed[j] = (i, add+1, base)
            require(R['J']['fill'](a, code, changed) != placed, 'addend')
        print(hex(a), SCOPE[a], 'unwind equal', len(fields), 'fields', dict(outcome))
        output.extend(placed)
        total.update(stats)
        calls.update(outcome)
    print('total', dict(sorted(total.items())), 'addend controls', (total['size']-total['fixed'])//4)
    print('function operands', dict(sorted(calls.items())))
    controls(nd, doc)
    return bytes(output)


def comparable(doc):
    """After independent frame and content checks, remove build-local identities."""
    out = deepcopy(doc)

    def stable(name):
        # Legacy hash, v0 crate disambiguator, internal LLVM id, local LSDA number.
        name = re.sub(r'17h[0-9a-f]{16}E$', 'E', name)
        name = re.sub(r'Cs[0-9A-Za-z]+_', 'Cs_', name)
        name = re.sub(r'\.llvm\.\d+$', '', name)
        return re.sub(r'^GCC_except_table\d+$', 'GCC_except_table', name)

    for row in out['objects'].values():
        frame = row['frame']
        frame['symbol'] = stable(frame['symbol'])
        for rel in frame['fde_relocations']:
            rel[2] = stable(rel[2])
        # Distance back to the CIE in this .eh_frame section. records.verdict
        # already requires the placed FDE and CIE to match #115 completely.
        frame['fde'] = frame['fde'][:8] + '00000000' + frame['fde'][16:]
        for _, _, _, d in row['fields']:
            if d[0] == 'call':
                d[1] = stable(d[1])
            if d[0] == 'obj':
                for _, sub in d[2]:
                    if sub[0] == 'fn':
                        sub[1] = stable(sub[1])
        for link in row['refs'].values():
            link[0] = stable(link[0])
    return out


if __name__ == '__main__':
    check_manifest()
    node = records.close.Node()
    image = P['E'].Image()
    objects, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    if sys.argv[1:2] == ['--write']:
        raw = F['encoded'](capture(Path(sys.argv[2])))
        output = check(node, image, json.loads(raw))
        objects.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    else:
        raw = lzma.decompress(objects.read_bytes())
        if len(sys.argv) > 1:
            rebuilt = json.loads(F['encoded'](capture(Path(sys.argv[1]))))
            require(check(node, image, rebuilt) == bodies.read_bytes(), 'rebuild placement')
            require(comparable(rebuilt) == comparable(json.loads(raw)), 'rebuild records')
        require(check(node, image, json.loads(raw)) == bodies.read_bytes(), 'placed record')
