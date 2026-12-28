"""RE-010 #3912. Check the action-specific buffered readers in three serde probes."""
from collections import Counter, defaultdict
from copy import deepcopy
import csv
from hashlib import sha256
import json
import lzma
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../RE-002-node115-deps-wave-requests/census.json', '../RE-002-node115-deps-wave-operations/census.json', '../RE-002-node115-deps-wave-deployments/census.json'})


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
PACKETS = HERE.parent
J = runpy.run_path(str(PACKETS / 'RE-010-i3912-vote-json-dispatch-115/verify.py'))
F, P, C, records, uc, require = (J[k] for k in ('F', 'P', 'C', 'records', 'uc', 'require'))
OWNERS = PACKETS / 'RE-001-node115-ownership-rules/answers.tsv'
VAULT = 'VoteGlobalVaultModification'
DEPLOY = 'SetSubDeployerInput'
GAS = 'GossipPriorityGasAuctionChange::EnableAndRestart'
TYPES = {
    VAULT: ('vndclawps', [0x203a710, 0x2113660, 0x573a440]),
    DEPLOY: (['variant', 'user', 'allowed'], [0x2061ab0, 0x2065000, 0x20998d0, 0x2100580, 0x3a247a0,
                                            0x3a46e10, 0x3a4e150, 0x3a60040, 0x56e96b0, 0x57188f0]),
    GAS: ('np', [0x214e7e0, 0x21971e0, 0x3ae4b90, 0x3b08b70, 0x575f090]),
}
SCOPE = {a: label for label, (_, addresses) in TYPES.items() for a in addresses}
FAMILIES = ('operations', 'deployments', 'requests')


def inputs():
    result = {}
    for family in FAMILIES:
        base = PACKETS / ('RE-002-node115-deps-wave-' + family)
        census = json.loads((base / 'census.json').read_bytes())
        require(census['target_sha256'] == uc.SHA256, 'old digest')
        for r in census['records']:
            a = r['start']
            if a in SCOPE:
                require(a not in result, 'duplicate')
                result[a] = family, r
    require(result.keys() == SCOPE.keys(), 'inventory')
    return result


def extract(folder):
    groups = defaultdict(list)
    for a, (family, r) in inputs().items():
        groups[family, r['build']].append((a, r))
    rows, helpers = {}, {}
    for (family, build), batch in groups.items():
        root = folder / family
        files = {f.name: f.read_bytes() for f in sorted((root/(build+'.objects')).glob('*.o'))}
        require(files, (family, build))
        built = P['Built'](files.items())
        defs = C['Definitions'](root, build)
        frames = {}

        class WithMethods(P['Compiled']):
            def function(self, obj, sym):
                desc = super().function(obj, sym)
                if obj.name not in frames:
                    frames[obj.name] = uc.Object(files[obj.name])
                desc.append(C['helper'](frames[obj.name], sym[3], sym[4], sym[5]))
                return desc

        built.c = WithMethods(built.objs)
        for a, r in batch:
            size = r['end']-a
            [(obj, sym)] = [(o, s) for o, s in built.size[size]
                        if sha256(built.spans(o, s)[0]).hexdigest() == r['source_body_sha256']
                        and C['short'](s[0]) == C['short'](r['symbol'])]
            code, fields = built.function(obj, sym)
            o, sec, b = defs.names[sym[0]][0]
            require(o.body(sec, b, size)[0] == code, 'object')
            require(o.frame(sec, b), 'missing compiler frame')
            frame = records.record(o, sym[0], sec, b, a, size-4*len(fields), 'equal', HERE.name)
            links = {}
            for at, kind, _, desc in fields:
                F['V']['normalize'](desc)
                if desc[0] != 'call':
                    continue
                _, idx, _ = o.relocations(sec)[b+at]
                name, ref = defs.resolve(o, idx)
                if ref is None:
                    require(name in ('_Unwind_Resume', '_rjem_sdallocx'), name)
                    links[str(at)] = [name, None]
                else:
                    helper = C['helper'](*ref)
                    digest = sha256(F['encoded'](helper)).hexdigest()
                    helpers[digest] = helper
                    links[str(at)] = [name, digest]
            rows[hex(a)] = dict(code=code.hex(), fields=fields, frame=frame, links=links)
    return dict(target_sha256=uc.SHA256, objects=rows, helpers=helpers)


def jumps(node, code, fields, ops):
    # Validate each signed entry from its own table base. A Rust section can
    # contain multiple tables, and descriptors cover the full remaining suffix.
    ins = list(node.md.disasm(code, 0))
    by_end = {i.address+i.size: j for j, i in enumerate(ins)}
    starts = {i.address for i in ins}
    require(len(code) in by_end, 'incomplete decode')
    tables = []
    for off, kind, add, d in fields:
        if d[0] != 'table':
            continue
        j = by_end[off+4]
        lea, load, plus, branch = ins[j:j+4]
        base = lea.op_str.split(',')[0]
        dest = load.op_str.split(',')[0]
        require(kind == 2 and lea.mnemonic == 'lea' and load.mnemonic == 'movsxd'
                and f'[{base} + ' in load.op_str and '*4' in load.op_str
                and (plus.mnemonic, plus.op_str) == ('add', f'{dest}, {base}'), 'table address')
        if (branch.mnemonic, branch.op_str) == ('mov', 'r12d, dword ptr [rsp + 0xc]'):
            require(dest == 'rax', 'scheduled load')
            branch = ins[j+4]
        require((branch.mnemonic, branch.op_str) == ('jmp', dest), 'table use')
        tables.append((ops[off][1], add+4, d[1]))
    if not tables:
        return 0
    tables.sort()
    base, delta, entries = tables[0]
    require(delta == 0, 'table start')
    for (va, delta, suffix), stop in zip(tables, [a for a, _, _ in tables[1:]] + [base+4*len(entries)]):
        require(va-base == delta and delta % 4 == 0 and stop > va
                and [t+delta for t in entries[delta//4:]] == suffix, 'table section')
        require(set(suffix[:(stop-va)//4]) <= starts, 'slot boundary')
    return len(entries)


def check_reader(node, nd, a, row, old, helpers):
    fields, code, frame = row['fields'], bytes.fromhex(row['code']), row['frame']
    target = node.body(a, node.ends[a])
    require(sha256(target).hexdigest() == old['target_body_sha256']
            and sha256(code).hexdigest() == old['source_body_sha256'], 'old bodies')
    require([[f['offset'], f['kind'], f['addend']] for f in old['relocations']] ==
            [f[:3] for f in fields], 'old fields')
    require(frame['start'] == a and frame['literal'] == len(code)-4*len(fields)
            and records.verdict(node, frame) == 'equal', 'reader unwind')
    ops = node.operands(a, node.ends[a])
    require(sorted(ops) == [f[0] for f in fields], 'operands')
    records.close.check_fields(node, a, [dict(offset=i, kind=k) for i, k, _, _ in fields], ops)
    _, placed = P['place'](nd, a, code, fields, {})
    counts = Counter(size=len(code), fixed=frame['literal'], fields=len(fields),
                     raw=sum(x == y for x, y in zip(code, target, strict=True)),
                     slots=jumps(node, code, fields, ops))
    seen, literals, relocations, calls = set(), set(), [], Counter()
    for (i, kind, add, d), op in zip(fields, placed, strict=True):
        dest = op['destination']
        require(dest == ops[i][1] and code[i:i+4] == bytes(4)
                and (add == -4 or d[0] == 'table'), 'operand')
        relocations.append((i, add, dest-4-add))
        counts[d[0]] += 1
        if d[0] == 'call':
            require(op['content'].startswith('filled:'), 'function reference')
            name, key = row['links'][str(i)]
            seen.add(str(i))
            if kind == 9:
                dest = nd.i.got[dest]
            if key is None:
                require(name == '_Unwind_Resume' and dest == 0x63f0a50, name)
                calls['plt'] += 1
                continue
            require(dest in node.ends, 'callee boundary')
            try:
                status, _ = C['compare'](node.unwind, dest, helpers[key])
            except ValueError as exc:
                if str(exc) != 'callee frame':
                    raise
                status = 'frame'
            calls[status] += 1
            continue
        require(op['content'] == P['N'].EQUAL, 'data')
        if d[0] == 'bytes':
            literals.add(bytes.fromhex(d[1]))
        elif d[0] == 'obj':
            for delta, sub in d[2]:
                addr = nd.i.relative(dest+delta)
                require(addr and sub[0] in ('bytes', 'fn'), 'reference')
                if sub[0] == 'bytes':
                    counts['slices'] += 1
                    literals.add(bytes.fromhex(sub[1]))
                else:
                    require(C['compare'](node.unwind, addr, sub[5]) == ('match', []), 'method')
                    counts['methods'] += 1
        else:
            require(d[0] == 'table', 'unknown data')
    require(seen == row['links'].keys(), 'links')
    label = SCOPE[a]
    names = TYPES[label][0]
    meaning = 'struct ' + ('variant ' if label == GAS else '') + label + f' with {len(names)} elements'
    require(meaning.encode() in literals and all(n.encode() in literals for n in names), 'type and fields')
    result = J['fill'](a, code, relocations)
    require(result == target, 'placement')
    for j, (at, add, base) in enumerate(relocations):
        changed = relocations.copy()
        changed[j] = (at, add+1, base)
        require(J['fill'](a, code, changed) != result, 'addend mutation')
    return result, counts, calls


def reject_short_name(nd, a, row):
    # Negative control from the uncorrected probe. The length and text change
    # together. Code, unwind and all other data are identical.
    fields = deepcopy(row['fields'])
    before = ('struct variant ' + GAS + ' with 2 elements').encode()
    after = before.replace(b'EnableAndRestart', b'E')
    for offset, _, _, desc in fields:
        if desc == ['obj', struct.pack('<QQ', 0, len(before)).hex(), [[0, ['bytes', before.hex()]]]]:
            desc[1] = struct.pack('<QQ', 0, len(after)).hex()
            desc[2][0][1][1] = after.hex()
            try:
                P['place'](nd, a, bytes.fromhex(row['code']), fields, {})
            except SystemExit as exc:
                require(f'{a:#x}+{offset}: differs (word at +8)' in str(exc), 'unexpected failure')
                return
            break
    raise ValueError('short variant accepted or long spelling missing')


def verify(node, image, doc):
    require(doc['target_sha256'] == uc.SHA256 and set(doc['objects']) == set(map(hex, SCOPE)), 'scope')
    with OWNERS.open() as f:
        owners = {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    for key, helper in doc['helpers'].items():
        require(sha256(F['encoded'](helper)).hexdigest() == key, 'helper checksum')
    nd = P['N'].Node(image)
    output, total, callees = bytearray(), Counter(), Counter()
    print('node #115', uc.SHA256)
    for base, expected in [(0x643f188, b'DE'), (0x643f928, b'GP')]:
        for i, key in enumerate(expected):
            entry = base + 16*i
            require(image.read(entry+8, 8) == struct.pack('<Q', 1)
                    and image.read(image.relative(entry), 1) == bytes([key]), 'variant table')
    for a in TYPES[GAS][1]:
        reject_short_name(nd, a, doc['objects'][hex(a)])
    print('G P and D E keys, 5 short visitor names rejected')
    for a, (family, old) in sorted(inputs().items()):
        owner = owners[a]
        require(owner['body'] == old['target_body_sha256'][:12] and owner['answer'] == 'agree'
                and owner['owner_under_rules'] == 'action-wire' and owner['rule'] == 'R1'
                and SCOPE[a] in owner['reason'], 'owner')
        result, counts, calls = check_reader(node, nd, a, doc['objects'][hex(a)], old, doc['helpers'])
        print(hex(a), family, old['build'], SCOPE[a], counts['size'], counts['fields'], 'exact unwind', dict(calls))
        output.extend(result)
        total.update(counts)
        callees.update(calls)
    print('totals', dict(sorted(total.items())), 'addend controls', total['fields'])
    print('function operands', dict(sorted(callees.items())))
    return bytes(output)


if __name__ == '__main__':
    check_manifest()
    node = records.close.Node()
    image = P['E'].Image()
    objects, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    if sys.argv[1:2] == ['--write']:
        raw = F['encoded'](extract(Path(sys.argv[2])))
        output = verify(node, image, json.loads(raw))
        objects.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    else:
        raw = lzma.decompress(objects.read_bytes())
        if len(sys.argv) > 1:
            require(F['encoded'](extract(Path(sys.argv[1]))) == raw, 'rebuild')
        require(verify(node, image, json.loads(raw)) == bodies.read_bytes(), 'placed record')
