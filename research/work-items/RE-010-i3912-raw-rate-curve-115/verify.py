"""#3912. Follow the optional RawRateCurve into the #115 readers and writers."""
from collections import Counter
from copy import deepcopy
import csv
from hashlib import sha256
import json
import lzma
from pathlib import Path
import runpy
import struct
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
ROOT = BASE.parents[1]
V = runpy.run_path(str(BASE/'RE-010-i3912-validator-signer-parents-115/verify.py'))
C, F, P, records, require, uc = (V[k] for k in ('C', 'F', 'P', 'records', 'require', 'uc'))
close = records.close
KEYS = (b'min_rate', b'max_rate', b'kink_rate', b'kink_utilization')
OPTION = {0x22a8690: 0x1e889a0, 0x4519bc0: 0x4020700}
SEQUENCES = {0x19faf80: 0x18279b0, 0x3219cf0: 0x2fac290, 0x4a2a930: 0x47ff9f0}
FORMATS = {0x24208c0, 0x44dc570, 0x53d5950}


def scope():
    with (BASE/'RE-001-node115-ownership-rules/answers-round-3.tsv').open() as f:
        rows = {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t') if r['type'] == 'RawRateCurve' and r['answer'] == 'yes'}
    with (BASE/'RE-010-node115-exchange-binary-inventory/inventory.tsv').open() as f:
        decisions = {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    require(len(rows) == 23, 'review')
    for a, r in rows.items():
        require((r['answer'], r['owner_under_rules'], r['rule'], r['strength']) ==
                ('yes', 'action-wire', 'R1', 'probable'), 'review decision')
        if a in OPTION:
            require(r['owner_on_main'] == 'foundation/vendored-crates', 'optional')
        else:
            require(r['owner_on_main'] == 'exchange' and decisions[a]['decision'] == 'other:action-wire',
                    'exchange review')
    return rows


def original(a, w):
    while 'prior_candidate' in w:
        if a in OPTION and 'relocations' in w:
            break
        w = w['prior_candidate']
        if 'pointer' in w:
            data = json.loads((ROOT/w['path']).read_bytes())
            for key in w['pointer']:
                data = data[key]
            w = data
    return w


def rebuild(root, windows):
    group = {a: dict(end=a+437, source_body_sha256=original(a, windows[a])['source']['body_sha256'])
             for a in OPTION}
    # Use the existing object extractor on the two trading-state symbols.
    V['capture'].__globals__.update(HERE=HERE, originals=lambda: [('trading-state', group)])
    return F['encoded'](V['capture'](Path(root), 'deserialize_struct'))


def check_option(node, image, doc, a, code, fields, ops, previous):
    rec = doc['objects'][hex(a)]
    require(bytes.fromhex(rec['code']) == code and
            [f[:3] for f in rec['fields']] == [[f['offset'], f.get('kind', f.get('type')), f['addend']]
                                              for f in fields], 'compiler fields')
    require(rec['frame']['start'] == a and records.verdict(node, rec['frame']) == 'equal', 'compiler frame')
    require(ops[272] == ('call', OPTION[a]) and code[261:265] == struct.pack('<I', 12)
            and code[267:271] == struct.pack('<I', 4), 'name and field counts')
    data = rec['fields']
    _, placed = P['place'](P['N'].Node(image), a, code, data, {})
    for (off, kind, add, d), op in zip(data, placed, strict=True):
        dest = ops[off][1]
        require(op['destination'] == dest and add == -4, 'operand')
        if d[0] != 'call':
            require(op['content'] == P['N'].EQUAL, 'referenced data')
            if off == 244:
                require(d == ['bytes', b'RawRateCurve'.hex()], 'type')
            if off == 251:
                require(d[2] == [[16*i, ['bytes', s.hex()]] for i, s in enumerate(KEYS)], 'key order')
            continue
        name, k = rec['refs'][str(off)]
        if kind == 9:
            dest = image.got[dest]
        helper = doc['helpers'][k]
        require(sha256(F['encoded'](helper)).hexdigest() == k, 'helper')
        status, _ = C['compare'](node.unwind, dest, helper)
        expected = 'extent' if off == 397 or (off == 272 and a == 0x4519bc0) else 'match'
        require(status == expected and {272: 'deserialize_struct', 397: 'error', 433: 'panic_const_add_overflow'}[off]
                in name, 'helper status')
        print('call', hex(a), off, hex(dest), len(helper['code'])//2, node.ends[dest]-dest, status)
    wrong = deepcopy(data)
    d, = [desc for i, _, _, desc in wrong if i == 251]
    d[2][0][1], d[2][1][1] = d[2][1][1], d[2][0][1]
    try:
        P['place'](P['N'].Node(image), a, code, wrong, {})
    except SystemExit as exc:
        require(f'{a:#x}+251: differs' in str(exc), 'key control')
    else:
        raise ValueError('accepted key exchange')
    if a == 0x22a8690:
        stale = close.source(previous['prior_candidate'])
        require([(i, u, v) for i, (u, v) in enumerate(zip(stale, code, strict=True)) if u != v]
                == [(261, 4, 12), (267, 2, 4)], 'superseded reader')
        print('old candidate rejected at +261 and +267')


def role(node, a, ops):
    size = node.ends[a]-a
    refs = [v for k, v in ops.values() if k == 'lea']
    if a in OPTION:
        return 'optional JSON reader'
    if a in FORMATS:
        addr, = refs
        require(node.body(addr, addr+19) == b'struct RawRateCurve', 'expecting')
        return 'expecting formatter'
    if a in SEQUENCES.values():
        parent, = [p for p, t in SEQUENCES.items() if t == a]
        require(size == 1100 and node.operands(parent, node.ends[parent])[0xdef] == ('call', a), 'sequence')
        print('sequence', hex(parent), hex(a))
        return 'MessagePack sequence visitor'
    names = [s for v in refs for s in KEYS if node.body(v, v+len(s)) == s]
    require(set(names) == set(KEYS), 'complete keys')
    if size in (334, 335):
        require(tuple(names) == KEYS, 'writer order')
        return 'four-field serializer'
    if a in SEQUENCES:
        require(size == 8741, 'MessagePack')
        return 'MessagePack reader'
    fmt, = {node.dynamic[v+24][1] for v in refs if v+24 in node.dynamic and node.dynamic[v+24][1] in FORMATS}
    print('formatter', hex(a), hex(fmt))
    if a in OPTION.values():
        return 'JSON visitor'
    require(size in (5574, 7117), 'buffered')
    return 'buffered reader'


def cross_check_writers(node, windows):
    # Six previously counted writers. Three compute max_rate from min_rate.
    for a in (0x23cc770, 0x23cca40, 0x44943f0, 0x4494570, 0x537e250, 0x537e520):
        w = windows[a]
        body = node.body(a, node.ends[a])
        require(w['component'] == 'action-wire' and close.source(w) == body, 'existing writer')
        ops = node.operands(a, node.ends[a])
        if len(body) == 382:
            keys = tuple(s for k, t in ops.values() if k == 'lea' for s in KEYS
                         if node.body(t, t+len(s)) == s)
        else:
            instructions = {i.address-a: i for i in node.md.disasm(body, a)}
            def literal(off, op, dst):
                ins = instructions[off]
                require(ins.mnemonic == op and ins.op_str.startswith(dst+', '), 'writer literal')
                return int(ins.op_str.split(', ')[-1], 0)

            low = literal(0x68, 'movabs', 'rcx')
            high = literal(0xd5, 'movabs', 'rcx') + literal(0xdf, 'add', 'rcx')
            kink = literal(0x13f, 'movabs', 'rax')
            last = literal(0x14d, 'mov', 'byte ptr [rcx + rsi + 8]')
            ptr = ops[378][1]
            keys = (struct.pack('<Q', low), struct.pack('<Q', high),
                    struct.pack('<QB', kink, last), node.body(ptr, ptr+16))
        require(keys == KEYS, 'writer key order')
        print('existing writer', hex(a), len(body), 'ordered keys')


def check(node, image, windows, doc):
    require(doc['target_sha256'] == uc.SHA256 and set(doc['objects']) == set(map(hex, OPTION)), 'target')
    rows, output, total = scope(), {}, Counter()
    print(uc.SHA256)
    cross_check_writers(node, windows)
    for a, review in sorted(rows.items()):
        w = windows[a]
        require(w['target'] == 'node115' and node.ends[a] == w['end'] == a+int(review['bytes']), 'extent')
        target = node.body(a, w['end'])
        require(sha256(target).hexdigest() == w['target_body_sha256']
                and w['target_body_sha256'][:12] == review['body'], 'target digest')
        prev = original(a, w)
        code, fields = close.source(prev), close.records(prev)
        require(sha256(code).hexdigest() == prev['source']['body_sha256'], 'compiler digest')
        ops = node.operands(a, w['end'])
        require(sorted(ops) == sorted(f['offset'] for f in fields)
                and not close.check_fields(node, a, fields, ops), 'coverage')
        placed = bytearray(code)
        interior = []
        for f in fields:
            i, add = f['offset'], f['addend']
            kind, dest = ops[i]
            require(add in (-4, 56) and code[i:i+4] == bytes(4), 'compiler placeholder')
            if add == 56:
                require(kind == 'lea' and ('lea', dest-60) in ops.values(), 'second table')
                interior.append(dest)
            placed[i:i+4] = struct.pack('<i', dest-4-a-i)
        require(placed == target, 'placement')
        if a in OPTION:
            check_option(node, image, doc, a, code, fields, ops, prev)
            output[a] = placed
        else:
            require(placed == close.source(w), 'registered placement')
        for i in ops:
            placed[i] ^= 1
            require(placed != target, 'field control')
            placed[i] ^= 1
        label = role(node, a, ops)
        if label == 'buffered reader':
            require(len(interior) == 3 and len(set(interior)) == 1, 'shared table')
            starts = {i.address for i in node.md.disasm(target, a)}
            for t, count in [(interior[0]-60, 15), (interior[0], 5)]:
                jumps = struct.unpack(f'<{count}i', node.body(t, t+count*4))
                require(all(t+off in starts for off in jumps), 'jump targets')
                total['slots'] += count
        else:
            require(not interior, 'unexpected table')
        print(hex(a), 'RawRateCurve', label, len(code), len(fields), 'equal')
        total.update(size=len(code), fields=len(fields), fixed=len(code)-4*len(fields),
                     raw=sum(u == v for u, v in zip(code, target, strict=True)))
    states = close.unwind_states(node)
    require(all(states[a] == 'equal' for a in rows), 'unwind')
    print(len(rows), 'equal frames', dict(total))
    return b''.join(output[a] for a in OPTION)


def main():
    check_manifest()
    node, windows, image = close.Node(), close.registry(), P['E'].Image()
    archive, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    write = sys.argv[1:2] == ['--write']
    if write:
        raw = rebuild(sys.argv[2], windows)
    else:
        raw = lzma.decompress(archive.read_bytes())
    for root in sys.argv[3 if write else 1:]:
        require(rebuild(root, windows) == raw, 'compiler replay')
    output = check(node, image, windows, json.loads(raw))
    if write:
        archive.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    require(output == bodies.read_bytes(), 'option bodies')


if __name__ == '__main__':
    main()
