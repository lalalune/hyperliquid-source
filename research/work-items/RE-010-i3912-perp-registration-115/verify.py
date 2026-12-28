"""RE-010 #3912. HIP-3 asset registration in node #115."""
from collections import Counter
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
P, F, records, require, uc = (R[k] for k in ('P', 'F', 'records', 'require', 'uc'))
close = records.close
FIRST = 'RegisterAssetRequest'
SECOND = FIRST + '2'
COMMON = ['coin', 'szDecimals', 'oraclePx', 'marginTableId']
KEYS = {FIRST: COMMON + ['onlyIsolated'], SECOND: COMMON + ['marginMode']}
LAST = {0x28dd260: 0x293b620, 0x28dd9a0: 0x293ba20, 0x53a6d70: 0x5432df0, 0x53a76b0: 0x5432f00}


def proposed():
    with (BASE/'RE-001-node115-ownership-rules/effects.tsv').open() as f:
        rows = {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t')
                if FIRST in r['evidence'] and r['change'] == 'move'}
    require(len(rows) == 53 and all((r['owner_under_rules'], r['rule'], r['strength']) ==
                                   ('action-wire', 'R1', 'probable') for r in rows.values()), 'scope')
    return rows


ROWS = proposed()
SCOPE = {a: SECOND if SECOND in r['evidence'] else FIRST for a, r in ROWS.items()
         if r['owner_on_main'] == 'foundation/vendored-crates'}


def jumps(node, code, fields, ops):
    instructions = list(node.md.disasm(code, 0))
    starts = {i.address for i in instructions}
    after = {i.address + i.size: j for j, i in enumerate(instructions)}
    require(len(code) in after, 'short disassembly')
    tables = []
    for pos, kind, add, d in fields:
        if d[0] != 'table':
            continue
        i = after[pos+4]
        lea, load, plus, branch = instructions[i:i+4]
        base, dest = (op.op_str.split(',')[0] for op in (lea, load))
        require(kind == 2 and lea.mnemonic == 'lea' and load.mnemonic == 'movsxd'
                and f'[{base} + ' in load.op_str and '*4' in load.op_str
                and (plus.mnemonic, plus.op_str) == ('add', f'{dest}, {base}'), 'table address')
        if branch.mnemonic == 'movabs':
            require(dest == 'rax' and branch.op_str == 'r12, 0x8000000000000000', 'scheduled constant')
            branch = instructions[i+4]
        require((branch.mnemonic, branch.op_str) == ('jmp', dest), 'table branch')
        tables.append((ops[pos][1], add+4, d[1]))
    tables.sort()
    base, delta, entries = tables[0]
    require(delta == 0, 'first table')
    for (va, delta, suffix), stop in zip(tables, [a for a, _, _ in tables[1:]] + [base+4*len(entries)]):
        require(va-base == delta and delta % 4 == 0 and stop > va
                and [t+delta for t in entries[delta//4:]] == suffix, 'table section')
        require(set(suffix[:(stop-va)//4]) <= starts, 'slot boundary')
    return len(entries)


# Reuse the offline compiler extractor and placement checks with this packet's
# inputs and instruction schedule. This module instance is private to this run.
R['extract'].__globals__.update(HERE=HERE, SCOPE=SCOPE, TYPES={k: (v, []) for k, v in KEYS.items()},
                                FAMILIES=('operations', 'requests'), jumps=jumps)


def rebuild(node, doc):
    require(doc['target_sha256'] == uc.SHA256 and set(doc['objects']) == set(map(hex, SCOPE)), 'objects')
    for digest, helper in doc['helpers'].items():
        require(sha256(F['encoded'](helper)).hexdigest() == digest, 'helper')
    nd = P['N'].Node(P['E'].Image())
    output, total, calls = bytearray(), Counter(), Counter()
    for a, (family, old) in sorted(R['inputs']().items()):
        require(ROWS[a]['body'] == old['target_body_sha256'][:12], 'reviewed digest')
        result, stats, functions = R['check_reader'](node, nd, a, doc['objects'][hex(a)], old, doc['helpers'])
        output.extend(result)
        total.update(stats)
        calls.update(functions)
        print(hex(a), family, old['build'], SCOPE[a], stats['size'], stats['fields'], 'unwind equal', dict(functions))
    print('rebuilt', dict(sorted(total.items())), 'functions', dict(sorted(calls.items())))
    return bytes(output)


def compare_existing(node, w, r):
    a, end = w['start'], w['end']
    require(node.ends[a] == end == a+int(r['bytes']) and w['target'] == 'node115', 'extent')
    native = node.body(a, end)
    require(sha256(native).hexdigest()[:12] == r['body'], 'review digest')
    unlinked = list(close.candidates(w))[-1]
    source = bytearray(close.source(unlinked))
    require(sha256(source).hexdigest() == unlinked['source']['body_sha256'], 'source')
    ops = node.operands(a, end)
    fields = close.records(unlinked)
    require(len(fields) == len(ops) and {f['offset'] for f in fields} == set(ops), 'operand coverage')
    require(not close.check_fields(node, a, fields, ops), 'unexpected TLS')
    for field in fields:
        off = field['offset']
        require(field.get('width', 4) == 4 and field['addend'] == -4, 'relocation')
        source[off:off+4] = (ops[off][1]-a-off-4).to_bytes(4, 'little', signed=True)
    require(source == close.source(w) == native, 'placed')
    for off in ops:
        source[off] ^= 1
        require(source != native, 'corrupt field')
        source[off] ^= 1
    return ops


def identify(node, a, ops):
    size = node.ends[a]-a
    code = node.body(a, node.ends[a])
    addresses = {dst for op, dst in ops.values() if op == 'lea'}
    if size == 25:
        dst, = addresses
        for name in KEYS:
            expected = b'struct '+name.encode()
            if node.body(dst, dst+len(expected)) == expected and code[18:23] == b'\xba'+len(expected).to_bytes(4, 'little'):
                return name, 'visitor expectation'
        raise ValueError('expecting')
    if ROWS[a]['owner_on_main'] == 'dex-registry' and size < 700:
        jump, table = sorted(addresses)
        actual = []
        for pos in range(table, table+80, 16):
            loc = node.dynamic[pos][1]
            n = int.from_bytes(node.body(pos+8, pos+16), 'little')
            actual.append(node.body(loc, loc+n).decode('ascii'))
        name, = [t for t in KEYS if KEYS[t] == actual]
        starts = {ins.address for ins in node.md.disasm(code, a)}
        for delta in range(0, 4*(max(map(len, actual))-min(map(len, actual))+1), 4):
            loc = jump+delta
            require(jump+int.from_bytes(node.body(loc, loc+4), 'little', signed=True) in starts, 'jump table')
        return name, 'field '+('visit_bytes' if size > 500 else 'visit_str')
    if a in LAST:
        callee = LAST[a]
        require(('call', callee) in ops.values(), 'last field call')
        addresses.update(dst for op, dst in node.operands(callee, node.ends[callee]).values() if op == 'lea')
    addresses.update(node.dynamic[dst][1] for dst in tuple(addresses) if dst in node.dynamic)

    def literal(s):
        return any(node.body(dst, dst+len(s)) == s for dst in addresses)

    if size >= 1000:
        require(literal(b'struct RegisterAssetRequest2 with 5 elements'), 'request name')
        if size == 1053:
            return SECOND, 'MessagePack reader'
    inline = []
    if a == 0x28dd3d0:
        # The first three keys are immediate stores. The second is split 8+2.
        inline = [code[117:121], code[223:231]+code[240:242], code[328:336]]
        require(inline == [k.encode() for k in COMMON[:3]], 'inline keys')
    for key in KEYS[SECOND]:
        require(literal(key.encode()) or key.encode() in inline, (hex(a), key))
    if size >= 1000:
        return SECOND, ('MessagePack' if size == 8278 else 'JSON')+' reader'
    return SECOND, 'five-field writer'


def existing(node):
    registry = close.registry()
    total = Counter()
    for a, row in sorted(ROWS.items()):
        if a in SCOPE:
            continue
        ops = compare_existing(node, registry[a], row)
        name, role = identify(node, a, ops)
        print(hex(a), name, role, row['bytes'], len(ops), 'placed')
        total.update(size=int(row['bytes']), fields=len(ops), windows=1)
    print('previously placed', dict(total))


def main():
    check_manifest()
    node = close.Node()
    print(uc.SHA256)
    existing(node)
    unwind = close.unwind_states(node)
    require(all(unwind.get(a) == 'equal' for a in ROWS), 'merged unwind records')
    print(len(ROWS), 'merged unwind comparisons equal')
    objects, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    write = sys.argv[1:2] == ['--write']
    if write:
        raw = F['encoded'](R['extract'](Path(sys.argv[2])))
    else:
        raw = lzma.decompress(objects.read_bytes())
        if len(sys.argv) > 1:
            require(F['encoded'](R['extract'](Path(sys.argv[1]))) == raw, 'compiler record')
    output = rebuild(node, json.loads(raw))
    if write:
        objects.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    require(output == bodies.read_bytes(), 'placed record')


if __name__ == '__main__':
    main()
