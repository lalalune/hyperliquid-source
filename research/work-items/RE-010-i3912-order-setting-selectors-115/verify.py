"""#3912. Resolve 16 selector bodies from the #115 order-setting dispatchers."""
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
V = runpy.run_path(str(BASE/'RE-010-i3912-validator-signer-parents-115/verify.py'))
J = runpy.run_path(str(BASE/'RE-010-i3912-vote-json-dispatch-115/verify.py'))
C, F, P, records, require, uc, READERS = (V[k] for k in ('C', 'F', 'P', 'records', 'require', 'uc', 'READERS'))
T, S = 'TwapSettings', 'TrailingStopSettings'
with (BASE/'RE-001-node115-ownership-rules/answers-round-3.tsv').open() as f:
    OWNERS = {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t')
              if r['type'] in (T, S, T+' or '+S) and r['owner_on_main'] == 'foundation/vendored-crates'}
require(len(OWNERS) == 16, 'review scope')
# Private copy of the two-census probe. Use the same hash and reader checks.
V['capture'].__globals__.update(HERE=HERE, SCOPE=OWNERS)


def paths(node, image):
    J['identify'](node, image)
    links = defaultdict(set)

    def call(a, off):
        kind, dst = node.operands(a, node.ends[a])[off+1]
        require(kind == 'call' and node.body(a+off, a+off+1) == b'\xe8' and dst in node.ends, 'direct edge')
        return dst

    for key, label in [('kkk', T), ('mmm', S)]:
        for src in (J['MODES'], J['R']['MODES']):
            a = src[key][0]
            for off in (0x8a, 0xe9):
                dst = call(a, off)
                links[dst].add(label)
                print(label, hex(a), '+'+hex(off), 'to', hex(dst))

    # Each action table gives the block for kkk or mmm. Follow the
    # conversion, enum reader and visitor down to EnumAccess::variant_seed.
    for parent in (0x2872b10, 0x2874ae0, 0x4684ce0, 0x4689590, 0x5350ba0):
        borrowed = parent in (0x2874ae0, 0x4684ce0)
        kind, table = node.operands(parent, node.ends[parent])[0x54 if borrowed else 0x5f]
        require(kind == 'lea', 'parent table')
        for rank, label, tag in [(104, T, 124), (106, S, 126)]:
            entry = table + 4*rank
            delta, = struct.unpack('<i', node.body(entry, entry+4))
            off = table+delta-parent
            if borrowed:
                require(off == (0x1d19 if label == T else 0x250), 'borrowed slot')
                tag_at = 0x20cf if label == T else 0x291
                if label == T:
                    addr = parent+0x1d4b
                    branch = next(node.md.disasm(node.body(addr, addr+6), addr))
                    require((branch.mnemonic, int(branch.op_str, 16)) == ('jne', parent+0x20c6), 'success')
            else:
                require(off == (0x1c14 if label == T else 0x22a), 'owned slot')
                tag_at = off+0x3a
            pos = parent+tag_at
            require(node.body(pos, pos+5) == bytes([0xb9 if borrowed else 0xb8])+struct.pack('<I', tag), 'tag')
            convert = call(parent, off+(0x24 if borrowed else 0x22))
            read = call(convert, 0x10)
            visit = call(read, 0x1bb if borrowed else 0x1bc)
            dst = call(visit, 0x12 if borrowed else 0x18)
            links[dst].add(label)
            print(rank, label, tag, *map(hex, (parent, convert, read, visit, dst)))
    require(links.keys() == OWNERS.keys(), 'caller paths')
    names = {a: ' or '.join(t for t in (T, S) if t in labels) for a, labels in links.items()}
    require({a for a in links if len(links[a]) == 2} == {0x1defb40, 0x3f7b020}, 'shared JSON selectors')
    return names


def check(node, image, doc, reader, names):
    nd = P['N'].Node(image)
    require(doc['target_sha256'] == uc.SHA256, 'target')
    for k, helper in doc['helpers'].items():
        require(sha256(F['encoded'](helper)).hexdigest() == k, 'callee digest')
    old = {a: rec for build, group in V['originals']() for a, rec in group.items()
           if build == 'json' or reader == READERS[0]}
    require(set(doc['objects']) == set(map(hex, old)), 'object scope')
    total, calls, output = Counter(), Counter(), {}
    print(reader)
    for a, rec in sorted(old.items()):
        owner, row = OWNERS[a], doc['objects'][hex(a)]
        fields, code = row['fields'], bytes.fromhex(row['code'])
        target = node.body(a, node.ends[a])
        require(sha256(code).hexdigest() == rec['source_body_sha256']
                and sha256(target).hexdigest() == rec['target_body_sha256']
                and [f[:3] for f in fields] == [[f['offset'], f['kind'], f['addend']]
                                               for f in rec['relocations']], 'census')
        require(owner['owner_under_rules'] == 'action-wire' and owner['rule'] == 'R1'
                and owner['answer'] == 'yes' and owner['strength'] == 'probable'
                and owner['body'] == rec['target_body_sha256'][:12] and names[a] in owner['type'], 'review')
        require(row['frame']['start'] == a and records.verdict(node, row['frame']) == 'equal', 'frame')
        _, placed = P['place'](nd, a, code, fields, {})
        slots, hoisted = F['compare_tables'](code, fields, placed)
        buffered = len(code) in (735, 879)
        require(not hoisted and slots == (55 if buffered else 16), 'jump tables')
        table = rec['table_va']
        require(owner['shows'] == f'array:{table:#x}=e,n,t,m', 'reviewed table')
        ops = node.operands(a, node.ends[a])
        require(sorted(ops) == [f[0] for f in fields], 'operands')
        records.close.check_fields(node, a, rec['relocations'], ops)
        refs, outcome = [], Counter()
        for (at, k, add, d), op in zip(fields, placed, strict=True):
            dst = ops[at][1]
            require(op['destination'] == dst and code[at:at+4] == bytes(4)
                    and (add == -4 or d[0] == 'table'), 'operand')
            if d[0] == 'call':
                require(op['content'].startswith('filled:'), 'function')
                name, key = row['refs'][str(at)]
                if key is None:
                    require((name, dst) in (('_rjem_sdallocx', 0x64df4a0), ('_Unwind_Resume', 0x63f0a50)), 'external')
                    outcome[name] += 1
                else:
                    dest = image.got[dst] if k == 9 else dst
                    require(dest in node.ends, 'callee')
                    status, _ = C['compare'](node.unwind, dest, doc['helpers'][key])
                    if 'parse_str' in name:
                        require(reader in name and dest == 0x5c56b60, 'scanner')
                    require(status == 'match' or (status == 'extent' and
                            any(s in name for s in ('parse_str', 'peek_error'))), 'helper')
                    outcome[status] += 1
                continue
            require(op['content'] == P['N'].EQUAL and d[0] in ('table', 'obj', 'bytes'), 'data')
            if dst == table:
                require(d[0] == 'obj' and len(bytes.fromhex(d[1])) == 64 and
                        d[2] == [[16*i, ['bytes', bytes([v]).hex()]] for i, v in enumerate(b'entm')], 'names')
                refs.append(at)
            if d[0] == 'obj':
                for delta, sub in d[2]:
                    ptr = image.relative(dst+delta)
                    require(ptr and sub[0] in ('fn', 'bytes'), 'reference')
                    if sub[0] == 'fn':
                        require(C['compare'](node.unwind, ptr, sub[5]) == ('match', []), 'method')
                        total['methods'] += 1
        require(len(refs) == (2 if buffered else 1), 'name count')
        wrong = deepcopy(fields)
        obj, = (d for at, _, _, d in wrong if at == refs[0])
        obj[2][0][1], obj[2][1][1] = obj[2][1][1], obj[2][0][1]
        try:
            P['place'](nd, a, code, wrong, {})
        except SystemExit as exc:
            require(f'{a:#x}+{refs[0]}: differs' in str(exc), 'swap failure')
        else:
            raise ValueError('accepted swapped names')
        reloc = [(i, add, ops[i][1]-4-add) for i, _, add, _ in fields]
        body = J['fill'](a, code, reloc)
        require(body == target, 'placement')
        for j, (i, add, base) in enumerate(reloc):
            changed = reloc.copy()
            changed[j] = i, add+1, base
            require(J['fill'](a, code, changed) != body, 'addend')
        output[a] = body
        print(hex(a), names[a], len(code), len(fields), 'exact unwind', dict(outcome))
        total.update(size=len(code), fixed=len(code)-4*len(fields), fields=len(fields), slots=slots,
                     raw=sum(i == j for i, j in zip(code, body, strict=True)))
        calls.update(outcome)
    print('totals', dict(total), 'function operands', dict(calls), 'swaps', len(old))
    return output


def main():
    check_manifest()
    node, image = records.close.Node(), P['E'].Image()
    print(uc.SHA256)
    names = paths(node, image)
    objects, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    write = sys.argv[1:2] == ['--write']
    if write:
        raw = F['encoded'](V['capture_both'](Path(sys.argv[2])))
    else:
        raw = lzma.decompress(objects.read_bytes())
        for root in sys.argv[1:]:
            require(F['encoded'](V['capture_both'](Path(root))) == raw, 'compiler records')
    a, b = (check(node, image, doc, reader, names) for doc, reader in zip(json.loads(raw), READERS, strict=True))
    require(a.keys() == names.keys() and len(b) == 6 and all(a[k] == v for k, v in b.items()), 'two readers')
    output = b''.join(a[k] for k in sorted(a))
    if write:
        objects.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    require(bodies.read_bytes() == output, 'placed bodies')


if __name__ == '__main__':
    main()
