"""RE-010 #3912. Trace and place #115 voting and deployment enum selectors."""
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
V = runpy.run_path(str(BASE/'RE-010-i3912-validator-signer-parents-115/verify.py'))
C, F, P, records, require, uc, READERS = (V[k] for k in ('C', 'F', 'P', 'records', 'require', 'uc', 'READERS'))
AUCTION, PRIORITY = 'GasAuctionChange', 'GossipPriorityGasAuctionChange'
BOTH = AUCTION+' and '+PRIORITY
EITHER = AUCTION+' or '+PRIORITY
KEYS = {
    'Hip3StarOperation': ('proxy', 'setOracle'),
    'GasAuctionName': ('H', 'R', 'S'),
    'SetGossipPriority': ('G', 'P'),
    'SignatureTrackerName': ('d', 'v', 'l', 'a'),
    'ValidatorL1VoteAction': ('D', 'Q', 'C', 'P', 'G', 'O', 'E'),
    'SetUsdcEvmContract': ('l', 'L', 'i', 'd', 'b', 'o'),
    AUCTION: ('D', 'E'), PRIORITY: ('D', 'E'), BOTH: ('D', 'E'),
}

# Selector -> (reader start, call opcode offset). Two shared JSON bodies
# have a second direct caller, checked separately below.
CALLERS = {
    0x1deb540: (0x28e03e0, 0xe8),
    0x1dec130: (0x28db340, 0x107),
    0x1dec470: (0x28e65e0, 0xda),
    0x1deec00: (0x28dca60, 0xda),
    0x1deeda0: (0x28d9ba0, 0xde),
    0x1def620: (0x2944ea0, 0xef),
    0x1e1f460: (0x28dca60, 0x7f),
    0x1e1f5a0: (0x2944ea0, 0x86),
    0x1e1f800: (0x28d9ba0, 0x78),
    0x1e20370: (0x28db340, 0x9c),
    0x1e21e90: (0x28e03e0, 0x7b),
    0x1e22630: (0x28e65e0, 0x7f),
    0x1e239e0: (0x28f9ab0, 0x8e),
    0x1f9df20: (0x2885bf0, 0x15),
    0x1f9edc0: (0x28772a0, 0x18),
    0x1f9f490: (0x2870190, 0x18),
    0x1f9f7a0: (0x2888e30, 0x17),
    0x1fa0ef0: (0x20040b0, 0x1c0),
    0x1fa1830: (0x1ff38c0, 0x1c1),
    0x1fa3280: (0x2876d10, 0x18),
    0x1fa5b00: (0x286ddd0, 0x15),
    0x1fa7680: (0x28890e0, 0x17),
    0x1faa6c0: (0x2878430, 0x12),
    0x1faaec0: (0x28785d0, 0x15),
    0x1fac230: (0x28859b0, 0x18),
    0x1fad450: (0x2870030, 0x15),
    0x1fae490: (0x2876bf0, 0x15),
    0x1faedc0: (0x286dc80, 0x12),
    0x3941ff0: (0x468b8e0, 0x15),
    0x3945780: (0x468d390, 0x12),
    0x3946ac0: (0x4684850, 0x15),
    0x3947a40: (0x4693ce0, 0x17),
    0x39483b0: (0x46943a0, 0x17),
    0x39486c0: (0x4683e70, 0x12),
    0x39497b0: (0x468b770, 0x18),
    0x394abd0: (0x4692da0, 0x18),
    0x394b1b0: (0x4683c80, 0x15),
    0x394baf0: (0x46849b0, 0x18),
    0x394d360: (0x4692ca0, 0x15),
    0x394e270: (0x397dba0, 0x1c1),
    0x3950790: (0x468bfe0, 0x18),
    0x3951510: (0x397c6e0, 0x1c0),
    0x3951810: (0x468d530, 0x15),
    0x3f7b760: (0x46b84b0, 0xda),
    0x3f7cd50: (0x46b2f80, 0xe8),
    0x3f7d710: (0x4730180, 0xef),
    0x3f7e440: (0x46ad600, 0x104),
    0x3f7e5f0: (0x46ac5f0, 0xde),
    0x3f7f4e0: (0x46aefe0, 0xda),
    0x3fb6aa0: (0x46b2f80, 0x7b),
    0x3fb7980: (0x46ac5f0, 0x78),
    0x3fb7c20: (0x46b84b0, 0x7f),
    0x3fb7d60: (0x46c6460, 0x8e),
    0x3fb9c00: (0x4730180, 0x86),
    0x3fba360: (0x46aefe0, 0x7f),
    0x3fbaa30: (0x46ad600, 0x99),
    0x567e280: (0x534f5c0, 0x18),
    0x567f500: (0x50b9210, 0x17),
    0x56809a0: (0x534e720, 0x15),
    0x5681060: (0x5355940, 0x15),
    0x56826e0: (0x535a5f0, 0x18),
    0x5684280: (0x5353f10, 0x18),
    0x5684e00: (0x56a2560, 0x1c1),
}
with (BASE/'RE-001-node115-ownership-rules/answers-round-3.tsv').open() as file:
    OWNERS = {int(r['address'], 16): r for r in csv.DictReader(file, delimiter='\t')
              if int(r['address'], 16) in CALLERS}
require(OWNERS.keys() == CALLERS.keys() and len(OWNERS) == 63, 'scope')
PRIORITY_PATHS = {
    # Gossip reader, call offset, buffered enum reader, visitor call offset.
    0x2885bf0: (0x2876bf0, 0x7a, 0x1ffa830, 0x1bb),
    0x28859b0: (0x2876d10, 0x7c, 0x1fff4f0, 0x1bc),
    0x4692ca0: (0x468b8e0, 0x7a, 0x3983850, 0x1bb),
    0x4692da0: (0x468b770, 0x7c, 0x3975090, 0x1bc),
    0x535a5f0: (0x5353f10, 0x7c, 0x569fe30, 0x1bc),
}
JSON = {0x1deb540: (0x28f9ab0, 0x28e03e0, 0x28d9ba0), 0x3f7cd50: (0x46c6460, 0x46b2f80, 0x46ac5f0)}


def identify(node):
    def call(a, off, target):
        require(node.body(a+off, a+off+1) == b'\xe8' and
                node.operands(a, node.ends[a])[off+1] == ('call', target), 'call at '+hex(a+off))

    def text(a, name):
        hits = [v for op, v in node.operands(a, node.ends[a]).values() if op == 'lea'
                and node.body(v, v+len(name)) == name.encode()]
        require(len(hits) == 1, name+' at '+hex(a))
        print(name, hex(a), hex(hits[0]))

    labels = {}
    for a, (parent, off) in CALLERS.items():
        call(parent, off, a)
        label = OWNERS[a]['type']
        if label in (AUCTION, PRIORITY, BOTH, EITHER):
            if a in JSON:
                direct, gossip, outer = JSON[a]
                call(direct, 0xfb, a)
                call(gossip, 0xe8, a)
                call(outer, 0x12e, gossip)
                text(direct, 'GasAuctionChangeParams')
                label = BOTH
            elif parent in PRIORITY_PATHS:
                outer, i, read, j = PRIORITY_PATHS[parent]
                call(outer, i, read)
                call(read, j, parent)
                text(outer, PRIORITY)
                label = PRIORITY
            elif parent in {row[1] for row in JSON.values()}:
                shared, = (k for k, row in JSON.items() if row[1] == parent)
                call(parent, 0xe8, shared)
                label = PRIORITY
            else:
                text(parent, 'GasAuctionChangeParams')
                label = AUCTION
            require(OWNERS[a]['type'] in (label, EITHER), 'auction type')
        labels[a] = label
    require(Counter(labels[a] for a, r in OWNERS.items() if r['type'] == EITHER)
            == {AUCTION: 3, PRIORITY: 3}, 'buffered ambiguity')
    return labels


def originals():
    for build, group in V['originals']():
        if build == 'buffered':
            yield build, group
        else:
            for family in ('w2_e0', 'w2_e1', 'w2_e2'):
                yield family, {a: r for a, r in group.items() if r['harness'] == family}


# Limit the two-reader census extractor to these candidates in its own namespace.
V['capture'].__globals__.update(HERE=HERE, SCOPE=OWNERS, originals=originals)


def check(node, image, doc, reader, labels):
    nd = P['N'].Node(image)
    require(doc['target_sha256'] == uc.SHA256, 'target')
    for k, helper in doc['helpers'].items():
        require(sha256(F['encoded'](helper)).hexdigest() == k, 'helper digest')
    old = {a: r for build, group in originals() for a, r in group.items()
           if build != 'buffered' or reader == READERS[0]}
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
        require(owner['owner_on_main'] == 'foundation/vendored-crates'
                and owner['owner_under_rules'] == 'action-wire' and owner['rule'] == 'R1'
                and owner['strength'] in ('strong', 'probable') and owner['answer'] == 'yes'
                and owner['body'] == rec['target_body_sha256'][:12], 'review')
        parent, off = CALLERS[a]
        require(row['frame']['start'] == a and records.verdict(node, row['frame']) == 'equal', 'frame')
        _, placed = P['place'](nd, a, code, fields, {})
        slots, hoisted = F['compare_tables'](code, fields, placed)
        buffered = len(code) > 500
        expected = {763: 99, 783: 59, 886: 44, 735: 67, 879: 67, 422: 36, 328: 36, 320: 22}
        if labels[a] == 'SignatureTrackerName':
            expected[414] = 22
        require(not hoisted and slots == expected.get(len(code), 15 if buffered else 0), 'jump tables')
        table, keys = rec['table_va'], KEYS[labels[a]]
        require(tuple(rec['strings']) == keys and owner['shows'] == f'array:{table:#x}='+','.join(keys), 'keys')
        ops = node.operands(a, node.ends[a])
        require(sorted(ops) == [f[0] for f in fields], 'operands')
        records.close.check_fields(node, a, rec['relocations'], ops)
        refs, children, outcome = [], [], Counter()
        for (at, k, add, d), op in zip(fields, placed, strict=True):
            dst = ops[at][1]
            require(op['destination'] == dst and code[at:at+4] == bytes(4), 'operand')
            if d[0] == 'table':
                require(k == 2 and (add+4) % 4 == 0 and add+4 >= 0
                        and add+4 + len(d[1])*4 == slots*4, 'table offset')
                total['interior_tables'] += int(add != -4)
            elif add != -4:
                require(k == 2 and d[0] == 'bytes' and any(
                    add+4 == len(key)-len(bytes.fromhex(d[1])) and key[add+4:].encode().hex() == d[1]
                    and image.read(dst-add-4, len(key)) == key.encode() for key in keys), 'suffix')
                total['suffixes'] += 1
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
                    if 'visit_bytes' in name:
                        require(status == 'match', 'byte selector')
                        children.append(dest)
                    if 'parse_str' in name:
                        require(reader in name and dest == 0x5c56b60, 'scanner')
                    require(status == 'match' or (status == 'extent' and
                            any(s in name for s in ('parse_str', 'peek_error'))), 'helper')
                    outcome[status] += 1
                continue
            require(op['content'] == P['N'].EQUAL and d[0] in ('table', 'obj', 'bytes'), 'data')
            if dst == table:
                require(d[0] == 'obj' and len(bytes.fromhex(d[1])) == 16*len(keys) and
                        d[2] == [[16*i, ["bytes", key.encode().hex()]] for i, key in enumerate(keys)], 'names')
                refs.append(at)
            if d[0] == 'obj':
                for delta, sub in d[2]:
                    ptr = image.relative(dst+delta)
                    require(ptr and sub[0] in ('fn', 'bytes'), 'reference')
                    if sub[0] == 'fn':
                        require(C['compare'](node.unwind, ptr, sub[5]) == ('match', []), 'method')
                        total['methods'] += 1
        inline = len(code) in (974, 1079)
        require(len(refs) == (4 if inline else 2 if buffered else 1), 'name count')
        if buffered and not inline:
            require(len(children) == 2 and children[0] == children[1], 'byte calls')
            print('visit_bytes', hex(a), hex(children[0]))
        else:
            require(not children, 'unexpected byte calls')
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
        body = V['R']['J']['fill'](a, code, reloc)
        require(body == target, 'placement')
        for j, (i, add, base) in enumerate(reloc):
            changed = reloc.copy()
            changed[j] = i, add+1, base
            require(V['R']['J']['fill'](a, code, changed) != body, 'addend')
        output[a] = body
        print(hex(a), labels[a], hex(parent), len(code), len(fields), 'exact unwind', dict(outcome))
        total.update(size=len(code), fixed=len(code)-4*len(fields), fields=len(fields), slots=slots,
                     raw=sum(i == j for i, j in zip(code, body, strict=True)))
        calls.update(outcome)
    print('totals', dict(total), 'function operands', dict(calls), 'swaps', len(old))
    return output


def main():
    check_manifest()
    node, image = records.close.Node(), P['E'].Image()
    print(uc.SHA256)
    labels = identify(node)
    objects, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    write = sys.argv[1:2] == ['--write']
    if write:
        raw = F['encoded'](V['capture_both'](Path(sys.argv[2])))
    else:
        raw = lzma.decompress(objects.read_bytes())
        for root in sys.argv[1:]:
            require(F['encoded'](V['capture_both'](Path(root))) == raw, 'compiler records')
    a, b = (check(node, image, doc, reader, labels) for doc, reader in zip(json.loads(raw), READERS, strict=True))
    require(a.keys() == labels.keys() and len(b) == 26 and all(a[k] == v for k, v in b.items()), 'two readers')
    output = b''.join(a[k] for k in sorted(a))
    if write:
        objects.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    require(bodies.read_bytes() == output, 'placed bodies')


if __name__ == '__main__':
    main()
