"""RE-010 #3912. Five nested action enums in the #115 Serde census."""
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
NAMES = {
    'UnvalidatedTemplateRole': ('standaloneOutcome', 'question', 'questionOutcome'),
    'FinalizeEvmContractInput': ('create', 'firstStorageSlot', 'customStorageSlot'),
    'retracement enum of TrailingStopOrderAction': ('pct', 'px'),
    'address encoding enum of SendToEvmWithDataAction': ('hex', 'base58'),
    'SetUsdcRouting': ('b', 'c'),
}
with (BASE/'RE-001-node115-ownership-rules/answers-round-3.tsv').open() as file:
    OWNERS = {int(r['address'], 16): r for r in csv.DictReader(file, delimiter='\t')
              if r['type'] in NAMES and r['owner_on_main'] == 'foundation/vendored-crates'
              and r['answer'] == 'yes'}
SCOPE = {a: r['type'] for a, r in OWNERS.items()}
# Caller start and opcode offset in the corresponding action reader.
CALLERS = {
    0x1dec610: (0x29076f0, 0x102),
    0x1e1fba0: (0x29076f0, 0x99),
    0x1f9f0c0: (0x288c000, 0x15),
    0x1fa1ea0: (0x2885df0, 0x15),
    0x1fa2890: (0x286dfc0, 0x15),
    0x1fa2c60: (0x286e0c0, 0x18),
    0x1fa4330: (0x23c5e80, 0x12),
    0x1fa6fc0: (0x2885ff0, 0x12),
    0x1fa90e0: (0x23c5f80, 0x15),
    0x1face60: (0x2885410, 0x15),
    0x1fad9e0: (0x288be50, 0x15),
    0x1faf200: (0x28852a0, 0x18),
    0x3940880: (0x4692fe0, 0x12),
    0x3941420: (0x44582c0, 0x18),
    0x39426c0: (0x46843c0, 0x15),
    0x3944650: (0x4458170, 0x15),
    0x3944c40: (0x445c910, 0x12),
    0x39480a0: (0x4684190, 0x18),
    0x3948ec0: (0x4696170, 0x15),
    0x394f5c0: (0x445ca10, 0x15),
    0x394fca0: (0x4693110, 0x15),
    0x3950340: (0x4695fc0, 0x15),
    0x3f7c4f0: (0x44be270, 0x102),
    0x3fb8db0: (0x44be270, 0x99),
    0x5680460: (0x58d95c0, 0x15),
    0x56838d0: (0x534ebf0, 0x18),
    0x5685190: (0x5176060, 0x15),
    0x5685e90: (0x50b7d80, 0x18),
    0x5686750: (0x50b9d30, 0x15),
}
require(len(SCOPE) == 29 and SCOPE.keys() == CALLERS.keys(), 'review scope')


def array(keys):
    return [[16*i, ['bytes', key.encode().hex()]] for i, key in enumerate(keys)]


# Reuse the earlier census object extractor in a private runpy namespace.
# Only w2_e1 supplies the JSON cases here.
def originals():
    for build, group in V['originals']():
        if build == 'json':
            require(all(r['harness'] == 'w2_e1' for r in group.values()), 'JSON harness')
            build = 'template'
        yield build, group


class ByNames(P['Built']):
    """Filter equal instruction streams by the complete ordered table in the compiler object."""

    def __init__(self, files):
        super().__init__(files)
        wanted = {(r['bytes'], NAMES[SCOPE[a]]) for _, group in originals() for a, r in group.items()}
        require(len(wanted) == len(dict(wanted)), 'ambiguous sizes')
        for size, keys in wanted:
            def carries(obj, sym):
                for _, _, _, d in self.function(obj, sym)[1]:
                    if d[0] == 'obj' and [[i, list(sub)] for i, sub in d[2]] == array(keys):
                        return True
                return False
            self.size[size] = [(obj, sym) for obj, sym in self.size[size] if carries(obj, sym)]


V['capture'].__globals__.update(HERE=HERE, SCOPE=SCOPE, originals=originals, P=dict(P, Built=ByNames))


def check(node, image, doc, reader):
    nd = P['N'].Node(image)
    require(doc['target_sha256'] == uc.SHA256, 'target')
    for k, helper in doc['helpers'].items():
        require(sha256(F['encoded'](helper)).hexdigest() == k, 'helper digest')
    old = {a: r for build, group in originals() for a, r in group.items()
           if build == 'template' or reader == READERS[0]}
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
                and owner['strength'] == 'probable' and owner['body'] == rec['target_body_sha256'][:12], 'review')
        parent, off = CALLERS[a]
        require(node.body(parent+off, parent+off+1) == b'\xe8' and
                node.operands(parent, node.ends[parent])[off+1] == ('call', a), 'caller')
        require(row['frame']['start'] == a and records.verdict(node, row['frame']) == 'equal', 'frame')
        _, placed = P['place'](nd, a, code, fields, {})
        slots, hoisted = F['compare_tables'](code, fields, placed)
        buffered = len(code) > 500
        require(not hoisted and slots == (15 if buffered else 0), 'jump tables')
        table, keys = rec['table_va'], NAMES[SCOPE[a]]
        require(tuple(rec['strings']) == keys and owner['shows'] == f'array:{table:#x}='+','.join(keys), 'keys')
        ops = node.operands(a, node.ends[a])
        require(sorted(ops) == [f[0] for f in fields], 'operands')
        records.close.check_fields(node, a, rec['relocations'], ops)
        refs, children, outcome = [], [], Counter()
        for (at, k, add, d), op in zip(fields, placed, strict=True):
            dst = ops[at][1]
            require(op['destination'] == dst and code[at:at+4] == bytes(4), 'operand')
            if add != -4:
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
                        d[2] == array(keys), 'names')
                refs.append(at)
            if d[0] == 'obj':
                for delta, sub in d[2]:
                    ptr = image.relative(dst+delta)
                    require(ptr and sub[0] in ('fn', 'bytes'), 'reference')
                    if sub[0] == 'fn':
                        require(C['compare'](node.unwind, ptr, sub[5]) == ('match', []), 'method')
                        total['methods'] += 1
        inline = len(code) == 974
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
        print(hex(a), SCOPE[a], hex(parent), len(code), len(fields), 'exact unwind', dict(outcome))
        total.update(size=len(code), fixed=len(code)-4*len(fields), fields=len(fields), slots=slots,
                     raw=sum(i == j for i, j in zip(code, body, strict=True)))
        calls.update(outcome)
    print('totals', dict(total), 'function operands', dict(calls), 'swaps', len(old))
    return output


def main():
    check_manifest()
    node, image = records.close.Node(), P['E'].Image()
    print(uc.SHA256)
    objects, bodies = HERE/'objects.json.xz', HERE/'placed.bin'
    write = sys.argv[1:2] == ['--write']
    if write:
        raw = F['encoded'](V['capture_both'](Path(sys.argv[2])))
    else:
        raw = lzma.decompress(objects.read_bytes())
        for root in sys.argv[1:]:
            require(F['encoded'](V['capture_both'](Path(root))) == raw, 'compiler records')
    a, b = (check(node, image, doc, reader) for doc, reader in zip(json.loads(raw), READERS, strict=True))
    require(a.keys() == SCOPE.keys() and len(b) == 4 and all(a[k] == v for k, v in b.items()), 'two readers')
    output = b''.join(a[k] for k in sorted(a))
    if write:
        objects.write_bytes(lzma.compress(raw))
        bodies.write_bytes(output)
    require(bodies.read_bytes() == output, 'placed bodies')


if __name__ == '__main__':
    main()
