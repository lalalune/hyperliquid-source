"""RE-005 #3912. Rebuild the StrRead visitor and independently locate its references."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('replay requires assertions')
P = Path(__file__).resolve().parent
drop = runpy.run_path(str(P / 'check.py'))
R, I, U, F, DIS, shared = (drop[k] for k in ('R', 'I', 'U', 'F', 'DIS', 'shared'))
A, FIELD = 0x44bd910, 0x445bea0
NAME = 'outcome..OutcomeDeployOperation$GT$11deserialize'
ARMS = [
    (313, 'registerTokensAndStandaloneOutcome'), (1069, 'registerTokensAndQuestion'),
    (779, 'settleOutcome'), (862, 'settleQuestion2'), (558, 'changeOutcomeDescription'),
    (1243, 'registerAndAssociateNamedOutcome'), (1299, 'changeQuestionDescription'),
    (986, 'registerTemplate'), (1385, 'registerTemplateGroup'),
    (655, 'registerStandaloneOutcomeFromTemplate'), (1339, 'registerQuestionFromTemplate'),
    (515, 'registerAndAssociateNamedOutcomeFromTemplate'), (586, 'setSubDeployers'),
]
# Compiler symbol uses -> (disjoint reader entry, reference instruction, operand).
# Neither the operands nor the relocation fields of the measured visitor are read here.
WITNESSES = {
    108: (0x44be270, 0x44be2d9, 1), 436: (0x4730610, 0x4730780, 3),
    450: (0x44be270, 0x44be505, 3), 457: (0x44be270, 0x44be50c, 3),
    468: (0x44be270, 0x44be516, 2), 818: (0x44bef60, 0x44bf095, 3),
    1556: (0x44be270, 0x44be4ae, 1), 1800: (0x44be270, 0x44be550, 3),
    1806: (0x44be270, 0x44be557, 2), 1813: (0x44be270, 0x44be55d, 3),
    1819: (0x44be270, 0x44be564, 2), 1893: (0x44be270, 0x44be5ae, 1),
    1916: (0x44be270, 0x44be5a4, 1), 1922: (0x44be270, 0x44be5b5, 2),
}
ALIAS = {1025: 818, 1622: 818, 1723: 818, 1788: 1556, 1826: 1813, 1832: 1806,
         1841: 1800, 1847: 1806, 1865: 1576, 1908: 1576}


def collect(out):
    directory = out / 'visitor'
    defs = defaultdict(list)
    for path in sorted(directory.glob('*.rcgu.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for name, body, ops in R.read_object(path)[0]:
                defs[name].append((path, name, body, ops))
    path, name, body, _ = drop['single'](defs, NAME)
    (ops,) = [o for n, b, o in R.read_objects(directory) if n == name and b == body]
    data = shared['base']['data_refs'](directory, name, [q['offset'] for q, (k, v) in ops if k == 'data'])
    rows, blob = {}, bytearray()

    def save(key, item, refs=False):
        p, sym, b, fields = item
        row = dict(name=R.short(sym), offset=len(blob), size=len(b), sha256=R.digest(b),
                   frame=drop['frame'](p, sym, b), fields=[q for q, _ in fields])
        if refs:
            row['refs'] = [[k, R.short(v) if k == 'symbol' else v] for q, (k, v) in fields]
        assert key not in rows
        rows[key] = row
        blob.extend(b)

    save('visitor', (path, name, body, ops), True)
    for role in ('stock', 'reference', 'alt'):
        save(role, drop['single'](drop['instances'](out / role, 'vote_json.vote_json.'), NAME))
    save('field', drop['single'](defs, 'OutcomeDeployOperation$GT$..deserialize..__FieldVisitor$u20$as$u20$serde_core..de..Visitor$GT$9visit_str'), True)
    for q, (k, v) in ops:
        off = q['offset']
        if off in ALIAS or off == 1916:
            continue
        if off == 457:
            v = data['457'][1]
            data['457'][1] = R.short(v)
        elif not (k == 'symbol' and (off == 468 or q['kind'] == 4)):
            continue
        options = defs[v]
        if off in (1576, 1893):
            with path.open('rb') as fp:
                symbol, = ELFFile(fp).get_section_by_name('.symtab').get_symbol_by_name(v)
                assert symbol['st_info']['bind'] == 'STB_LOCAL' and symbol['st_shndx'] != 'SHN_UNDEF'
            if off == 1576:
                peer, = [x for x in options if x[0] != path]
                save('peer', peer)
            options = [x for x in options if x[0] == path]
        helper, = options
        save(str(off), helper, off in (132, 246))
    return dict(target_sha256=R.SHA, rows=rows, data=data), bytes(blob)


def raw(row, blob):
    b = blob[row['offset']:][:row['size']]
    assert len(b) == row['size'] and R.digest(b) == row['sha256']
    return b


def possible(row, blob):
    b = raw(row, blob)
    return [x for x, e in I.ends.items() if e-x == len(b)
            and R.compare(b, I.body(x), row['fields'])['relocation_qualified']]


def verify(a, row, blob):
    b = raw(row, blob)
    target, fr = I.body(a), F.get(a)
    assert fr['size'] == len(b) == len(target)
    cfi = [bytes.fromhex(v) if v else None for v in row['frame']]
    assert U.compare(fr, F.read, *cfi) == 0
    m = R.compare(b, target, row['fields'])
    assert m['relocation_qualified']
    assert not R.compare(bytes([b[0]^1])+b[1:], target, row['fields'])['relocation_qualified']
    if row['fields']:
        assert not R.compare(b, target, row['fields'][1:])['relocation_qualified']
    print('match', hex(a), hex(I.ends[a]), 'FDE', hex(fr['fde']), 'LSDA', hex(fr['lsda'] or 0),
          'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'], 'length', len(b),
          R.digest(b), R.digest(target), row['name'])
    return m


def witness(addr, site, offset):
    assert addr != A and addr <= site <= I.ends[addr]-offset-4
    ins, = [x for x in DIS.disasm(I.body(addr), addr) if x.address == site]
    assert (offset, 4) in ((ins.disp_offset, ins.disp_size), (ins.imm_offset, ins.imm_size))
    dst = I.operand(site, offset)
    print('witness', hex(addr), hex(site), ins.bytes.hex(), hex(dst))
    return dst


def table_base(ro, data, table):
    # The object retains adjacent 14-cell tables. The second set of cell
    # offsets is relative to the first base when resolved as one block.
    hits = []
    for i, (v,) in enumerate(struct.iter_unpack('<i', data[:len(data)//4*4])):
        at = ro + 4*i
        if at + v == A + table[0] and all(at+x == A+o for (x,), o in zip(
                struct.iter_unpack('<i', data[4*i:4*i+112]), table, strict=True)):
            hits.append(at)
    base, = hits
    return base


def choose_literal(ro, data, pointers, base, k, values):
    first = bytes.fromhex(values[0] if k == 'strings' else values)
    candidates = []
    at = data.find(first)
    while at >= 0:
        if k == 'bytes':
            candidates.append(ro + at)
        else:
            for x in pointers[ro+at]:
                if all(I.at(x+16*i+8, 8) == struct.pack('<Q', len(s)//2) and
                       I.at(I.pointers.get(x+16*i, 0), len(s)//2).hex() == s for i, s in enumerate(values)):
                    candidates.append(x)
        at = data.find(first, at+1)
    near = sorted(candidates, key=lambda x: abs(x-base))
    assert len(near) > 1 and abs(near[0]-base) < abs(near[1]-base)
    print('literal', hex(near[0]), 'of', len(candidates), 'near', hex(base), first.decode())
    return near[0]


def linked_error(a, name):
    # Independently compiled serde_json witnesses. The local forms stay negative.
    p = P.parent / ('RE-002-node115-json-' + ('error-cleanups-link' if a == 0x44e1540
                                             else 'reader-error-copies-link'))
    report = json.loads((p / 'linked-comparison.json').read_text())
    code = (p / 'linked-code.bin').read_bytes()
    row, = [r for r in report['records'] if r['start'] == a]
    assert report['target_sha256'] == R.SHA and R.digest(code) == report['linked_sha256']
    assert R.short(row['source_symbol']) == name
    linked = code[row['offset']:][:row['length']]
    assert linked == I.body(a) and R.digest(linked) == row['sha256']
    print('independent error helper', hex(a), row['id'], R.digest(linked))


def bind(doc, blob):
    rows = doc['rows']
    root = rows['visitor']
    pairs = {q['offset']: v for q, v in zip(root['fields'], root['refs'], strict=True)}
    assert len(pairs) == 61
    bind = {off: witness(*ref) for off, ref in WITNESSES.items()}
    for off, arm in ARMS:
        hit, = possible(rows[str(off)], blob)
        bind[off] = hit
    for off, site in [(132, 0x4730694), (246, 0x47306f8)]:
        anchor = witness(0x4730610, site, 1)
        hits = possible(rows[str(off)], blob)
        assert len(hits) == 2
        bind[off] = min(hits, key=lambda x: abs(x-anchor))
        print('variant selector', off, list(map(hex, hits)), 'anchor', hex(anchor))
    hits = possible(rows['peer'], blob)
    assert len(hits) == 9 and rows['peer']['name'] == rows['1576']['name']
    bind[1576] = min(hits, key=lambda x: abs(x-A))
    print('cleanup candidates', list(map(hex, hits)), 'nearest', hex(bind[1576]))
    for off, origin in ALIAS.items():
        assert pairs[off] == pairs[origin]
        bind[off] = bind[origin]

    # The 13 selector strings come from the shared visit_str method.
    field = rows['field']
    assert pairs[147][0] == pairs[269][0] == 'table'
    table = pairs[147][1]
    assert len(table) == 28 and table[14:] == [n-56 for n in pairs[269][1]]
    assert table[:14] == [442 if i in (4, 5, 6, 10, 11) else 428 for i in range(13)] + [160]
    assert pairs[269][1][-1] == 1265
    for off in (132, 246):
        row = rows[str(off)]
        site, = [q['offset']-1 for q, ref in zip(row['fields'], row['refs'], strict=True)
                 if ref == ['symbol', field['name']]]
        shared['edge'](bind[off], bind[off]+site, FIELD)
    verify(FIELD, field, blob)
    for q, ref in zip(field['fields'], field['refs'], strict=True):
        assert R.refers(I, FIELD, q['offset'], ref) is not False
        if q['offset'] == 653:
            assert ref == ['strings', [name.encode().hex() for _, name in ARMS]]
    string_anchor = witness(FIELD, 0x445c12a, 3)
    assert string_anchor == 0x648b0c8 and I.at(0x445c131, 5).hex() == 'b90d000000'
    name_anchor = witness(0x4730610, 0x4731763, 3)
    sec, = [s for s in I.sections if s['name'] == '.rodata']
    ro, data = sec['address'], I.at(sec['address'], sec['size'])
    pointers = defaultdict(list)
    for at, ptr in I.pointers.items():
        pointers[ptr].append(at)
    bind[147] = table_base(ro, data, table)
    bind[269] = bind[147] + 56
    for off, (k, values) in pairs.items():
        if off not in bind:
            assert k in ('bytes', 'strings')
            anchor = name_anchor if k == 'bytes' else string_anchor
            bind[off] = choose_literal(ro, data, pointers, anchor, k, values)
    assert pairs.keys() == bind.keys()
    return bind


def check(doc, blob):
    assert doc['target_sha256'] == R.SHA
    print('RE-005 #3912 x86-64 node #115', R.SHA, 'source archive', R.digest(blob))
    assert I.pointers[U.PERSONALITY_SLOT] == U.PERSONALITY
    rows = doc['rows']
    at = 0
    for row in rows.values():
        assert row['offset'] == at
        at += len(raw(row, blob))
    assert at == len(blob)
    root = rows['visitor']
    assert NAME in root['name'] and root['size'] == 1926
    for role in ('stock', 'reference'):
        row = rows[role]
        assert row['name'] == root['name'] and row['size'] == 2005 and len(row['fields']) == 62
        print('negative', role, row['size'], 'fields', len(row['fields']), row['sha256'])
    alt = rows['alt']
    assert alt['name'] == root['name'] and len(alt['fields']) == 61
    bad = R.compare(raw(alt, blob), I.body(A), alt['fields'])
    assert not bad['relocation_qualified'] and bad['raw_equal_bytes'] == 1680
    assert bad['non_relocation_difference_offsets'] == [127, 128, 140, 141, 164, 165]
    print('three CGUs', alt['sha256'], bad)
    drop['switch'](0x4730610, 0x473078e, 0x7d9b20, 114, 84, 0x4730931, 0x4730936, A)
    drop['switch'](0x4730180, 0x473027d, 0x7d9938, 8, 5, 0x4730384, 0x4730389, A)
    assert I.at(0x4730961, 5).hex() == 'bab0000000' and I.at(0x473096c, 5).hex() == 'b868000000'
    # Predict all destinations before validating any visitor displacement.
    dest = bind(doc, blob)
    assert dest[269] - dest[147] == 56
    rebuilt = bytearray(raw(root, blob))
    for q in root['fields']:
        off, add = q['offset'], q['addend']
        assert add == (52 if off == 269 else -4)
        # The adjustment relative to the next instruction is already included
        # in ELF r_addend. At +269 reuse the first table symbol, plus 56.
        symbol = dest[147] if off == 269 else dest[off]
        assert rebuilt[off:off+4] == bytes(4)
        struct.pack_into('<i', rebuilt, off, symbol + add - (A + off))

    assert rebuilt == I.body(A)
    assert F.get(A)['fde'] == 0x12a6924 and F.get(A)['lsda'] == 0x33bd28
    m = verify(A, root, blob)
    assert m['raw_equal_bytes'] == 1686 and m['non_relocation_bytes'] == 1682
    assert possible(root, blob) == [A]
    valid = shared['operands'](DIS, raw(root, blob)) & shared['operands'](DIS, I.body(A))
    refs = {q['offset']: r for q, r in zip(root['fields'], root['refs'], strict=True)}
    print('relocations', dict(Counter(q['kind'] for q in root['fields'])))
    assert set(doc['data']) == {'457', '1800', '1813', '1826', '1841'}
    for q in root['fields']:
        off, kind = q['offset'], q['kind']
        dst, (k, v) = dest[off], refs[off]
        assert off in valid and q['width'] == 4 and dst == I.operand(A, off)
        damaged = rebuilt.copy()
        damaged[off] ^= 1
        assert damaged != I.body(A)
        if k in ('bytes', 'strings', 'table'):
            assert kind == 2 and R.refers(I, A, off, (k, v))
            if k == 'table':
                assert not R.refers(I, A, off, (k, v[::-1]))
        elif k == 'data':
            assert kind == 2
            data, value, *loc = doc['data'][str(off)]
            assert I.at(dst, len(data)//2).hex() == data
            if loc:
                assert struct.pack('<QQII', 0, len(value), *loc).hex() == data
                assert I.at(I.pointers[dst], len(value)) == value.encode()
                print('panic site', hex(dst), value, *loc)
            else:
                assert off == 457 and value == rows['457']['name'] and 'Expected$GT$3fmt' in value
                assert data == struct.pack('<QQQQ', 0, 16, 8, 0).hex()
                assert I.pointers[dst+24] == 0x5c4f180
        elif kind == 9:
            token, target = shared['GOT'][dst]
            assert k == 'symbol' and token in v and I.pointers.get(dst) == target
        else:
            assert kind == 4 and k == 'symbol' and rebuilt[off-1] == 0xe8
            if off == 1916:
                assert v == '_Unwind_Resume' and dst == 0x63f0a50
            else:
                assert v == rows[str(ALIAS.get(off, off))]['name']
        print('field', off, kind, q['addend'], hex(dst), k, *([v] if k == 'symbol' else []))
    assert refs[468] == ['symbol', rows['468']['name']]
    verify(I.pointers[dest[468]], rows['468'], blob)
    verify(I.pointers[dest[457]+24], rows['457'], blob)
    for off in (132, 246):
        row = rows[str(off)]
        verify(dest[off], row, blob)
        for q, w in zip(row['fields'], row['refs'], strict=True):
            assert R.refers(I, dest[off], q['offset'], w) is not False
    for i, (off, variant) in enumerate(ARMS):
        block = refs[269][1][i]
        first = next(x for x in DIS.disasm(rebuilt[block:], block) if x.mnemonic in ('call', 'jmp', 'ret'))
        assert first.mnemonic == 'call' and first.address == off-1
        print('arm', i, variant, hex(A+block), 'call', hex(A+off-1), hex(dest[off]))
        verify(dest[off], rows[str(off)], blob)
    for off, size, target in [(108, 207, 102), (1556, 207, 71), (1576, 1189, 789), (1893, 258, 103)]:
        row, addr = rows[str(off)], dest[off]
        assert row['size'] == size and len(I.body(addr)) == target
        print('same-build miss', hex(addr), row['name'], size, 'vs', target, row['sha256'])
        if off == 1576:
            verify(addr, rows['peer'], blob)
        else:
            linked_error(addr, row['name'])
    print('61/61 predicted fields, 61 single-field mutations rejected, 1926/1926 placed', R.digest(rebuilt))
    return bytes(rebuilt)


def candidate(row):
    rel = P.relative_to(R.ROOT).as_posix()
    return dict(id='node115-aw-outcome-deploy-json-44bd910', target='node115', component='action-wire',
                label='OutcomeDeployOperation StrRead JSON deserializer, 13 variants',
                start=A, end=I.ends[A], target_body_sha256=R.digest(I.body(A)),
                source=dict(path=rel+'/visit.bin', encoding='binary', offset=row['offset'],
                            body_sha256=row['sha256']),
                source_kind='rustc 1.95.0 StrRead, unplaced ThinLTO object, 61 ELF relocation fields',
                boundary_basis='Whole .text FDE, CIE, CFI, LSDA, two callers and 13 reader arms',
                evidence=rel+'/visit.json', relocations=row['fields'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    js, binary, code = P / 'visit.json', P / 'visit.bin', P / 'visit-placed.bin'
    doc, blob = collect(args.build) if args.build else (json.loads(js.read_text()), binary.read_bytes())
    linked = check(doc, blob)
    if args.write:
        assert args.build
        js.write_text(json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n')
        binary.write_bytes(blob)
        code.write_bytes(linked)
    assert json.loads(js.read_text()) == doc and binary.read_bytes() == blob and code.read_bytes() == linked
    if args.build:
        candidates = [candidate(doc['rows']['visitor'])]
        (args.build / 'candidate.json').write_text(json.dumps(dict(schema_version=1, windows=candidates), sort_keys=True) + '\n')
