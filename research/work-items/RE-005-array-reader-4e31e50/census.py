"""RE-005 #3912, node #115. FixedBytes<32> via MessagePack array markers."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
cross_unit = runpy.run_path('research/work-items/RE-005-ext-length-4e333d0/replay.py')['cross_unit']
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-array-reader-4e31e50'
WINDOW_PREFIX = 'node115-aw-array-reader-4e31e50'
c = runpy.run_path('research/work-items/RE-005-ext-reader-4e2f7a0/census.py')
R, J, N = c['R'], c['J'], c['N']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

VA, END = 0x4e31e50, 0x4e3218c
PARENT, NUM, LENGTH = 0x4a683a0, 0x64dfea8, 0x4e32f00
EOF_DATA, TABLE = 0x6497718, 0x91775c
IO, FREE, RESULT, RESUME, PANIC = (c[k] for k in ('IO', 'FREE', 'RESULT', 'RESUME', 'PANIC'))
SLOTS = {**c['SLOTS'], NUM: 0x14bae70}
ROLES = {**c['ROLES'], NUM: '7any_num', LENGTH: '9visit_seq6length'}
DESTS = [NUM, EOF_DATA, EOF_DATA, LENGTH, NUM, LENGTH, TABLE, IO, FREE, RESULT, RESUME, PANIC]


def descriptor(fs, symbol, im, rel):
    found = []
    for path in {v[0] for v in fs.values()}:
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            syms = obj.get_section_by_name('.symtab')
            for sym in syms.get_symbol_by_name(symbol) or []:
                if sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                sec = obj.get_section(sym['st_shndx'])
                assert sym['st_value'] == 0 and sym['st_size'] == 24
                assert sec.data() == im.at(EOF_DATA, 24) == struct.pack('<3Q', 0, 27, 37)
                ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                assert (ptr['r_info_type'], ptr['r_offset'], ptr['r_addend']) == (1, 0, 0)
                text = syms.get_symbol(ptr['r_info_sym'])
                assert text['st_value'] == 0 and rel[EOF_DATA] == 0x90e37c
                assert obj.get_section(text['st_shndx']).data() == im.at(rel[EOF_DATA], 27) == b'failed to fill whole buffer'
                found.append(sec.data().hex())
    data, = found
    return data


def table(obj, name, sym, value, im):
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sec.data() == bytes(28)
    syms = obj.get_section_by_name('.symtab')
    fn, = syms.get_symbol_by_name(name)
    assert value == [727, 727, 762, 762, 762, 739, 739]
    refs = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    for i, (r, off) in enumerate(zip(refs, value, strict=True)):
        tgt = syms.get_symbol(r['r_info_sym'])
        assert r['r_info_type'] == 2 and r['r_offset'] == 4*i
        assert tgt['st_shndx'] == fn['st_shndx']
        assert tgt['st_value'] + r['r_addend'] == off + 4*i
    data = struct.pack('<7i', *(VA+x-TABLE for x in value))
    assert data == im.at(TABLE, 28)
    for i in range(28):
        bad = bytearray(data)
        bad[i] ^= 1
        assert bad != im.at(TABLE, 28)
    return data.hex()


def expected_type(fs, im, rel, array, frames):
    # Require the array and the two rejection paths to be siblings in the
    # same compiled reader. The entire any_inner extent still differs.
    parent, = [n for n, (_, _, r) in fs.items() if '9any_inner' in n
               and any(k == 'symbol' and v == array for _, (k, v) in r)]
    _, normal, refs = fs[parent]
    assert (len(normal), len(im.body(PARENT))) == (1983, 2058)
    calls = {m['offset']: v for m, (k, v) in refs if k == 'symbol' and m['kind'] == 4}
    assert calls[418] == array
    expected = set()
    rows = []
    for local, field, va, tag, role in [(300, 302, 0x4e211c0, 11, '9visit_map'),
                                        (1623, 1627, 0x4e1ed20, 9, '20visit_newtype_struct')]:
        name = calls[local]
        assert role in name and im.operand(PARENT, field) == va
        assert normal[local-1] == im.body(PARENT)[field-1] == 0xe8
        path, body, edges = fs[name]
        assert body[8:13] == bytes([0xc6, 0x44, 0x24, 0x38, tag])
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            (first, sym), *_ = N['operands'](obj, name)
            assert first == edges[0][0] and first['offset'] == 30
            sec = obj.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sec.data() == im.at(0x649d060, 32) == struct.pack('<4Q', 0, 0, 1, 0)
            ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
            assert (ptr['r_info_type'], ptr['r_offset'], ptr['r_addend']) == (1, 24, 0)
            expected.add(obj.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym']).name)
        rows.append((va, name, [0x649d060, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290]))
    formatter, = expected
    assert 'Expected' in formatter and rel[0x649d078] == 0x4e396d0
    rows.append((0x4e396d0, formatter, [0x459340, 0x64df6c8, 0x459bd0, 0x43ba15, 0x64df6f0]))
    slots = {0x64dfed0: (0x5c4f380, 'Unexpected'), 0x64df6c8: (0x1689420, 'Display3fmt'),
             0x64df6f0: (0x1680500, 'fmt5write')}
    literals = {0x459340: struct.pack('<Q', 32), 0x459bd0: struct.pack('<Q', 64),
                0x43ba15: b'\xc0. bytes, represented as a hex string of length \xc0\x1e, an array of u8, or raw bytes\0'}
    result = []
    for va, name, dests in rows:
        path, body, edges = fs[name]
        target = im.body(va)
        fields = [m for m, _ in edges]
        stats = compare(body, target, fields)
        assert stats['relocation_qualified']
        for (m, (k, v)), dest in zip(edges, dests, strict=True):
            off = m['offset']
            typ = 9 if dest in slots else 4 if dest == 0x4892290 else 2
            assert m == dict(offset=off, width=4, kind=typ, addend=-4)
            assert body[off:off+4] == bytes(4) and im.operand(va, off) == dest
            if dest in slots:
                address, role = slots[dest]
                assert k == 'symbol' and role in v and rel[dest] == address
            elif dest in literals:
                assert k == 'bytes' and bytes.fromhex(v) == im.at(dest, len(literals[dest])) == literals[dest]
            elif dest == 0x44f07a:
                template = b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
                assert k == 'symbol' and cross_unit(fs, v) == im.at(dest, len(template)) == template
            elif dest == 0x649d060:
                assert k == 'data'
            else:
                assert k == 'symbol' and ('6custom' if dest == 0x4892290 else 'Display') in v
                _, code, inner = fs[v]
                assert compare(code, im.body(dest), [f for f, _ in inner])['relocation_qualified']
        c['FIELDS'][va] = dests
        c['mutations'](im, dict(start=va, relocations=fields), body)
        result.append((body, fields))
        if frames:
            print('expected', hex(va), len(body), stats['raw_equal_bytes'], stats['non_relocation_bytes'],
                  digest(body), digest(target), [(m['offset'], hex(d)) for m, d in zip(fields, dests)])
            J['BASE']['unwind'](im, path, name, va)
    assert result[0][0][:12] == result[1][0][:12] and result[0][0][13:] == result[1][0][13:]
    return result


def measure(root, im, rel, frames):
    fs = J['extract'](root)
    name, = [n for n, (_, _, refs) in fs.items() if 'FixedVisitor' in n and '9visit_seq17h' in n
             and any(k == 'symbol' and '7any_num' in v for _, (k, v) in refs)]
    path, body, refs = fs[name]
    fields = [m for m, _ in refs]
    assert im.ends[VA] == END == VA + len(body)
    target = im.body(VA)
    stats = compare(body, target, fields)
    assert stats['relocation_qualified']
    assert im.ends[PARENT] == PARENT + 2058
    assert im.at(PARENT+420, 1) == b'\xe8' and im.operand(PARENT, 421) == VA
    edges, seen = [], {}
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        for (m, (k, v)), (field, sym), dest in zip(refs, N['operands'](obj, name), DESTS, strict=True):
            off = m['offset']
            typ = 2 if dest in (EOF_DATA, TABLE) else 9 if dest in SLOTS else 4
            assert m == field == dict(offset=off, width=4, kind=typ, addend=-4)
            assert im.operand(VA, off) == dest and body[off:off+4] == bytes(4)
            edge = dict(offset=off, destination=dest)
            edges.append(edge)
            if dest == TABLE:
                assert k == 'table'
                edge['table_hex'] = table(obj, name, sym, v, im)
                continue
            assert k == 'symbol' and seen.setdefault(dest, v) == v
            if dest == EOF_DATA:
                edge['descriptor_hex'] = descriptor(fs, v, im, rel)
                continue
            assert ROLES[dest] in v
            edge['symbol'] = R.short(v)
            if dest in SLOTS:
                assert rel[dest] == SLOTS[dest]
                edge['pointee'] = rel[dest]
            if dest == FREE:
                continue
            if dest == RESUME:
                edge['plt_slot'] = c['resume_slot'](im)
                continue
            _, child, inner = fs[v.removeprefix('unlikely.')]
            other = im.body(SLOTS.get(dest, dest))
            if dest == NUM:
                assert (len(child), len(other)) == (870, 868)
            else:
                assert len(child) == len(other)
                assert compare(child, other, [r for r, _ in inner])['relocation_qualified']
            edge.update(local_size=len(child), target_size=len(other),
                        local_sha256=digest(child), target_sha256=digest(other))
    row = dict(start=VA, end=END, source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(target), comparison=stats, edges=edges,
               relocations=fields, caller=PARENT, call_site=PARENT+420)
    c['FIELDS'][VA] = DESTS
    c['mutations'](im, row, body)
    if frames:
        print('caller', hex(PARENT), hex(PARENT+420), im.at(PARENT+420, 5).hex())
        print(hex(VA), hex(END), stats)
        for e in edges:
            print(e['offset'], hex(e['destination']), e.get('local_size'), e.get('target_size'))
        J['BASE']['unwind'](im, path, name, VA)
        windows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for dest in (SLOTS[NUM], LENGTH, IO, RESULT):
            w = windows[dest]
            witness = J['checked_body'](im, w, im.body(dest))
            print('independent witness', w['id'], len(witness), digest(witness))
    return row, body, expected_type(fs, im, rel, name, frames)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=3)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'requires assertions')
    assert len({p.resolve() for p in args.builds}) == 3
    first, repeat, control = args.builds
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    row, data, siblings = measure(first, im, rel, True)
    assert (row, data, siblings) == measure(repeat, im, rel, False)
    print('Two builds agree. Per-byte mutations in switch and code and both length changes rejected.')
    alt, = [b for n, (_, b, refs) in J['extract'](control).items()
            if 'FixedVisitor' in n and '9visit_seq17h' in n
            and any(k == 'symbol' and '7any_num' in v for _, (k, v) in refs)]
    assert len(alt) == 821
    print('Control', len(alt), digest(alt))
    doc = dict(target_sha256=R.SHA, records=[row])
    for filename, content in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, digest(content))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    require([(r['start'], r['end']) for r in records] == [(VA, END)], 'scope')
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        label = 'FixedBytes<32> MessagePack array visitor'
        windows.append(dict(id=WINDOW_PREFIX+f'-{va:x}', target='node115', component='action-wire',
                            dependency='vendored-crates', label=label, start=va, end=row['end'],
                            target_body_sha256=row['target_body_sha256'],
                            boundary_basis='Whole FDE, any_inner array call site and complete STT_FUNC',
                            source_kind='serde 1.0.229, rmp-serde 1.3.0 with shared numeric reader, independent Rust probe',
                            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                                        length=row['end']-va, body_sha256=row['source_body_sha256']),
                            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the owning shard.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    for component, shard in [('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
