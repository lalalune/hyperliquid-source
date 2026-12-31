"""RE-005 #3912. FixedBytes extension sequence reader."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-ext-reader-4e2f7a0'
WINDOW_PREFIX = 'node115-aw-ext-reader-4e2f7a0'
J = runpy.run_path('research/work-items/RE-005-json-fields-506f7b0/census.py')
R, N = J['R'], J['N']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta


VA, END = 0x4e2f7a0, 0x4e2f943
PARENT, SITE = 0x47aaa80, 0x47aac8f
TABLE = 0x917708
CHILD, LENGTH, IO, RESULT = 0x47d01f0, 0x4e333d0, 0x4e509c0, 0x4e4dcb0
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab}
ROLES = {CHILD: 'ExtDeserializer', LENGTH: '9visit_seq6length', IO: 'std..io..error..Error',
         RESULT: 'Result$LT$core..option..Option$LT$u8', FREE: '_rjem_sdallocx',
         PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume'}
FIELDS = {VA: [CHILD, CHILD, LENGTH, TABLE, IO, FREE, LENGTH, RESULT, RESUME, PANIC]}


def driver(root):
    fs = J['extract'](root)
    name, = [n for n, (_, _, refs) in fs.items() if 'FixedVisitor' in n and '9visit_seq17h' in n
             and any(k == 'symbol' and 'ExtDeserializer' in v for _, (k, v) in refs)]
    return fs, name


def table_offsets(data):
    return [TABLE+disp-VA for disp in struct.unpack('<7i', data)]


def check_table(obj, sym, name, offsets, im):
    # Require each object slot to reference this function, in tag order.
    tab = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and tab.data() == bytes(28)
    refs = list(obj.get_section_by_name('.rela'+tab.name).iter_relocations())
    syms = obj.get_section_by_name('.symtab')
    fn, = syms.get_symbol_by_name(name)
    for slot, (r, offset) in enumerate(zip(refs, offsets, strict=True)):
        target = syms.get_symbol(r['r_info_sym'])
        assert target['st_shndx'] == fn['st_shndx']
        assert r['r_info_type'] == 2 and r['r_offset'] == 4*slot
        assert target['st_value'] + r['r_addend'] == offset + 4*slot
    data = im.at(TABLE, 28)
    assert table_offsets(data) == offsets == [303, 303, 105, 105, 105, 318, 318]
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        assert table_offsets(bad) != offsets
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    boundaries = {a-VA for a, _, _, _ in md.disasm_lite(im.body(VA), VA)}
    assert set(offsets) <= boundaries
    return dict(offsets=offsets, target_hex=data.hex())



def caller(im):
    assert im.ends[PARENT] == 0x47aace0
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(md.disasm_lite(im.body(PARENT), PARENT))
    assert ops[-1][0] + ops[-1][1] == im.ends[PARENT]
    assert (SITE, 5, 'call', hex(VA)) in ops and im.operand(SITE, 1) == VA
    return dict(parent=PARENT, end=im.ends[PARENT], site=SITE, call=im.at(SITE, 5).hex())


def resume_slot(im):
    assert im.at(RESUME, 2) == bytes.fromhex('ff25')
    slot = im.operand(RESUME, 2)
    assert slot == 0x64ee178
    with R.NODE.open('rb') as stream:
        obj = ELFFile(stream)
        plt = obj.get_section_by_name('.rela.plt')
        row, = [x for x in plt.iter_relocations() if x['r_offset'] == slot]
        assert row['r_info_type'] == 7 and row['r_addend'] == 0
        assert obj.get_section(plt['sh_link']).get_symbol(row['r_info_sym']).name == '_Unwind_Resume'
    return slot


def nested(im, rel, fs, names):
    expected = {
        CHILD: [0x6497718, 0x58732b0, 0x6497948, 0x64dfed0, 0x57a6f70, 0x446a6b, 0x4892290],
        RESULT: [0x918040, IO, FREE],
        SLOTS[PANIC]: [0x46e9bd, 0x64e1f28],
    }
    symbols = {
        0x58732b0: 'visit_bytes', 0x64dfed0: 'Unexpected', 0x57a6f70: 'Display',
        0x4892290: '6custom', IO: 'std..io..error..Error', FREE: '_rjem_sdallocx',
        0x64e1f28: 'panic_nounwind_nobacktrace',
    }
    slots = {0x64dfed0: 0x5c4f380, FREE: SLOTS[FREE], 0x64e1f28: 0x1680e40}
    checks = []
    for va, addresses in expected.items():
        name = names[va]
        path, code, refs = fs[name]
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            fields = N['operands'](obj, name)
            for (m, (k, v)), (field, symbol), dest in zip(refs, fields, addresses, strict=True):
                assert field == m and im.operand(va, m['offset']) == dest
                record = dict(start=va, field=m, destination=dest)
                checks.append(record)
                if k == 'symbol':
                    assert symbols[dest] in v
                    record['symbol'] = R.short(v)
                    if dest in slots:
                        assert rel[dest] == slots[dest]
                        record['pointee'] = rel[dest]
                    if dest == IO:
                        assert v == names[IO]
                elif k == 'bytes':
                    data = bytes.fromhex(v)
                    assert data and data == im.at(dest, len(data))
                    record['literal_hex'] = v
                elif k == 'table':
                    assert dest == 0x918040
                    offsets = [dest + x - va for x in struct.unpack('<7i', im.at(dest, 28))]
                    assert offsets == v == [25, 25, 55, 55, 55, 34, 34]
                    record['offsets'] = v
                else:
                    assert k == 'data' and dest in (0x6497718, 0x6497948)
                    sec = obj.get_section(symbol['st_shndx'])
                    assert symbol['st_value'] == 0 and sec.data() == im.at(dest, sec.data_size)
                    ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                    assert ptr['r_info_type'] == 1 and ptr['r_addend'] == 0
                    ref = obj.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym'])
                    record['pointee'] = rel[dest+ptr['r_offset']]
                    if dest == 0x6497718:
                        assert ptr['r_offset'] == 0 and sec.data_size == 24
                        data = obj.get_section(ref['st_shndx']).data()
                        assert data == im.at(rel[dest], 27) == b'failed to fill whole buffer'
                    else:
                        assert ptr['r_offset'] == 24 and sec.data_size == 32
                        assert 'Expected' in ref.name and rel[dest+24] == 0x59427f0
                        record['symbol'] = R.short(ref.name)
    return checks


def measure(im, rel, fs, name, obj):
    _, code, refs = fs[name]
    fields = N['operands'](obj, name)
    masks = [m for m, _ in refs]
    assert masks == [m for m, _ in fields]
    assert VA+len(code) == im.ends[VA] == END
    stats = compare(code, im.body(VA), masks)
    assert stats['relocation_qualified']
    edges = []
    names = {}
    for (m, (k, v)), (_, sym), dest in zip(refs, fields, FIELDS[VA], strict=True):
        off = m['offset']
        kind = 9 if dest in SLOTS else 4 if dest in ROLES else 2
        assert m == dict(offset=off, kind=kind, width=4, addend=-4)
        assert code[off:off+4] == bytes(4) and im.operand(VA, off) == dest
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if dest == TABLE:
            assert k == 'table'
            edge['switch'] = check_table(obj, sym, name, v, im)
            continue

        assert k == 'symbol' and ROLES[dest] in v
        edge['symbol'] = R.short(v)
        if kind == 9:
            assert code[off-2:off] == bytes.fromhex('ff15') and rel[dest] == SLOTS[dest]
            edge['pointee'] = dest = rel[dest]
            if dest == SLOTS[FREE]:
                continue
        else:
            assert code[off-1] == 0xe8
        if dest == RESUME:
            edge['slot'] = resume_slot(im)
            continue
        assert names.setdefault(dest, v) == v
        local, = [n for n in fs if n.removeprefix('unlikely.') == v.removeprefix('unlikely.')]
        _, child, fields = fs[local]
        target = im.body(dest)
        ok = len(child) == len(target) and compare(child, target, [r for r, _ in fields])['relocation_qualified']
        assert ok == (dest not in (LENGTH, IO))
        edge.update(local_sha256=digest(child), target_sha256=digest(target), size=len(child),
                    target_size=len(target), qualified=ok)
    return dict(start=VA, end=END, symbol=R.short(name), source_body_sha256=digest(code),
                target_body_sha256=digest(im.body(VA)), comparison=stats, relocations=masks, edges=edges,
                caller=caller(im), source_offset=0, nested=nested(im, rel, fs, names))


def collect(root, im, rel, frames):
    fs, name = driver(root)
    path, code, _ = fs[name]
    with path.open('rb') as stream:
        row = measure(im, rel, fs, name, ELFFile(stream))
    if frames:
        print('caller', hex(PARENT), hex(SITE), row['caller']['call'])
        print('switch', hex(TABLE), row['edges'][3]['switch'])
        c = row['comparison']
        print(hex(VA), hex(END), len(code), 'bytes', c['raw_equal_bytes'], 'raw',
              c['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')

        for edge in row['edges']:
            print(edge['offset'], hex(edge['destination']), edge.get('symbol', 'table'),
                  edge.get('size'), edge.get('target_size'), edge.get('qualified'))
        windows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for dest in (LENGTH, IO, RESULT, *SLOTS.values()):
            w = windows[dest]
            b = J['checked_body'](im, w, im.body(dest))
            print('independent witness', w['id'], len(b), digest(b))
        print('Nested operands checked', len(row['nested']))
        mutations(im, row, code)
        J['BASE']['unwind'](im, path, name, VA)
    return row, code


def mutations(im, row, code):
    va = row['start']
    target = im.body(va)

    def accepted(b):
        return (len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified']
                and all(va+off+4+struct.unpack_from('<i', b, off)[0] == dest
                        for off, dest in zip([m['offset'] for m in row['relocations']], FIELDS[va], strict=True)))

    assert accepted(target) and not accepted(target[:-1]) and not accepted(target+b'\0')
    for i in range(len(target)):
        b = bytearray(target)
        b[i] ^= 1
        assert not accepted(b)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=4, help='first repeat drop neither')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    assert len({p.resolve() for p in args.builds}) == 4
    first, repeat, drop, neither = args.builds
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    row, data = collect(first, im, rel, True)
    assert (row, data) == collect(repeat, im, rel, False)
    print('Two builds agree. Per-byte flips in text and switch and both length mutations rejected.')

    for root, length in [(drop, 416), (neither, 408)]:
        fs, name = driver(root)
        _, alt, _ = fs[name]
        assert len(alt) == length
        print('Control', length, digest(alt))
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
        label = 'FixedBytes<32> MessagePack extension sequence visitor'
        windows.append(dict(id=WINDOW_PREFIX+f'-{va:x}', target='node115', component='action-wire',
                            dependency='vendored-crates', label=label, start=va, end=row['end'],
                            target_body_sha256=row['target_body_sha256'],
                            boundary_basis='Whole FDE, EvmTxHash extension call site and complete STT_FUNC',
                            source_kind='serde 1.0.229, rmp-serde 1.3.0 with outlined extension reader, independent Rust probe',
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
