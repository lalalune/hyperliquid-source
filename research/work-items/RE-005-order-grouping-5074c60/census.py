"""RE-005 #3912. Order grouping switch inside a compact map entry."""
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
REL = 'research/work-items/RE-005-order-grouping-5074c60'
WINDOW_PREFIX = 'node115-aw-order-grouping-5074c60'
J = runpy.run_path('research/work-items/RE-005-json-fields-506f7b0/census.py')
R, N = J['R'], J['N']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

VA, END, PARENT, SITE = 0x5074c60, 0x50750c7, 0x5933d00, 0x5933da9
TABLE = 0x919c98
ESC, NUM, RESERVE = 0x50a3510, 0x50fbec0, 0x5963a10
COPY, PANIC = 0x64df508, 0x64df730
LITERALS = {0x91b3df: 'na', 0x91b3e1: 'normalTpsl', 0x91b3eb: 'positionTpsl', 0x91b3f7: 'p',
            0x91c251: 'internal error: entered unreachable code'}
ROLES = {ESC: 'escape_string', NUM: 'u32$GT$5write', RESERVE: 'do_reserve_and_handle',
         COPY: 'memcpy', PANIC: 'panicking5panic'}
FIELDS = {VA: [ESC, TABLE, 0x91b3df, 0x91b3eb, 0x91b3f7, ESC, NUM, COPY, 0x91b3e1, ESC,
               0x91c251, 0x64a1ea0, PANIC] + [RESERVE]*14}


def driver(root):
    fs = J['extract'](root)
    name, = [n for n in fs if 'alt_action_harness5field17h' in n]
    return fs, name


def table_offsets(data):
    return [TABLE+disp-VA for disp in struct.unpack('<4i', data)]


def check_table(obj, sym, name, offsets, im):
    # Require each object slot to reference this function, in tag order.
    tab = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and tab.data() == bytes(16)
    refs = list(obj.get_section_by_name('.rela'+tab.name).iter_relocations())
    syms = obj.get_section_by_name('.symtab')
    fn, = syms.get_symbol_by_name(name)
    for slot, (r, offset) in enumerate(zip(refs, offsets, strict=True)):
        target = syms.get_symbol(r['r_info_sym'])
        assert target['st_shndx'] == fn['st_shndx']
        assert r['r_info_type'] == 2 and r['r_offset'] == 4*slot
        assert target['st_value'] + r['r_addend'] == offset + 4*slot
    data = im.at(TABLE, 16)
    assert table_offsets(data) == offsets == [197, 500, 242, 287]
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        assert table_offsets(bad) != offsets
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    boundaries = {a-VA for a, _, _, _ in md.disasm_lite(im.body(VA), VA)}
    assert set(offsets) <= boundaries
    return dict(offsets=offsets, target_hex=data.hex())


def caller(im):
    assert im.ends[PARENT] == 0x5933e61
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(md.disasm_lite(im.body(PARENT), PARENT))
    assert ops[-1][0] + ops[-1][1] == im.ends[PARENT]
    i, = [i for i, op in enumerate(ops) if op[2:] == ('call', hex(VA))]
    addr = ops[i-4][0]
    assert addr == 0x5933d96 and ops[i][0] == SITE and im.operand(SITE, 1) == VA
    assert im.at(addr, 7) == bytes.fromhex('488d4b50488d35')
    assert im.operand(addr+4, 3) == 0x459190 and im.at(0x459190, 8) == b'grouping'
    assert ops[i-1][2:] == ('mov', 'edx, 8')
    return dict(parent=PARENT, end=im.ends[PARENT], call=SITE, key='grouping',
                key_address=0x459190, instructions=im.at(addr, SITE+5-addr).hex())


def nested(im, rel, fs, root, names):
    shared = {}
    for path in (root/R.TRIPLE/'release/deps').glob('alt_action_harness-*.o'):
        if path.read_bytes()[:4] == b'\x7fELF':
            shared.update(R.read_object(path)[1])
    expected = {
        ESC: [0x64e13d8, 0x64e13e0, COPY, 0x64e13e0, RESERVE, RESERVE, 0x64e13e0,
              RESERVE, COPY, RESERVE],
        NUM: [0x91b2fc]*3 + [0x64a19f0, 0x64df848, 0x64a19f0, 0x64df520],
        RESERVE: [0x64df498, 0x5963650, 0x64df498],
        0x1680e60: [0x64df6b8],
    }
    slots = {
        0x64df498: ('handle_error', 0x141e264), 0x64df6b8: ('panic_fmt', 0x1680e80),
        0x64df848: ('panic_const_sub_overflow', 0x1681e40),
        0x64df520: ('panic_const_add_overflow', 0x1681da0),
        0x64e13d8: ('ESCAPE', 0x946dcc), 0x64e13e0: ('HEX_DIGITS', 0x946ecc),
        COPY: ('memcpy', 'memcpy'),
    }
    helpers = []
    for va, targets in expected.items():
        path, body, refs = fs[names[va]]
        record = dict(start=va, edges=[])
        helpers.append(record)
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            fields = N['operands'](obj, names[va])
            for (m, (k, v)), (field, symbol), dest in zip(refs, fields, targets, strict=True):
                assert field == m and im.operand(va, m['offset']) == dest
                edge = dict(field=m, destination=dest)
                record['edges'].append(edge)
                if dest == 0x91b2fc:
                    pairs = b''.join(f'{i:02}'.encode() for i in range(100))
                    assert k == 'bytes' and bytes.fromhex(v) == pairs == im.at(dest, 200)
                    edge['data_sha256'] = digest(pairs)
                elif dest == 0x64a19f0:
                    sec = obj.get_section(symbol['st_shndx'])
                    assert k == 'data' and symbol['st_value'] == 0
                    ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                    assert (ptr['r_offset'], ptr['r_info_type']) == (0, 1) and ptr['r_addend'] >= 0
                    src = obj.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym'])
                    n, y, x = struct.unpack('<QII', sec.data()[8:])
                    text = obj.get_section(src['st_shndx']).data()[src['st_value']+ptr['r_addend']:][:n]
                    size, line, column = struct.unpack('<QII', im.at(dest+8, 16))
                    assert text.endswith(b'/itoa-1.0.11/src/lib.rs') and im.at(rel[dest], size).endswith(b'/src/lib.rs')
                    assert (y, x) == (line, column) == (215, 1)
                    edge['location'] = [line, column]
                else:
                    assert k == 'symbol'
                    edge['symbol'] = R.short(v)
                    if dest in slots:
                        role, address = slots[dest]
                        assert m['kind'] == 9 and role in v and rel[dest] == address
                        edge['pointee'] = address
                        if address in (0x946dcc, 0x946ecc):
                            size = 256 if address == 0x946dcc else 16
                            data = im.at(address, size)
                            assert shared[v] == ('bytes', data.hex())
                            edge['data_sha256'] = digest(data)
                    elif dest == RESERVE:
                        assert v == names[RESERVE]
                    else:
                        assert dest == 0x5963650 and 'finish_grow' in v
    return helpers


def measure(im, rel, fs, name, obj, root):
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
        kind = 9 if dest in J['SLOTS'] else 4 if dest in ROLES else 2
        assert m == dict(offset=off, kind=kind, width=4, addend=-4)
        assert code[off:off+4] == bytes(4) and im.operand(VA, off) == dest
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if dest in LITERALS:
            literal = LITERALS[dest]
            assert k == 'bytes' and bytes.fromhex(v) == im.at(dest, len(literal)) == literal.encode()
            edge['literal'] = literal
            continue
        if dest == TABLE:
            assert k == 'table'
            edge['switch'] = check_table(obj, sym, name, v, im)
            continue
        if kind == 2:
            assert k == 'data' and dest == 0x64a1ea0
            edge['location'] = J['location'](obj, sym, im, rel, dest)
            continue
        assert k == 'symbol' and ROLES[dest] in v
        edge['symbol'] = R.short(v)
        if kind == 9:
            assert code[off-2:off] == b'\xff\x15' and rel[dest] == J['SLOTS'][dest]
            edge['pointee'] = dest = rel[dest]
            if dest == 'memcpy':
                continue
        else:
            assert code[off-1] == 0xe8
        assert names.setdefault(dest, v) == v
        _, child, child_refs = fs[v]
        target = im.body(dest)
        assert compare(child, target, [r for r, _ in child_refs])['relocation_qualified']
        edge.update(local_sha256=digest(child), target_sha256=digest(target), size=len(child))
    return dict(start=VA, end=END, symbol=R.short(name), source_body_sha256=digest(code),
                target_body_sha256=digest(im.body(VA)), comparison=stats, relocations=masks, edges=edges,
                caller=caller(im), source_offset=0, helpers=nested(im, rel, fs, root, names))


def collect(root, im, rel, frames):
    fs, name = driver(root)
    path, code, _ = fs[name]
    with path.open('rb') as stream:
        row = measure(im, rel, fs, name, ELFFile(stream), root)
    if frames:
        print('caller', hex(PARENT), hex(SITE), row['caller']['instructions'])
        print('switch', hex(TABLE), row['edges'][1]['switch'])
        c = row['comparison']
        print(hex(VA), hex(END), len(code), 'bytes', c['raw_equal_bytes'], 'raw',
              c['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
        for edge in row['edges']:
            if 'size' in edge and edge['destination'] != RESERVE:
                print(hex(edge['destination']), edge['symbol'], edge['size'], 'qualified')
        print('reserve', hex(RESERVE), row['edges'][-1]['size'], 'qualified at 14 sites')
        print('Nested helper references checked', sum(len(h['edges']) for h in row['helpers']))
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
    parser.add_argument('builds', type=Path, nargs=3, help='first repeat control')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    assert len({p.resolve() for p in args.builds}) == 3
    first, repeat, control = args.builds
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    row, data = collect(first, im, rel, True)
    assert (row, data) == collect(repeat, im, rel, False)
    print('Two builds agree. Per-byte flips in text and switch and both length mutations rejected.')
    fs, name = driver(control)
    _, alt, refs = fs[name]
    tables = [v for _, (k, v) in refs if k == 'table']
    assert len(alt) == 1116 and tables == [[191, 499, 233, 275]]
    print('Direct Vec extension control', len(alt), digest(alt), tables)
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
        label = 'Order.grouping compact JSON map entry'
        windows.append(dict(id=WINDOW_PREFIX+f'-{va:x}', target='node115', component='action-wire',
                            dependency='vendored-crates', label=label, start=va, end=row['end'],
                            target_body_sha256=row['target_body_sha256'],
                            boundary_basis='Whole FDE, payload call sites with key and complete STT_FUNC',
                            source_kind='serde 1.0.229, serde_json 1.0.154 with borrowed vector writer, independent Rust probe',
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
