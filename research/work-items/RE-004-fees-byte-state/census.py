"""RE-004 #3913. Spot user volume fields in the serde copied-byte visitor."""
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/fees-byte-state'
base = runpy.run_path(str(HERE.parent/'RE-004-fees-users-map/census.py'))
row, old, prior, lib, target, fields = (base[k] for k in
    ('row', 'old', 'prior', 'lib', 'target', 'fields'))
VA, N = 0x4816a20, 1094
WINDOW_PREFIX = 'node115-fees-byte-state-'
LABELS = [VA]
PATH = b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs'
FORMAT = b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
# Post-LTO source roles, independent target ELF VAs in instruction order.
DAILY, SCALED, MAP = 0x649b638, 0x649ad78, 0x64b1a10
VTABLES = {
    DAILY: ('DailyScaledVlms', 0x4d9c530, 0x79ccc8, b'tuple struct DailyScaledVlms'),
    SCALED: ('ScaledAndRawVlm', 0x4d9c980, 0x79ccfc, b'struct ScaledAndRawVlm'),
    MAP: ('4Rows', 0x5941c70, 0x9385cf, b'a map or a sequence of tuples'),
}
ERROR = [('Unexpected', 0x64dfed0), ('8Expected', 0x57a6f70), ('format', 0x44f07a),
         ('9rmp_serde6decode', 0x4892290)]
FREE = ('_rjem_sdallocx', 0x64df4a0)
TREE = ('10dying_next', 0x51df460)
BINDINGS = {
    VA: [('table', DAILY), *ERROR, FREE, TREE, ('14U8Deserializer', 0x5898450),
         ('table', SCALED), *ERROR] + [('location', 0x649cef8), ('add_overflow', 0x64df520)] * 3
        + [('15DailyScaledVlms', 0x4877a40), ('11UserBalance', 0x4852fa0),
           ('_Unwind_Resume', 0x63f0a50), ('panic_in_cleanup', 0x64df4c0)],
    0x57a6f70: [],
    0x4892290: [('format_inner', 0x64df6e8), ('_rjem_malloc', 0x64df480),
                ('memcpy', 0x64df508), ('handle_error', 0x64df498)],
    0x5898450: [('table', MAP), *ERROR],
    0x4877a40: [('Drop4drop', 0x5244c40), FREE],
    0x4852fa0: [FREE, TREE],
    TREE[1]: [FREE]*4 + [('btree', 0x64a36e8), ('unwrap_failed', 0x64df830),
                         ('btree', 0x64a37a8), ('unwrap_failed', 0x64df830)],
}


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    assert (rec['start'], rec['end']) == (VA, VA+N) and rec['result']['relocation_qualified']
    path = HERE.relative_to(ROOT).as_posix()
    data, evidence = path + '/bodies.bin', path + '/census.json'
    w = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
             dependency='vendored-crates', label='serde_core copied-byte visitor, spot user daily and scaled volumes',
             start=VA, end=VA+N, target_body_sha256=rec['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO serde_core 1.0.229, rmp-serde error',
             boundary_basis='Full #115 FDE, caller 0x497abe0, two Expected tables and visit_seq STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=N, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    funcs, data = {}, {}
    for path in sorted((WORK/run).glob('user.user.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if not isinstance(s['st_shndx'], int) or not s.name or not s['st_size']:
                continue
            dest = funcs if s['st_info']['type'] == 'STT_FUNC' else data
            if dest is data and not s.name.startswith("anon."):
                continue
            obj = elf, s, elf.get_section(s['st_shndx'])
            if dest is funcs:
                funcs.setdefault(s.name, []).append(obj)
            else:
                assert s.name not in data
                data[s.name] = obj
    root, = [obj for name, items in funcs.items() for obj in items if all(s in name for s in
             ('SpotUserState', 'visit_seq', 'SeqDeserializer', 'Copied', '4Iterh', 'rmp_serde6decode'))]
    def resolve(key, owner):
        choices = funcs[key]
        local = [obj for obj in choices if obj[0] is owner]
        obj, = local or [obj for obj in choices if obj[1]['st_info']['bind'] != 'STB_LOCAL']
        return obj
    return root, resolve, data


def contents(obj):
    _, sym, sec = obj
    o, n = sym['st_value'], sym['st_size']
    assert o+n <= sec.data_size
    return sec.data()[o:o+n]


def pointer(obj, offset):
    elf, sym, sec = obj
    rel, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    assert (rel['r_offset'], rel['r_info_type'], rel['r_addend']) == (offset, 1, 0)
    return elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym']).name


def compare(run, img, fs, tools):
    root, funcs, data = objects(run)
    dyn = tools[2]
    todo = {VA: root}
    tables, records = {}, {}
    while todo:
        v, obj = todo.popitem()
        if v in records:
            assert records[v]['symbol'] == obj[1].name
            continue
        rels = []
        for (f, sec), (role, d) in zip(fields(obj) if BINDINGS[v] else [], BINDINGS[v], strict=True):
            key = f['symbol']
            if role == 'table':
                name, dest, literal, expected = VTABLES[d]
                raw = contents(data[key])
                assert raw == img.read(d, 32) == struct.pack('<4Q', 0, 0, 1, 0)
                method = pointer(data[key], 24)
                assert name in method and 'Expected3fmt' in method and dyn[d+24] == (8, 0, dest)
                fmt = funcs(method, data[key][0])
                (ref, text), = fields(fmt)
                assert text.data() == expected == img.read(literal, len(expected))
                records[dest] = base['placed'](fmt, dest, [dict(ref, symbol_va=literal)], img, fs, dyn)
                tables[d] = dict(raw=raw.hex(), method=method, relative=dyn[d+24],
                                 literal=literal, text=expected.decode())
            elif role == 'location':
                raw = contents(data[key])
                assert raw == img.read(d, 24) == struct.pack('<QQII', 0, len(PATH), 1096, 17)
                path = contents(data[pointer(data[key], 0)])
                assert dyn[d] == (8, 0, 0x4366e1)
                assert path == img.read(0x4366e1, len(PATH)+1) == PATH + b"\0", path
                f.update(raw=raw.hex(), relative=dyn[d], path=PATH.decode())
            elif role == 'format':
                assert contents(data[key]) == FORMAT == img.read(d, len(FORMAT))
                f['format_hex'] = FORMAT.hex()
            elif role == 'btree':
                assert key.startswith('anon.')
            else:
                assert role in key
                if d in BINDINGS:
                    assert todo.setdefault(d, funcs(key, obj[0]))[1].name == key
            rels.append(dict(f, label=role, symbol_va=d))
        if v == TREE[1]:
            src = contents(obj)
            dst = img.read(v, fs.range_of(v)['end']-v)
            assert len(src) == len(dst) == 938
            placed = lib['place'](v, src, rels)
            diff = [i for i in range(len(src)) if placed[i] != dst[i]]
            assert diff[0] == 23
            records[v] = dict(start=v, symbol=obj[1].name, extent=fs.range_of(v),
                              source_hex=src.hex(), target_hex=dst.hex(), **row['hashes'](src, dst),
                              relocations=rels, mismatches=diff)
        else:
            if not rels:
                assert obj[0].get_section_by_name('.rela'+obj[2].name) is None
            records[v] = base['placed'](obj, v, rels, img, fs, dyn)
    assert tables.keys() == VTABLES.keys() and len(records) == 10
    rec = records.pop(VA)
    rec['unwind'] = base['unwind'](root, rec['frame'], img, tools)
    rec['source_offset'] = 0
    return rec, [records[k] for k in sorted(records)], tables


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = old['pretty'].image_tools(blob)
    rec, helpers, tables = compare('a', img, fs, tools)
    assert (rec, helpers, tables) == compare('b', img, fs, tools)
    caller, pc = 0x497abe0, 0x497b94e
    assert target.callers(img, fs, VA) == [caller]
    ins = {i.address: i for i in prior['instructions'](img, fs, caller)}
    assert ins[pc].mnemonic == 'call' and ins[pc].operands[0].imm == VA
    assert ins[pc-11].op_str == 'rsi, [rsp + 0x118]'
    rec['caller'] = dict(frame=fs.range_of(caller), pc=pc, setup=img.read(pc-31, 36).hex())
    src, dst = bytes.fromhex(rec['source_hex']), bytes.fromhex(rec['target_hex'])
    rels = rec['relocations']
    mask = {i for r in rels for i in range(r['offset'], r['offset']+4)}
    assert len(src) == N and len(rels) == 23 and len(mask) == 92 and min(mask) >= 16
    copies = [v for v in fs.starts if img.read(v, 16) == src[:16] and fs.range_of(v)['end'] == v+N
              and all(i in mask or x == y for i, (x, y) in enumerate(zip(src, img.read(v, N))))]
    assert copies == [VA]
    assert all(img.read(VA+i, N) != dst for i in (-1, 1))
    for i, field in enumerate(rels):
        wrong = rels.copy()
        wrong[i] = dict(field, symbol_va=field['symbol_va']+1)
        assert lib['place'](VA, src, wrong) != dst
    linked = lib['place'](VA, src, rels)
    for bit in range(N*8):
        changed = bytearray(dst)
        changed[bit//8] ^= 1 << (bit % 8)
        assert changed != linked
    print(hex(VA), rec['result']['raw_equal_bytes'], '/', N, 'raw,', len(rels),
          'placements,', N*8, 'single-bit changes rejected, unique equal shape')
    print(rec['instructions'], 'instructions, LSDA bytes', len(rec['unwind']['lsda'])//2)
    bad = contents(objects('warm')[0])
    assert len(bad) == 1123
    print('without cold hint', len(bad), 'bytes')
    for h in helpers:
        print(hex(h['start']), len(h['source_hex'])//2, 'bytes, residuals', len(h.get('mismatches', [])))
    doc = dict(target_sha256=target.SHA256, records=[rec], helpers=helpers,
               tables=tables, control=dict(source_hex=bad.hex(), **row['hashes'](bad, dst)), copies=copies)
    for name, data in [('bodies.bin', src), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
