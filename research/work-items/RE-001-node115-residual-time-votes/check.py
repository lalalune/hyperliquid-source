"""RE-001 #3929. Rmp-serde ValueState decoder with 32 and 12 byte map rows."""
import io
import json
from pathlib import Path
import struct
import sys
from hashlib import sha256

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import byte_progress
import unwind_compare_115 as unwind
import vaults_registry_i3925 as registry

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
VA = 0x30cbcf0
SIZE = 5464
TABLE = 0x688a48
EDGES = [int(v, 16) for v in (HERE/'edges.txt').read_text(encoding="utf-8").splitlines()]
SLOTS = {0x64e4b08: 0x34005e0, 0x64df4a0: 0x635de30, 0x64dfca8: 0x16815e0,
         0x64df848: 0x1681e40, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
KEYS = {0x796429: b'vks', 0x79642c: b'hvs'}


def sha(b):
    return sha256(b).hexdigest()


def extract(root, image):
    unit, = (root/'x86_64-unknown-linux-gnu/release/deps').glob(
        'alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.00.rcgu.o.rcgu.o')
    data = unit.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    syms = elf.get_section_by_name('.symtab')
    sym, = [s for s in syms.iter_symbols() if s['st_size'] == SIZE and
            all(x in s.name for x in ('9any_inner', '10ValueState', '9___Visitor',
                                      '7Address', '7NoVoter', '4Time'))]
    idx = sym['st_shndx']
    assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
    code = elf.get_section(idx)
    assert code.data_size == SIZE and code.name == '.text.'+sym.name
    body = code.data()
    fields = []
    known = {}
    rels = elf.get_section_by_name('.rela'+code.name)
    assert rels['sh_info'] == idx and rels.num_relocations() == len(EDGES) == 76
    for r, dest in zip(rels.iter_relocations(), EDGES, strict=True):
        off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
        s = syms.get_symbol(r['r_info_sym'])
        name = s.name or elf.get_section(s['st_shndx']).name
        assert kind in (2, 4, 9)
        if s['st_value']:
            pos, size = s['st_value'], s['st_size']
            literal = elf.get_section(s['st_shndx']).data()[pos:pos+size]
            assert kind == 2 and size and literal == image.data[dest:dest+size], (dest, literal)
        assert body[off:off+4] == bytes(4) and add == (896 if off == 0xef else -4)
        base = dest-add-4
        assert known.setdefault(name, base) == base
        if dest in KEYS:
            assert elf.get_section(s['st_shndx']).data() == KEYS[dest]
        if dest in (TABLE, TABLE+900):
            assert name == '.rodata.'+sym.name and base == TABLE
        fields.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=name, destination=dest))
    for i, tag in [(6, '7NoVoter'), (7, '7Address'), (8, '7Address'), (22, '7NoVoter')]:
        assert all(t in fields[i]['symbol'] for t in (tag, '4Time', '4Rows'))
    assert '9visit_seq' in fields[21]['symbol'] and '15SeqDeserializer' in fields[21]['symbol']
    assert fields[21]['destination'] == 0x2ffcd40 and fields[21]['offset'] == 0x94b
    table = elf.get_section_by_name('.rela.rodata.'+sym.name)
    assert table.num_relocations() == 243
    offsets = []
    for i, r in enumerate(table.iter_relocations()):
        assert r['r_offset'] == 4*i and r['r_info_type'] == 2
        assert syms.get_symbol(r['r_info_sym'])['st_shndx'] == idx
        part = 0 if i < 225 else 900
        offset = r['r_addend'] - (4*i-part)
        assert 0 <= offset < SIZE
        offsets.append(VA+offset-(TABLE+part))
    return sym.name, body, fields, struct.pack('<243i', *offsets), unwind.Object(data).frame(idx, 0)


def check(a, b):
    image = unwind.load_target()
    digest = sha(image.data)
    assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    ledger = Path('research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv')
    row, = [l.split('\t') for l in ledger.read_text(encoding="utf-8").splitlines() if l.startswith(hex(VA)+'\t')]
    assert not row[-1] and int(row[1], 16) == VA+SIZE
    first = extract(a, image)
    assert first == extract(b, image)
    name, body, fields, tables, frame = first
    target = image.frame(VA)
    assert target['range'] == SIZE and unwind.cause(frame, target) == 'equal'
    raw = image.body(VA, SIZE)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    parents = [(0x32c9790, 0x32c9983), (0x375c2c0, 0x375c3cf)]
    for parent, site in parents:
        buf = image.body(parent, image.frame(parent)['range'])
        assert (site, 5, 'call', hex(VA)) in md.disasm_lite(buf, parent)
    ins = {pc: (op, args) for pc, _, op, args in md.disasm_lite(raw, VA)}
    assert ins[0x30cc1ab] == ('shl', 'rax, 2')
    assert ins[0x30cc1af] == ('lea', 'rsi, [rax + rax*2]')
    assert ins[0x30cc1b5][0] == 'call'
    assert image.data[TABLE:TABLE+972] == tables
    for i in range(243):
        bad = bytearray(tables)
        bad[i*4] ^= 1
        assert image.data[TABLE:TABLE+972] != bad
    for dest, key in KEYS.items():
        assert image.data[dest:dest+3] == key
    assert image.slots[0x6464de0] == '0x79760b'
    assert image.data[0x79760b:0x79760b+33] == b'struct ValueState with 2 elements'
    assert image.slots[0x64624e8] == '0x5c4f180'
    assert struct.unpack_from('<QQQ', image.data, 0x64624d0-8192) == (0, 16, 8)
    placed = bytearray(body)
    for f in fields:
        off, dest, kind = f['offset'], f['destination'], f['kind']
        if kind == 9:
            assert image.slots[dest] == hex(SLOTS[dest]) and SLOTS[dest] in image.fdes
            f['resolved'] = SLOTS[dest]
        if kind == 4:
            assert ins[VA+off-1] == ('call', hex(dest))
            assert dest in image.fdes or (dest == 0x63f0a50 and f['symbol'] == '_Unwind_Resume')
        struct.pack_into('<i', placed, off, dest-VA-off-4)
    assert placed == raw and placed != raw[:-1] and placed != image.body(VA+1, SIZE)
    for i in range(SIZE):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert bad != placed
    stats = byte_progress.compare(body, raw, fields)
    assert stats['relocation_qualified']
    print('node #115', digest)
    print(hex(VA), hex(VA+SIZE), stats['raw_equal_bytes'], 'raw,', stats['non_relocation_bytes'],
          'outside fields, 76 placements, equal unwind and 225+18 jump table entries')
    print('two builds agree, 5464 code and 243 table mutations rejected')
    return dict(target_sha256=digest, start=VA, end=VA+SIZE, callers=parents, symbol=name,
                source_sha256=sha(body), target_body_sha256=sha(raw), relocations=fields,
                table_va=TABLE, tables_sha256=sha(tables), compiled_frame=frame, target_frame=target,
                comparison=stats), body


if __name__ == '__main__':
    assert __debug__ and sys.argv[3:] in ([], ['--register'])
    doc, body = check(Path(sys.argv[1]), Path(sys.argv[2]))
    path = str(HERE/'comparison.json')
    files = {Path(path): (json.dumps(doc, default=bytes.hex, indent=2)+'\n').encode(), HERE/'body.bin': body}
    if sys.argv[3:]:
        assert HERE.parent == Path('research/work-items')
        key = 'node115-residual-time-votes-30cbcf0'
        for w in registry.load()['windows']:
            if w['target'] == 'node115' and VA < w['end'] and VA+SIZE > w['start']:
                assert w['id'] == key
        window = dict(id=key, component='foundation', dependency='vendored-crates', target='node115',
                      start=VA, end=VA+SIZE, target_body_sha256=doc['target_body_sha256'],
                      label='rmp-serde any_inner ValueState<Address, NoVoter, Time> layout (0x30cbcf0)',
                      boundary_basis='Complete #115 FDE and post-LTO STT_FUNC with matching unwind',
                      source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0 ValueState layout probe',
                      source=dict(path=str(HERE/'body.bin'), offset=0, length=SIZE, encoding='binary',
                                  body_sha256=sha(body)), evidence=path,
                      relocations=dict(path=path, pointer=['relocations']))
        for p, data in files.items():
            p.write_bytes(data)
        registry.upsert_windows([window], shard='research/byte-windows/dep-vendored-crates-06.json',
                                evidence={str(p): sha(b) for p, b in files.items()})
    else:
        for p, data in files.items():
            assert p.read_bytes() == data
