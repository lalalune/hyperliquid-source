"""Static node 115 perp fee quote comparison, RE-004 #3913."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import fees_credit_distribution_115 as target

# Reuse the object/FDE reader in the accompanying tuple comparison.
spec = importlib.util.spec_from_file_location('rate_tuple', HERE.parent / 'RE-004-fees-rate-tuple/census.py')
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)

WINDOW_PREFIX = 'node115-fees-perp-quote-3c15ba0'
QUOTE, ACTIVE, BUILDER, REF, RING = 0x3c15ba0, 0x3c17390, 0x3c154d0, 0x3c15810, 0x4561f70
SYMBOLS = {QUOTE: '12StakeTracker10perp_quote17h', ACTIVE: '12StakeTracker15active_discount17h',
           BUILDER: '12StakeTracker20incremental_discount17h', REF: '12StakeTracker17referrer_fraction17h',
           RING: '21VecDeque$LT$T$C$A$GT$4iter17h'}
SLOTS = {0x64e6da8: ACTIVE, 0x64e9638: BUILDER, 0x64e9640: REF, 0x64e4ea8: 0x4524e40,
         0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df6a0: 0x1680c30, 0x64df4a0: 0x635de30}
LOOKUP, TREE, LOC, REPORT = 0x4716f00, 0x37c6220, 0x646e990, 0x64e4ea8
ONE = 0x4592b0
BIND = {
    ACTIVE: [LOOKUP, TREE, LOC, REPORT],
    BUILDER: [0x453b70, 0x455bb0, 0x4543c0, LOOKUP, LOOKUP, ONE, RING, ONE, TREE, ONE, LOC, REPORT, ONE],
    RING: [],
    TREE: [0x646ebd8, 0x64df830, 0x646aa60, 0x64df830],
}
ROLES = {LOOKUP: '6lookup17h', TREE: '9tree_next17h', RING: '4ring17h',
         LOC: '.data.rel.ro.', REPORT: '15report_overflow17h'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha, *, quote=QUOTE, directory=HERE,
                prefix=WINDOW_PREFIX, label='FeeTracker perpetual quote including trial, builder and referral'):
    row, = records
    assert row['start'] == quote and row['compiled'] != row['end'] - QUOTE
    base = directory.relative_to(ROOT).as_posix()
    data, report = base + '/bodies.bin', base + '/census.json'
    window = dict(id=prefix, target='node115', component='fees', start=quote,
                  end=row['end'], comparison_mode='extent-mismatch',
                  label=label,
                  target_body_sha256=row['target_body_sha256'], evidence=report,
                  source_kind='Rust 1.95.0 indexed fee tracker',
                  boundary_basis='Full .eh_frame FDE versus full STT_FUNC',
                  source=dict(path=data, encoding='binary', offset=0, length=row['compiled'],
                              body_sha256=row['source_body_sha256']))
    return dict(windows=[window], evidence_sha256={data: bodies_sha, report: census_sha})


def trace(img, fs, quote=QUOTE):
    assert quote in (QUOTE, 0x3c16680)
    spot = quote == 0x3c16680
    parents = target.callers(img, fs, quote)
    assert parents == ([0x3c00900, 0x3c11de0] if spot else [0x44859a0, 0x4487fa0])
    sites = [i.address for p in parents for i in reader.instructions(img, fs, p)
             if i.bytes[0] == 0xe8 and i.operands[0].imm == quote and i.mnemonic == 'call']
    assert sites == ([0x3c00a4c, 0x3c11fcb] if spot else [0x4485d69, 0x4488080])
    seq = reader.instructions(img, fs, quote)
    calls, refs = {}, {}
    for i in seq:
        if i.mnemonic == 'call':
            if i.bytes[0] == 0xe8:
                dest = i.operands[0].imm
            else:
                assert i.bytes[:2] == b'\xff\x15'
                dest = i.address + i.size + i.disp
            calls[hex(i.address)] = dest
        elif 'rip' in i.op_str:
            refs[hex(i.address)] = i.address + i.size + i.disp
    assert list(calls.values()) == ([
        LOOKUP, 0x64e6da8, 0x64e6da8, 0x64df498, 0x64df480, 0x64df508, 0x64e9638,
        0x64e6da8, 0x64df6a0, LOOKUP, 0x64e9640, REPORT, REPORT, REPORT, 0x64df498,
        0x64df4a0, 0x63f0a50] if spot else [
        LOOKUP, 0x64e6da8, 0x64df498, 0x64df480, 0x64df508, 0x64e9638,
        0x64e6da8, LOOKUP, 0x64e9640, REPORT, REPORT, 0x64df6a0, 0x64df498,
        0x64df4a0, 0x63f0a50])
    for slot, dest in SLOTS.items():
        assert img.relative(slot) == dest
    assert refs['0x3c16b85' if spot else '0x3c15f4e'] == 0x459510 and img.f64(0x459510) == 100000.
    scales = [(0x4593d0, 5.)] if spot else [(0x4593e0, 0.1), (0x459490, 0.5)]
    for va, value in [*scales, (ONE, 1.),
                      (0x459808, -2.**63), (0x459360, 2.**63)]:
        assert va in refs.values() and img.f64(va) == value
    assert img.read(0x63f0a50, 6) == bytes.fromhex('ff2522d70f00')
    for table, slot, kind, label in [('.rela.dyn', 0x64df508, 6, 'memcpy'),
                                      ('.rela.plt', 0x64ee178, 7, '_Unwind_Resume')]:
        va, _, size, _ = img.sec[table]
        info, = [code for addr, code, add in struct.iter_unpack('<QQq', img.read(va, size))
                 if addr == slot and add == 0]
        assert info & 0xffffffff == kind
        sym = img.sec['.dynsym'][0] + (info >> 32) * 24
        name = img.sec['.dynstr'][0] + struct.unpack('<I', img.read(sym, 4))[0]
        assert img.read(name, len(label)+1) == label.encode() + bytes(1)
    locations = {}
    for addr, file, line in [(0x64935f8, 'impl_ntl', 70), (0x64765d0, 'mod', 833),
                             (0x6476588, 'mod', 847), (LOC, 'impl_ntl', 682)]:
        path = 'l1/src/qtys/' + file + '.rs'
        assert addr in refs.values() or addr == LOC
        assert struct.unpack('<QII', img.read(addr+8, 16)) == (len(path), line, 1)
        assert img.read(img.relative(addr), len(path)) == path.encode()
        locations[hex(addr)] = [path, line, 1]
    assert img.read(0x7bc44d, 43) == b'called `Result::unwrap()` on an `Err` value'
    return dict(callers=parents, sites=sites, calls=calls, data=refs, locations=locations,
                relative_slots=SLOTS)


def compare(elf, sym, img, fs, va, offset):
    sec = elf.get_section(sym['st_shndx'])
    raw = sec.data()
    assert sec.name == '.text.' + sym.name and sym['st_value'] == 0 and len(raw) == sym['st_size']
    frame = fs.range_of(va)
    assert frame['start'] == va
    dst = img.read(va, frame['end'] - va)
    exact = va in BIND and (va != TREE or len(raw) == len(dst))
    assert (len(raw) == len(dst)) == exact
    unwind = reader.unwind(elf, sym, frame, img, exact)
    table = elf.get_section_by_name('.gcc_except_table.' + sym.name)
    if table:
        unwind['object_table'] = table.data().hex()
    if va in (QUOTE, 0x3c16680):
        pos = frame["fde"] + 17
        lsda = pos + struct.unpack('<i', img.read(pos, 4))[0]
        assert img.read(lsda, 3) == bytes.fromhex('ffff01')
        count, length = target.uleb(img.read(lsda+3, 8), 0)
        unwind.update(target_lsda_va=lsda, target_table=img.read(lsda, 3+length+count).hex())
    fields = []
    rel = elf.get_section_by_name('.rela' + sec.name)
    syms = elf.get_section_by_name('.symtab')
    placed = bytearray(raw)
    for j, r in enumerate(rel.iter_relocations() if rel else []):
        off, kind = r['r_offset'], r['r_info_type']
        s = syms.get_symbol(r['r_info_sym'])
        name = s.name or elf.get_section(s['st_shndx']).name
        assert raw[off:off+4] == bytes(4) and r['r_addend'] == -4 and kind in (2, 4, 9)
        field = dict(offset=off, kind=kind, symbol=name, addend=-4)
        if exact:
            addr = BIND[va][j]
            if va == TREE and addr == 0x64df830:
                assert kind == 9 and 'option13unwrap_failed' in name
                assert img.relative(addr) == 0x1680c10
                field['slot_target'] = 0x1680c10
            elif va == TREE:
                assert kind == 2 and s['st_size'] == 24 and s['st_value'] == 0
                loc = elf.get_section(s['st_shndx'])
                assert loc.data() == bytes(8) + img.read(addr+8, 16)
                link, = elf.get_section_by_name('.rela'+loc.name).iter_relocations()
                assert (link['r_offset'], link['r_info_type'], link['r_addend']) == (0, 1, 0)
                path = syms.get_symbol(link['r_info_sym'])
                at = path['st_value']
                length, line, column = struct.unpack('<QII', loc.data()[8:])
                text = elf.get_section(path['st_shndx']).data()[at:at+length]
                assert text == img.read(img.relative(addr), length)
                assert text.endswith(b'/library/alloc/src/collections/btree/navigate.rs')
                field['location'] = [text.decode(), line, column, img.relative(addr)]
            elif addr in ROLES:
                assert ROLES[addr] in name
                assert kind == (2 if addr == LOC else 9 if addr == REPORT else 4)
            else:
                width = 8 if addr == ONE else 16
                start = s['st_value']
                assert kind == 2
                assert elf.get_section(s['st_shndx']).data()[start:start+width] == img.read(addr, width)
            struct.pack_into('<i', placed, off, addr-va-off-4)
            field['target_va'] = addr
        fields.append(field)
    row = dict(**frame, offset=offset, compiled=len(raw), symbol=sym.name,
               target_hex=dst.hex(), source_body_sha256=digest(raw), target_body_sha256=digest(dst),
               fields=fields, unwind=unwind)
    if exact:
        assert len(fields) == len(BIND[va]) and placed == dst
        row['raw_equal'] = sum(x == y for x,y in zip(raw,dst))
        for i in range(len(raw)):
            placed[i] ^= 1
            assert placed != dst
            placed[i] ^= 1
    return row, raw


def inspect(img, fs, build, quote=QUOTE):
    spot = quote == 0x3c16680
    path_name = 'work/spot-quote' if spot else 'work/perp-quote'
    labels = {quote: '12StakeTracker10spot_quote17h' if spot else SYMBOLS[QUOTE],
              **{k:v for k,v in SYMBOLS.items() if k != QUOTE}}
    found = {}
    symbols = {}
    for path in sorted((ROOT/path_name/build).glob('*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            symbols[sym.name] = elf, sym
            for va, label in labels.items():
                if label in sym.name:
                    assert va not in found
                    found[va] = elf, sym
    rows, data = [], bytearray()
    for va in labels:
        row, raw = compare(*found[va], img, fs, va, len(data))
        rows.append(row)
        data.extend(raw)
    for va in [ACTIVE, BUILDER, REF]:
        symbol = found[va][1].name
        assert sum(r['symbol'] == symbol for r in rows[0]['fields']) == (2 + spot if va == ACTIVE else 1)
    for dest, label in [(LOOKUP, 'IndexMap'), (TREE, 'btree..map..Iter'), (RING, '4ring')]:
        entry, = {r['symbol'].removeprefix('.text.') for row in rows[1:3]
                  for r in row['fields'] if r['target_va'] == dest}
        elf, sym = symbols[entry]
        section = elf.get_section(sym['st_shndx'])
        if dest == RING:
            assert section.data() == img.read(RING, 102)
            rows[-1]['ring_symbol'] = entry
            continue
        assert section.data() == bytes.fromhex('e900000000')
        rel, = elf.get_section_by_name('.rela'+section.name).iter_relocations()
        assert (rel['r_offset'], rel['r_info_type'], rel['r_addend']) == (1, 4, -4)
        name = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym']).name
        assert label in name
        row, raw = compare(*symbols[name], img, fs, dest, len(data))
        row['forwarder'] = dict(symbol=entry, body=section.data().hex(), offset=1, kind=4, addend=-4)
        rows.append(row)
        data.extend(raw)
    return rows, bytes(data)


def main():
    data = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(data))
    img = target.Image(data)
    fs = target.Fdes(img)
    xrefs = trace(img, fs)
    rows, bodies = inspect(img, fs, 'a')
    assert (rows,bodies) == inspect(img, fs, 'b')
    print('Two builds agree. Quote sites', *map(hex, xrefs['sites']))
    for r in rows:
        end = r['end']
        print(hex(r['start']), hex(end), r['compiled'], 'vs', end-r['start'],
              len(r['fields']), 'RELA', r.get('raw_equal','unmatched'))
    result = dict(target_sha256=target.SHA256, records=rows[:1], helpers=rows[1:], xrefs=xrefs)
    for name, blob in [('bodies.bin', bodies), ('census.json', (json.dumps(result,indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes() == blob, name


if __name__ == '__main__':
    main()
