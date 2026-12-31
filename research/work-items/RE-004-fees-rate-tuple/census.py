"""RE-004 #3913. Follow FeeRateMapSerde from its #115 callers through tuple end."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import fees_credit_distribution_115 as target

WINDOW_PREFIX = 'node115-fees-rate-tuple-'
OWN, REF = 0x52f6ef0, 0x52f88e0
F64, BORROW = 0x4e38010, 0x4e380c0
END, BEND = 0x5325140, 0x5324f50
RES, GROW = 0x5963a10, 0x5963650
COPY, FREE, UNWIND = 0x64df508, 0x64df4a0, 0x63f0a50
# Target call destinations, in disassembly order including cold paths.
CALLS = {
    OWN: [F64, END] + [RES]*8,
    REF: [BORROW]*5 + [BEND, GROW, RES, GROW, RES],
    F64: [RES, RES],
    BORROW: [GROW, GROW, RES, RES],
    END: [0x57cf350, 0x57cee80, COPY, FREE, FREE, RES, FREE, UNWIND],
    BEND: [0x57cefb0, 0x57ceba0, GROW, RES, FREE, COPY, FREE, FREE, UNWIND],
    RES: [0x64df498, GROW, 0x64df498],
    GROW: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
}
LABELS = {
    F64: 'write_f64', BORROW: 'write_f64', END: 'SerializeTuple$GT$3end',
    BEND: 'SerializeTuple$GT$3end', RES: 'do_reserve_and_handle', GROW: 'finish_grow',
    0x57cf350: 'write_bin_len', 0x57cefb0: 'write_bin_len', 0x57cee80: 'write_array_len',
    0x57ceba0: 'write_array_len', COPY: 'memcpy', FREE: '_rjem_sdallocx', UNWIND: '_Unwind_Resume',
    0x64df498: 'handle_error', 0x64df580: '_rjem_rallocx', 0x64df588: '_rjem_realloc',
    0x64df590: '_rjem_mallocx', 0x64df480: '_rjem_malloc',
}
SLOTS = {FREE: 0x635de30, 0x64df498: 0x141e264, 0x64df580: 0x635a790, 0x64df588: 0x635a7a0,
         0x64df590: 0x63577f0, 0x64df480: 0x6355830}
PARENTS = {OWN: [0x54961f0, 0x5497ae0, 0x5499a20], REF: [0x5496770, 0x54981f0, 0x549a430, 0x56795d0]}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix + '/census.json', prefix + '/bodies.bin'
    windows = []
    for r, va in zip(records, (OWN, REF), strict=True):
        assert r['start'] == va and r['end'] != va + r['compiled']
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), target='node115', component='fees',
            dependency='vendored-crates', comparison_mode='extent-mismatch',
            label='rmp-serde FeeRateMapSerde tuple into ' + ('owned' if va == OWN else 'borrowed') + ' Vec',
            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0',
            boundary_basis='Complete #115 FDE and complete post-LTO serialize_newtype_struct STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['offset'],
                        length=r['compiled'], body_sha256=r['source_body_sha256']),
            evidence=evidence))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def instructions(img, fs, addr):
    frame = fs.range_of(addr)
    assert frame['start'] == addr
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    seq = list(cs.disasm(img.read(addr, frame['end']-addr), addr))
    assert seq[-1].address + seq[-1].size == frame['end']
    return seq


def xrefs(img, fs, va):
    assert target.callers(img, fs, va) == PARENTS[va]
    rows = []
    for parent in PARENTS[va]:
        seq = instructions(img, fs, parent)
        for j, i in enumerate(seq):
            if i.mnemonic != 'call' or i.bytes[0] != 0xe8 or i.operands[0].imm != va:
                continue
            pre = seq[j-5:j]
            lea = pre[0]
            assert lea.bytes[:3] == b'\x48\x8d\x15' and lea.address + 7 + lea.disp == 0x929be6
            assert pre[3].bytes == bytes.fromhex('b90f000000') and pre[2].op_str.startswith('r8, ')
            rows.append(dict(parent=fs.range_of(parent), site=i.address, source=pre[2].op_str,
                             setup=img.read(lea.address, i.address+5-lea.address).hex()))
    assert len(rows) == (4 if va == OWN else 5)
    return rows


def edges(img, fs, va):
    seq = instructions(img, fs, va)
    calls = []
    for i in seq:
        if i.mnemonic != 'call':
            continue
        if i.bytes[0] == 0xe8:
            dest = i.operands[0].imm
            assert dest == UNWIND or fs.range_of(dest)['start'] == dest
        else:
            assert i.bytes[:2] == b'\xff\x15'
            dest = i.address + 6 + i.disp
            assert dest == COPY or img.relative(dest) == SLOTS[dest]
        calls.append(dict(site=i.address, destination=dest, label=LABELS[dest]))
    assert [r['destination'] for r in calls] == CALLS[va]
    if va in PARENTS:
        assert sum(i.op_str.endswith(', 0x94') for i in seq) == 2
        assert sum(i.mnemonic == 'bswap' for i in seq) == (3 if va == OWN else 0)
        assert any(i.mnemonic == 'cmp' and i.op_str == 'byte ptr [r14 + ' +
                   ('0x1c' if va == OWN else '0xc') + '], 2' for i in seq)
        load, = [i for i in seq if i.mnemonic == 'lea' and 'rip' in i.op_str]
        assert load.address + 7 + load.disp == 0x9205ed
        tag = va + (37 if va == OWN else 41)
        assert img.read(tag,8) == b'_ExtStru' and img.read(tag+18,2) == b'ct'
        base = 'r8' if va == OWN else 'r15'
        reads = [i.disp for i in seq if i.mnemonic in ('mov', 'movsd') and
                 ('qword ptr [' + base) in i.op_str]
        assert reads == [0, 0, 8, 16, 24]
    elif va in (F64, BORROW):
        assert sum(i.op_str.endswith(', 0xcb') for i in seq) == 1
        assert sum(i.mnemonic == 'bswap' for i in seq) == 1
    return calls


def unwind(elf, sym, frame, img, exact):
    data = elf.get_section_by_name('.eh_frame').data()
    syms = elf.get_section_by_name('.symtab')
    rel, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
            if syms.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx']]
    assert rel['r_info_type'] == 2 and rel['r_addend'] == 0
    start = rel['r_offset'] - 8
    size, ptr = struct.unpack_from('<II', data, start)
    raw = data[start:start+size+4]
    va = frame['fde']
    dst = img.read(va, 4+int.from_bytes(img.read(va, 4), 'little'))
    assert struct.unpack_from('<I', raw, 12)[0] == sym['st_size']
    out = dict(object_fde=raw.hex(), target_fde=dst.hex())
    if not exact:
        return out
    assert raw[12:16] == dst[12:16] and raw[8:12] == bytes(4)
    if raw[16] == 4:
        assert dst[16] == 4 and raw[17:21] == bytes(4)
        lsda = va + 17 + struct.unpack_from('<i', dst, 17)[0]
        table = elf.get_section_by_name('.gcc_except_table.' + sym.name).data()
        assert img.read(lsda, len(table)) == table
        assert raw[21:].rstrip(b'\0') == dst[21:].rstrip(b'\0')
        out.update(lsda=lsda, table=table.hex())
    else:
        assert raw[16] == 0 and raw[16:] == dst[16:] and raw[:4] == dst[:4]
        cie = start+4-ptr
        other = va+4-struct.unpack_from('<I', dst, 4)[0]
        assert data[cie:cie+24] == img.read(other, 24)
        out.update(cie=data[cie:cie+24].hex())
    return out


def extract(build, img, fs):
    directory = ROOT / 'work/fees-rate-tuple' / build / 'out/release/deps'
    found = {}
    for path in sorted(directory.glob('*.hl_node115_stake_rmp.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        syms = elf.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            sec = elf.get_section(sym['st_shndx'])
            if not sec.name.startswith('.text.'):
                continue
            name = sym.name
            for va in CALLS:
                role = LABELS.get(va, 'serialize_newtype_struct')
                length = {OWN:425, REF:487}.get(va, fs.range_of(va)['end'] - va)
                if role not in name or sym['st_size'] != length:
                    continue
                assert va not in found and sym['st_value'] == 0 and len(sec.data()) == length
                found[va] = elf, sym, sec
    assert found.keys() == CALLS.keys()
    records, helpers, bodies = [], [], b''
    for va in CALLS:
        elf, sym, sec = found[va]
        syms = elf.get_section_by_name('.symtab')
        raw = sec.data()
        frame = fs.range_of(va)
        dst = img.read(va, frame['end'] - va)
        calls = edges(img, fs, va)
        actual = []
        for rel in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
            ref = syms.get_symbol(rel['r_info_sym'])
            name = ref.name
            if not name:
                name = elf.get_section(ref['st_shndx']).name
            off = rel['r_offset']
            assert rel['r_addend'] == -4 and raw[off:off+4] == bytes(4)
            actual.append(dict(offset=off, kind=rel['r_info_type'], symbol=name, addend=-4))
        row = dict(start=va, end=frame['end'], frame=frame, target_hex=dst.hex(),
                   source_body_sha256=sha(raw), target_body_sha256=sha(dst), symbol=sym.name,
                   compiled=len(raw), calls=calls, object_fields=actual,
                   unwind=unwind(elf, sym, frame, img, va not in PARENTS))
        if va in PARENTS:
            assert len(raw) != len(dst)
            names = [x['symbol'] for x in actual]
            assert names.count(found[END if va == OWN else BEND][1].name) == 1
            assert found[RES][1].name in names
            if va == REF:
                assert names.count(found[BORROW][1].name) == 4 and found[GROW][1].name in names
            else:
                assert len(set(names[:4])) == 1 and 'serialize_element' in names[0]
            row.update(xrefs=xrefs(img, fs, va), offset=len(bodies))
            bodies += raw
            records.append(row)
            continue
        placed = bytearray(raw)
        for field, call in zip(actual, calls, strict=True):
            d = call['destination']
            i = field['offset']
            assert call['site'] + (2 if d == COPY or d in SLOTS else 1) == va+i
            assert field['kind'] == (9 if d == COPY or d in SLOTS else 4)
            assert LABELS[d] in field['symbol']
            if d in found:
                assert field['symbol'] == found[d][1].name
            struct.pack_into('<i', placed, i, d-va-i-4)
            field.update(destination=d)
        assert placed == dst
        for i in range(len(placed)):
            placed[i] ^= 1
            assert placed != dst
            placed[i] ^= 1
        row.update(source_hex=raw.hex(), raw_equal=sum(x == y for x,y in zip(raw, dst)))
        helpers.append(row)
    return records, helpers, bodies


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    assert img.read(0x929be6, 15) == b'FeeRateMapSerde'
    assert img.read(0x9205ed, 21) == b'expected i8 and bytes'
    with (ROOT / target.BINARY).open('rb') as f:
        elf = ELFFile(f)
        rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
        assert rel['r_info_type'] == 6 and rel['r_addend'] == 0
        symbols = elf.get_section_by_name('.dynsym')
        assert symbols.get_symbol(rel['r_info_sym']).name == 'memcpy'
        assert img.read(UNWIND, 6) == bytes.fromhex('ff2522d70f00')
        slot = UNWIND + 6 + struct.unpack('<i', img.read(UNWIND+2,4))[0]
        jump, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                 if r['r_offset'] == slot]
        assert slot == 0x64ee178 and jump['r_info_type'] == 7 and jump['r_addend'] == 0
        assert symbols.get_symbol(jump['r_info_sym']).name == '_Unwind_Resume'
    records, helpers, data = extract('a', img, fs)
    assert (records, helpers, data) == extract('b', img, fs)
    print('Two builds agree. No aligned comparison for unequal extents.')
    for row in records:
        print(hex(row['start']), row['compiled'], 'vs', row['end']-row['start'],
              'sites', ' '.join(hex(s['site']) for s in row['xrefs']))
    for h in helpers:
        print(hex(h['start']), h['raw_equal'], '/', h['compiled'], 'raw,',
              len(h['object_fields']), 'bindings,', h['compiled'], 'low-bit changes rejected')
    print('Six RELATIVE slots, memcpy GLOB_DAT, _Unwind_Resume JUMP_SLOT, four CIEs, six frame programs and two LSDAs checked')
    doc = dict(target_sha256=target.SHA256, records=records, helpers=helpers, slots=SLOTS)
    for name, content in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin',data)]:
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(content)
        assert (HERE / name).read_bytes() == content


if __name__ == '__main__':
    main()
