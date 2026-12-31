"""RE-006 #3915. Compare the central fill-priority helper to authenticated #115 bytes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone as cs
from capstone import x86_const as reg
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import x86_115 as x
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '7f21f18d2f99514a8d8d5c84635931ecb883bada'
RUST = ['rustc', '+1.95.0', '--edition=2021']
OPTIONS = ['--crate-name', 'priority', '--crate-type=lib', '-Copt-level=3',
           '-Coverflow-checks=yes', '-Crelocation-model=pie', '-Ccodegen-units=16',
           '-Csave-temps', '-Cllvm-args=-inline-threshold=70']
ROOT_ENTRY, SCALE, SEARCH = 0x2bc0050, 0x4217e60, 0x45547e0
SYMBOL = 'fill_priority'
ID = 'node115-ob-inlinedmaker-priority-2bc0050'
SHARD = ROOT / 'research/byte-windows/ob-inlinedmaker-priority.json'
PERSONALITY = 0x64efa28
SLOTS = {0x64e7168: 0x3c49360, 0x64e7810: 0x3c49220, 0x64e7858: 0x63f08e0,
         0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab, 0x64dfaf8: 0x63efec0,
         0x64df830: 0x1680c10}
# Field offset, ELF type, object name fragment, target destination or GOT slot.
# Offsets/destinations manually transcribed from the two complete disassemblies.
ERROR, LOOKUP = 'priority..Error$GT$', 'priority..LookupFailure$GT$'
LAYOUT = {
    ROOT_ENTRY: [
        (0x056, 4, ERROR, 0x2c94f00),
        (0x117, 4, 'VecDeque$LT$T$C$A$GT$16binary_search_by', SEARCH),
        (0x15b, 9, 'spot_price', 0x64e7168),
        (0x1a6, 4, LOOKUP, 0x44e0810),
        (0x1e4, 4, ERROR, 0x2c94f00),
        (0x20c, 4, ERROR, 0x2c94f00),
        (0x222, 9, 'spot_quote', 0x64e7810),
        (0x238, 4, '17scale_div_rounded', SCALE),
        (0x255, 2, '.LCPI', 0x458cd0), (0x25d, 2, '.LCPI', 0x4590b8),
        (0x274, 2, '.LCPI', 0x451210), (0x27c, 2, '.LCPI', 0x450170),
        (0x292, 9, 'ceil', 0x64e7858),
        (0x29e, 2, '.LCPI', 0x459010), (0x2ac, 2, '.LCPI', 0x459090),
        (0x2ba, 2, '.LCPI', 0x459090), (0x2ce, 2, '.LCPI', 0x459360),
        (0x2ef, 2, '.LCPI', 0x458d58),
        (0x32e, 2, '.rodata.', 0x7d3212),
        (0x335, 2, '.data.rel.ro.', 0x648c5f8),
        (0x33c, 2, '.data.rel.ro.', 0x648b990),
        (0x34c, 9, 'result13unwrap_failed', 0x64df6a0),
        (0x35b, 4, LOOKUP, 0x44e0810),
        (0x363, 4, '_Unwind_Resume', 0x63f0a50),
        (0x369, 9, 'panic_in_cleanup', 0x64df4c0),
    ],
    SCALE: [
        (0x04d, 9, '__udivti3', 0x64dfaf8),
        (0x114, 2, '.data.rel.ro.', 0x6476a48),
        (0x11a, 9, 'option13unwrap_failed', 0x64df830),
        (0x121, 2, '.data.rel.ro.', 0x64768d8),
        (0x127, 9, 'option13unwrap_failed', 0x64df830),
    ],
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def digest(buf):
    return sha256(buf).hexdigest()


def read(img, addr, n):
    at = img.offset(addr)
    assert img.offset(addr + n - 1) == at + n - 1
    return img.blob[at:at+n]


def body(img, addr):
    return read(img, addr, img.exact_fde(addr)[1] - addr)


def dis(data, va):
    rows = list(MD.disasm(data, va))
    assert sum(i.size for i in rows) == len(data)
    addresses = {i.address for i in rows}
    for i in rows:
        if i.mnemonic.startswith('j'):
            assert i.operands[0].type == reg.X86_OP_IMM and i.operands[0].imm in addresses
    return rows


def relas(elf, section):
    table = elf.get_section_by_name('.rela' + section.name)
    if not table:
        return []
    assert table['sh_type'] == 'SHT_RELA' and elf.get_section(table['sh_info']).name == section.name
    syms = elf.get_section(table['sh_link'])
    result = []
    for r in table.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        name = sym.name or elf.get_section(sym['st_shndx']).name
        result.append(dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'],
                           symbol=name, value=sym['st_value']))
    return result


def compiler_frame(elf, sec):
    # Same ELF layout method as RE-006-i3915-callers/compare.py.
    frames = elf.get_section_by_name('.eh_frame')
    buf, fields = frames.data(), relas(elf, frames)
    links = [(r['offset'], r['kind'], r['addend'], r['symbol']) for r in fields]
    pc, = [offset for offset, k, add, sym in links if (k, add, sym) == (2, 0, sec.name)]
    fde = pc - 8
    n, delta, initial, size, aug = struct.unpack_from('<IIIIB', buf, fde)
    assert initial == 0 and size == sec.data_size
    cie = fde + 4 - delta
    length = struct.unpack_from('<I', buf, cie)[0]
    table = b''
    if sec.name == '.text.' + SYMBOL:
        lsda = elf.get_section_by_name('.gcc_except_table.' + SYMBOL)
        assert aug == 4 and (pc+9, 2, 0, lsda.name) in links and not relas(elf, lsda)
        assert (cie+19, 2, 0, 'DW.ref.rust_eh_personality') in links
        slot = elf.get_section_by_name('.data.DW.ref.rust_eh_personality')
        person, = relas(elf, slot)
        assert person == dict(offset=0, kind=1, addend=0, symbol='rust_eh_personality', value=0)
        table = lsda.data()
    else:
        assert aug == 0
    return (buf[cie:cie+4+length], buf[fde:fde+4+n], table)


def frames(img, fde, generated):
    common, frame, table = map(bytearray, generated)
    at, cie, lsda = fde['fde'], fde['cie'], fde['lsda']
    size = struct.unpack('<I', read(img, at, 4))[0]
    assert len(frame)-4-size in (0, 4) and not any(frame[4+size:])
    assert frame[8:12] == bytes(4)
    struct.pack_into('<IIi', frame, 0, size, at+4-cie, fde['start']-at-8)
    if lsda:
        assert len(common) == 32 and common[19:23] == frame[17:21] == bytes(4)
        struct.pack_into('<i', common, 19, PERSONALITY-cie-19)
        struct.pack_into('<i', frame, 17, lsda-at-17)
        assert table and read(img, lsda, len(table)) == table
    assert read(img, cie, len(common)) == common and read(img, at, size+4) == frame[:size+4]
    return dict(**fde, source_cie=generated[0].hex(), source_fde=generated[1].hex(),
                placed_cie=common.hex(), placed_fde=frame[:size+4].hex(), lsda_data=table.hex())


def extract(path):
    subprocess.run(RUST + OPTIONS + ['lib.rs', '--out-dir', str(path)], check=True, cwd=HERE)
    found, aux = {}, {}
    for file in sorted(path.glob('priority.priority.*.rcgu.o')):
        with file.open('rb') as fh:
            elf = ELFFile(fh)
            assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64'
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                name = sym.name
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                if name == SYMBOL or '17scale_div_rounded' in name:
                    addr = ROOT_ENTRY if name == SYMBOL else SCALE
                    assert addr not in found and sec.name == '.text.' + name
                    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
                    fields = relas(elf, sec)
                    data = {}
                    for r in fields:
                        if r['kind'] != 2:
                            continue
                        raw_sym, = [s for s in syms.iter_symbols()
                                    if isinstance(s['st_shndx'], int) and
                                    (s.name or elf.get_section(s['st_shndx']).name) == r['symbol']]
                        obj = elf.get_section(raw_sym['st_shndx'])
                        at = raw_sym['st_value']
                        links = relas(elf, obj)
                        data[r['offset']] = (obj.data()[at:], links)
                    found[addr] = (sec.data(), fields, compiler_frame(elf, sec), data)
                elif any(word in name for word in ('16binary_search_by', ERROR, LOOKUP)):
                    assert name not in aux
                    aux[name] = (sec.data(), relas(elf, sec))
    assert set(found) == set(LAYOUT)
    return found, aux


def inspect_object(img, field, token, dest, operand_size, refs):
    data, links = refs[field]
    if token == '.LCPI':
        assert operand_size in (8, 16) and not links
        assert data[:operand_size] == read(img, dest, operand_size)
        return dict(pool_hex=data[:operand_size].hex())
    if dest == 0x7d3212:
        msg = read(img, dest, 43)
        assert msg == data[:43] and not links
        return dict(message=msg.decode())
    if dest == 0x648c5f8:
        assert read(img, dest, 32) == data == struct.pack('<QQQQ', 0, 112, 16, 0)
        assert [(e['offset'], e['kind'], e['addend']) for e in links] == [(0, 1, 0), (24, 1, 0)]
        assert LOOKUP in links[0]['symbol'] and 'Debug' in links[1]['symbol']
        assert (img.relative()[dest], img.relative()[dest+24]) == (0x44e0810, 0x46ef6d0)
        return dict(vtable=data.hex(), fields=links, destructor=0x44e0810, formatter=0x46ef6d0)
    assert len(data) == 24 and len(links) == 1 and links[0]['kind'] == 1 and links[0]['offset'] == 0
    location = img.location(dest, img.relative())
    assert location == {
        0x648b990: ('l1/src/dex_registry/clearinghouses.rs', 11, 29),
        0x6476a48: ('l1/src/spot_meta.rs', 1206, 57),
        0x64768d8: ('l1/src/spot_meta.rs', 119, 33),
    }[dest]
    return dict(target_location=location, compiler_location=list(struct.unpack('<QQII', data)[1:]),
                matched_location=False)


def place(img, addr, raw, fields, refs):
    target = body(img, addr)
    assert len(raw) == len(target) and len(fields) == len(LAYOUT[addr])
    decoded = dis(target, addr)
    assert len(decoded) == (193 if addr == ROOT_ENTRY else 88)
    by_field = {}
    for i in decoded:
        if i.mnemonic == 'call' and i.operands[0].type == reg.X86_OP_IMM:
            assert i.imm_size == 4
            by_field[i.address-addr+i.imm_offset] = (4, i.operands[0].imm, i, 0)
        else:
            for o in i.operands:
                if o.type == reg.X86_OP_MEM and o.mem.base == reg.X86_REG_RIP:
                    # 66-prefixed SSE may report disp_size=2 in Capstone 5.
                    # RIP-relative ModRM (00...101) always encodes a disp32.
                    assert i.modrm & 0xc7 == 5 and i.disp_offset + 4 == i.size
                    assert struct.unpack_from('<i', i.bytes, i.disp_offset)[0] == i.disp
                    by_field[i.address-addr+i.disp_offset] = (
                        9 if i.mnemonic == 'call' else 2, i.address+i.size+i.disp, i, o.size)
    assert len(by_field) == len(fields)
    assert sum(i.mnemonic == 'call' for i in decoded) == sum(r['kind'] != 2 for r in fields)
    resolved, applied = [], bytearray(raw)
    for r, (o, k, token, dest) in zip(fields, LAYOUT[addr], strict=True):
        assert (r['offset'], r['kind'], r['addend']) == (o, k, -4)
        assert token in r['symbol'] and raw[o:o+4] == bytes(4)
        observed_kind, actual, insn, width = by_field[o]
        assert (k, dest) == (observed_kind, actual)
        row = dict(site=insn.address, operand=insn.op_str, va=dest)
        if k == 9:
            assert img.relative()[dest] == SLOTS[dest]
            row['resolves_to'] = SLOTS[dest]
        elif k == 2:
            row.update(inspect_object(img, o, token, dest, width, refs))
        struct.pack_into('<i', applied, o, dest + r['addend'] - addr - o)
        resolved.append(row)
    assert bytes(applied) == target
    return resolved, digest(applied)


def must_fail(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError('undetected negative control')


def check_body(img, addr, item, frame):
    raw, fields, unwind, refs = item
    target = body(img, addr)
    bindings, placed = place(img, addr, raw, fields, refs)
    relocs = [dict(**r, width=4) for r in fields]
    stats = byte_progress.compare(raw, target, relocs)
    assert stats['relocation_qualified'] and not stats['raw_equal']
    assert stats['raw_equal_bytes'] == (782 if addr == ROOT_ENTRY else 279)
    # One corruption in each field, plus ordinary code, ownership,
    # addend, record count, symbol identity, constant pool and unwind.
    controls = 0
    for offset in [0, len(raw)-1] + [r['offset'] for r in fields]:
        bad = bytearray(raw)
        bad[offset] ^= 1
        must_fail(place, img, addr, bad, fields, refs)
        controls += 1
    for defect in (dict(offset=1), dict(addend=0), dict(kind=1), dict(symbol='wrong')):
        must_fail(place, img, addr, raw, [dict(fields[0], **defect)] + fields[1:], refs)
        controls += 1
    must_fail(place, img, addr, raw, fields[1:], refs)
    must_fail(place, img, addr, raw[:-1], fields, refs)
    controls += 2
    if addr == ROOT_ENTRY:
        data, tags = refs[0x255]
        modified = {**refs, 0x255: (bytes([data[0] ^ 1]) + data[1:], tags)}
        must_fail(place, img, addr, raw, fields, modified)
        lsda = bytearray(unwind[2])
        lsda[9] ^= 1
        must_fail(frames, img, frame, (*unwind[:2], lsda))
        controls += 2
    frame_info = frames(img, frame, unwind)
    print(hex(addr), len(raw), 'bytes, raw', stats['raw_equal_bytes'], 'equal,',
          stats['equal_non_relocation_bytes'], 'outside', len(fields),
          'RELA fields, negative controls', controls)
    return dict(start=addr, end=addr+len(raw), file_offset=img.offset(addr),
                target_body_sha256=digest(target), source_offset=0,
                source_body_sha256=digest(raw), comparison=stats, frame=frame_info,
                relocations=relocs, bindings=bindings, placed_sha256=placed, controls=controls)


def referents(img, auxiliary):
    assert img.relative()[PERSONALITY] == 0x5cad7b0
    links = {}
    for addr in (*SLOTS.values(), *[0x5cad7b0, 0x46ef6d0, 0x44e0810, 0x2c94f00, SEARCH]):
        raw = body(img, addr)
        links[hex(addr)] = dict(size=len(raw), sha256=digest(raw))
    for name, (local, rels) in auxiliary.items():
        if '16binary_search_by' in name:
            addr = SEARCH
            assert not rels and body(img, addr) == local
        else:
            addr = 0x2c94f00 if ERROR in name else 0x44e0810
            assert len(local) == 56 and len(body(img, addr)) == 0x34a
        links[hex(addr)].update(compiler_symbol=name, compiler_bytes=len(local),
                                compiler_sha256=digest(local), compiler_relas=rels,
                                raw_match=body(img, addr) == local)
    assert links[hex(SEARCH)]['raw_match']
    plt = list(MD.disasm(read(img, 0x63f0a50, 6), 0x63f0a50))[0]
    assert plt.mnemonic == 'jmp' and plt.operands[0].mem.base == reg.X86_REG_RIP
    slot = plt.address + plt.size + plt.disp
    with x.BINARY.open('rb') as f:
        elf = ELFFile(f)
        rec, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                if r['r_offset'] == slot]
        assert rec['r_info_type'] == 7
        assert elf.get_section_by_name('.dynsym').get_symbol(rec['r_info_sym']).name == '_Unwind_Resume'
    callers = []
    for addr, expected in [(0x22efec0, 0x22effa3), (0x2c2e060, 0x2c2e18b)]:
        buf = body(img, addr)
        sites = [i.address for i in dis(buf, addr) if i.mnemonic == 'call'
                 and i.operands[0].type == reg.X86_OP_IMM and i.operands[0].imm == ROOT_ENTRY]
        assert sites == [expected]
        callers.append(dict(start=addr, end=addr+len(buf), call=expected, sha256=digest(buf)))
    return dict(functions=links, callers=callers, slots={hex(k): hex(v) for k,v in SLOTS.items()},
                resume=dict(plt=0x63f0a50, slot=slot, symbol='_Unwind_Resume'),
                personality=dict(slot=PERSONALITY, destination=img.relative()[PERSONALITY]))


def shard(record):
    prefix = HERE.relative_to(ROOT).as_posix()
    return dict(schema_version=1, windows=[dict(
        id=ID, target='node115', component='orderbook',
        label='Central perpetual orderbook fill and resting priority charge (0x2bc0050)',
        start=record['start'], end=record['end'], target_body_sha256=record['target_body_sha256'],
        source_kind='first-party clean-room rebuild',
        boundary_basis='Whole #115 text FDE, two callers, complete Rust STT_FUNC, CIE/FDE/LSDA and 25 ELF RELAs',
        source=dict(path=prefix+'/rebuilt.hex', encoding='hex', offset=0, length=877,
                    body_sha256=record['source_body_sha256']),
        evidence=prefix+'/README.md',
        relocations=dict(path=prefix+'/records.json', pointer=['records', 0, 'relocations'])
    )])


def save(path, data, write):
    if write:
        path.write_bytes(data)
    assert path.read_bytes() == data, str(path)


def encoded(document):
    return (json.dumps(document, indent=1, sort_keys=True) + '\n').encode()


def verify(write=False):
    assert __debug__, 'enable assertions'
    img = x.load_image(expected=SHA)
    print('RE-006 #3915 #115', SHA)
    print('python', sys.version.split()[0], 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    rust = subprocess.check_output(RUST[:2] + ['-vV'], text=True).splitlines()
    print(rust[0], rust[-1])
    print(' '.join(RUST + OPTIONS + ['lib.rs', '--out-dir', '<temporary-directory>']))
    fdes = {r['start']: r for r in eh_frame_records(img.blob, img.sections)[1]
            if r['start'] in LAYOUT}
    assert set(fdes) == set(LAYOUT)
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        built, aux = extract(d / 'first')
        assert (built, aux) == extract(d / 'second')
        print('independent build directories agree on code, RELAs, referenced data and unwind records')
        rec = check_body(img, ROOT_ENTRY, built[ROOT_ENTRY], fdes[ROOT_ENTRY])
        helper = check_body(img, SCALE, built[SCALE], fdes[SCALE])
        refs = referents(img, aux)
        subprocess.run(RUST + ['--cfg', 'test', '-O', '-Coverflow-checks=yes', 'lib.rs',
                               '-o', str(d / 'probe')], cwd=HERE, check=True)
        from cases import verify_fixtures
        cases = verify_fixtures(img, d / 'probe')
    generated = dict(target_sha256=SHA, base=BASE, rustc=rust, records=[rec],
                     corroborating_scale=helper, links=refs, replay=cases)
    registration = shard(rec)
    registry = byte_progress.load_registry(ROOT)
    for row in registry['windows']:
        if row['target'] != 'node115' or row['end'] <= rec['start'] or row['start'] >= rec['end']:
            continue
        assert row == registration['windows'][0], ('overlap', row['id'])
    save(HERE / 'rebuilt.hex', (built[ROOT_ENTRY][0].hex()+'\n').encode(), write)
    save(HERE / 'records.json', encoded(generated), write)
    save(SHARD, encoded(registration), write)
    print('registry interval disjoint from other registered node115 windows')
    print('records.json', digest(encoded(generated)))
    print('shard', digest(encoded(registration)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true', help='regenerate the evidence and feature shard')
    verify(parser.parse_args().write)
