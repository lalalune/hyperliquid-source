"""RE-001 #3906. Rebuild the actual helper symbols reached by the byte-map caller. MIT."""
import io
import json
from pathlib import Path
import sys
import struct
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PARENT = Path('research/work-items/RE-001-node115-l1map-byte-put')
sys.path[:0] = [str(PARENT), 'tools']
import census as parent
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NEXT = (4, '10dying_next', 0x3907b70)
CLEANUP = (9, 'panic_in_cleanup', 0x64df4c0)
FREE = (9, '_rjem_sdallocx', 0x64df4a0)
CONVERT = 0x3daa110
SEARCH = 0x4556d70
ROLES = {
    CONVERT: [(9, '12handle_error', 0x64df498), (9, '_rjem_malloc', 0x64df480),
              NEXT, NEXT, (4, 'do_reserve_and_handle', 0x43bd910),
              NEXT, CLEANUP, NEXT, FREE, parent.RESUME, CLEANUP, NEXT, parent.RESUME, CLEANUP],
    SEARCH: [],
}


def ring(defs, name, read, frames):
    """Locate the unequal insert_mut extent. Never use this diagnostic for byte credit."""
    va = 0x4548df0
    obj, sym, sec = defs[name]
    if not ('10insert_mut' in name and sym['st_value'] == 0):
        raise AssertionError()
    source = sec.data()
    target = read(va, frames[va]['end'] - va)
    if not (len(source) == sym['st_size'] == 268 and len(target) == 269):
        raise AssertionError()
    roles = [(4, '4grow', 0x64eacb8), (4, '9wrap_copy', 0x45740a0),
             (4, '9wrap_copy', 0x45740a0), (2, 'anon.', 0x7d3dad),
             (2, 'anon.', 0x648f368), (9, 'panic_fmt', 0x64df6b8)]
    refs = obj.get_section_by_name('.rela' + sec.name)
    names, fields = [], []
    offsets = [45, 120, 183, 246, 253, 264]
    for r, (kind, role, dest), off in zip(refs.iter_relocations(), roles, offsets, strict=True):
        sn = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym']).name
        if not (role in sn and (r['r_offset'], r['r_info_type'], r['r_addend']) == (off, kind, -4)):
            raise AssertionError()
        names.append(sn)
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4))
        if not (source[off:off+4] == bytes(4)):
            raise AssertionError()
        if not (parent.rel(target, off+1, va)+4 == dest):
            raise AssertionError()
    if not (names[1] == names[2]):
        raise AssertionError()
    if not (not parent.equal(va, target, source, fields, [r[2] for r in roles])):
        raise AssertionError()
    if not (defs[names[3]][2].data() == read(0x7d3dad, 19) == b'index out of bounds'):
        raise AssertionError()
    unit, _, loc = defs[names[4]]
    if not (loc.data()[8:] == read(0x648f370, 16) == struct.pack('<QII', 94, 2431, 9)):
        raise AssertionError()
    ref, = unit.get_section_by_name('.rela' + loc.name).iter_relocations()
    if not ((ref['r_offset'], ref['r_info_type'], ref['r_addend']) == (0, 1, 0)):
        raise AssertionError()
    path = unit.get_section_by_name('.symtab').get_symbol(ref['r_info_sym'])
    if not (unit.get_section(path['st_shndx']).data()[path['st_value']:path['st_value']+94] == read(0x44f0e9, 94)):
        raise AssertionError()
    if not (source[44:45] == b'\xe8' and target[44:46] == b'\xff\x15'):
        raise AssertionError()
    decoder = parent.capstone.Cs(parent.capstone.CS_ARCH_X86, parent.capstone.CS_MODE_64)
    decoder.detail = True
    def decode(code):
        insns = list(decoder.disasm(code, 0))
        if not (sum(i.size for i in insns) == len(code)):
            raise AssertionError()
        return insns
    left, right = decode(source), decode(target)
    branches = []
    for a, b in zip(left, right, strict=True):
        if not (a.mnemonic == b.mnemonic):
            raise AssertionError()
        if not (a.address + (a.address > 44) == b.address):
            raise AssertionError()
        if a.address in (0x10, 0x27):
            if not (a.mnemonic in ('ja', 'jne') and a.bytes[:a.imm_offset] == b.bytes[:b.imm_offset]):
                raise AssertionError()
            if not (int(a.op_str, 16) + 1 == int(b.op_str, 16)):
                raise AssertionError()
            branches.append([a.address, a.op_str, b.op_str])
        elif a.mnemonic in ('call', 'lea') and a.address + a.size - 4 in offsets:
            if a.address != 44:
                if not (a.bytes[:-4] == b.bytes[:-4]):
                    raise AssertionError()
        else:
            if not (a.bytes == b.bytes):
                raise AssertionError()
    if not (len(branches) == 2):
        raise AssertionError()
    print(hex(va), 'extent mismatch 268/269, grow E8 vs FF15, crossing branches', branches)
    return dict(frame=frames[va], symbol=name, source=source.hex(), target_sha256=parent.sha(target),
                fields=fields, symbols=names, target_operands=[r[2] for r in roles],
                branch_offsets=branches, comparison='extent mismatch, diagnostic only')


def compare(build, caller, read, frames):
    functions, defs = build
    obj, sym, body = functions['update']
    if not (sym.name == caller['symbol']):
        raise AssertionError()
    start = caller['start']
    if not (frames[start] == caller['frame']):
        raise AssertionError()
    fields, names = parent.extract(obj, body, parent.TARGETS[start][-1], read, defs)
    if not (fields == caller['relocations'] and names == caller['symbols']):
        raise AssertionError()
    if not (parent.sha(body.data()) == caller['source_body_sha256']):
        raise AssertionError()
    if not (parent.equal(start, read(start, body.data_size), body.data(), fields, caller['destinations'])):
        raise AssertionError()
    bound = {}
    for name, dest in zip(names, caller['destinations'], strict=True):
        if not (bound.setdefault(name, dest) == dest):
            raise AssertionError()
    result = []
    for va, roles in ROLES.items():
        i = caller['destinations'].index(va)
        name = names[i]
        field = fields[i]
        if not (field['kind'] == 4 and body.data()[field['offset']-1] == 0xe8):
            raise AssertionError()
        obj, sym, section = defs[name]
        if not (sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0):
            raise AssertionError()
        frame = frames[va]
        code = section.data()
        if not (frame['end'] - va == len(code) == sym['st_size']):
            raise AssertionError()
        if not (section['sh_flags'] & 4):
            raise AssertionError()
        target = read(va, len(code))
        reloc, symbols = parent.extract(obj, section, roles, read, defs)
        destinations = [r[2] for r in roles]
        for s, d in zip(symbols, destinations, strict=True):
            if not (bound.setdefault(s, d) == d):
                raise AssertionError()
            if d == NEXT[2]:
                if not (s == names[1] == names[6]):
                    raise AssertionError()
        def matches(image, addresses=destinations):
            return parent.equal(va, image, code, reloc, addresses)
        if not (matches(target) and not matches(target[:-1]) and not matches(target + b'\0')):
            raise AssertionError()
        if not (not matches(read(va + 1, len(code)))):
            raise AssertionError()
        for j in range(len(code)):
            damaged = bytearray(target)
            damaged[j] ^= 1
            if not (not matches(damaged)):
                raise AssertionError()
        if va == CONVERT:
            swapped = destinations.copy()
            swapped[0], swapped[1] = swapped[1], swapped[0]
            if not (not matches(target, swapped)):
                raise AssertionError()
        cfi = unwind(obj, sym, frame, read)
        raw = sum(x == y for x, y in zip(code, target, strict=True))
        site = start + field['offset'] - 1
        print(hex(site), '->', hex(va), 'raw', raw, '/', len(code), 'outside fields',
              len(code) - 4 * len(reloc), 'rejected shift, unequal lengths, bit flips', len(code))
        result.append(dict(site=site, frame=frame, symbol=name, source=code.hex(),
                           source_sha256=parent.sha(code), target_sha256=parent.sha(target),
                           raw_equal=raw, fields=reloc, destinations=destinations, symbols=symbols,
                           unwind=cfi))
    if not (caller["destinations"][4] == 0x4548df0):
        raise AssertionError()
    return result, ring(defs, names[4], read, frames)


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (parent.sha(image) == SHA == parent.SHA):
        raise AssertionError()
    print('RE-001 #3906 node #115', SHA)
    elf = ELFFile(io.BytesIO(image))
    frames = {f['start']: f for f in eh_frame_records(image)[1]}
    text = elf.get_section_by_name('.text')
    for va in ROLES:
        if not (text['sh_addr'] <= va < frames[va]['end'] <= text['sh_addr'] + text.data_size):
            raise AssertionError()
    def read(va, size):
        offset, = elf.address_offsets(va, size)
        return image[offset:offset+size]
    dyn = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    slots = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4c0: 0x1680cab,
             0x64df4a0: 0x635de30, 0x64efa28: 0x5cad7b0, 0x64eacb8: 0x4561050,
             0x648f368: 0x44f0e9, 0x64df6b8: 0x1680e80}
    for slot, dest in slots.items():
        r = dyn[slot]
        if not ((r['r_info_type'], r['r_info_sym'], r['r_addend']) == (8, 0, dest)):
            raise AssertionError()
        print('RELATIVE', hex(slot), hex(dest))
    for dest in (NEXT[2], 0x43bd910):
        if not (dest in frames):
            raise AssertionError()
    stub = read(0x63f0a50, 6)
    if not (stub[:2] == b'\xff\x25' and parent.rel(stub, 2, 0x63f0a50)+4 == 0x64ee178):
        raise AssertionError()
    jump, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
             if r['r_offset'] == 0x64ee178]
    if not (jump['r_info_type'] == 7 and jump['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(jump['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
    data = (PARENT / 'census.json').read_bytes()
    caller, = json.loads(data)['records']
    if not (caller['start'] == 0x3cd8900):
        raise AssertionError()
    parent.run(['rustc', '+1.95.0', '-Vv'])
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        a, b = [compare(parent.build(Path(tmp) / sub), caller, read, frames)
                for sub in ('first', 'second')]
    if not (a == b):
        raise AssertionError()
    doc = dict(target_sha256=SHA, parent_sha256=parent.sha(data), records=a[0], mismatch=a[1])
    saved = HERE / 'helpers.json'
    raw = (json.dumps(doc, indent=2) + '\n').encode()
    if '--write' in sys.argv:
        saved.write_bytes(raw)
    if not (raw == saved.read_bytes()):
        raise AssertionError()
    print('Two builds equal. Swapped allocation bindings rejected.', parent.sha(raw))


def unwind(obj, sym, frame, read):
    data = obj.get_section_by_name('.eh_frame').data()
    table = obj.get_section_by_name('.symtab')
    refs = {r['r_offset']: table.get_symbol(r['r_info_sym'])
            for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()}
    loc, = [off for off, s in refs.items() if s['st_shndx'] == sym['st_shndx']]
    src = parent.record(data, loc-8)
    co = loc-4-struct.unpack_from('<I', src, 4)[0]
    cie = parent.record(data, co)
    tc = parent.record(read(frame['cie'], 64), 0)
    dest = parent.record(read(frame['fde'], 256), 0)
    if not (parent.rel(dest, 8, frame['fde']) == frame['start']):
        raise AssertionError()
    if not (dest[12:17] == src[12:17]):
        raise AssertionError()
    lsda = b''
    if frame['lsda']:
        if not (refs[co+19].name == 'DW.ref.rust_eh_personality'):
            raise AssertionError()
        if not (parent.rel(tc, 19, frame['cie']) == 0x64efa28):
            raise AssertionError()
        if not (tc[:19] == cie[:19] and tc[23:] == cie[23:]):
            raise AssertionError()
        if not (src[16] == 4 and parent.rel(dest, 17, frame['fde']) == frame['lsda']):
            raise AssertionError()
        section = obj.get_section(refs[loc+9]['st_shndx'])
        if not (section.name == '.gcc_except_table.' + sym.name):
            raise AssertionError()
        lsda = section.data()
        if not (len(lsda) == 64 and read(frame['lsda'], len(lsda)) == lsda):
            raise AssertionError()
        pos = 21
    else:
        if not (tc == cie and src[16] == 0):
            raise AssertionError()
        pos = 17
    # Only trailing DW_CFA_nop alignment can vary between object and link.
    n = min(len(src), len(dest))
    if not (src[pos:n] == dest[pos:n] and not any(src[n:] + dest[n:])):
        raise AssertionError()
    print('CFI equal, FDE lengths', len(src), len(dest), 'LSDA', lsda.hex() or 'absent')
    return dict(source_fde=src.hex(), target_fde=dest.hex(), source_cie=cie.hex(),
                target_cie=tc.hex(), lsda=lsda.hex())


if __name__ == '__main__':
    main()
