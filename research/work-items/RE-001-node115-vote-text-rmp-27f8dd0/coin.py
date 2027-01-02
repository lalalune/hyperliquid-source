"""RE-001 #3906. Fourth buffered text visitor in the optional-text family."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
from fde_extents import eh_frame_records
import census

spec = importlib.util.spec_from_file_location('optional', HERE.parent / 'RE-001-foundation-optional-text-281be30/census.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
START = 0x27f8dd0
DEST = [0x64df480, 0x64df498, 0x21e9a00, 0x64e6528, m.FREE, m.FREE, 0x2dacee0,
        0x5f7454, 0x18bdb30, 0x277c0d0, 0x277d7d0, m.RESUME, 0x277d7d0, m.RESUME]
SIBLING = DEST.copy()
SIBLING[2], SIBLING[3], SIBLING[6] = 0x21edbb0, 0x64e6670, 0x2da67e0


def compare(root, t, frames, decoder):
    build = m.functions(root)

    def visitor(key, text):
        name, = [s for s in build if all(k in s for k in
                 ('4Rows', key, 'visit_seq', '15SeqDeserializer', 'rmp_serde'))
                 and ('4Text' if '4Text' in s else '6Option' if '6Option' in s else 'String') == text]
        return m.lookup(build, name)

    obj, sym, sec = visitor('4Coin', '4Text')
    sibling, other, twin = visitor('3Key', '4Text')
    code = sec.data()
    size = frames[START]['end']-START
    if not (size == len(code) == 680 and twin.data() == code and other.name != sym.name):
        raise AssertionError()
    target, alt = t.read(START, size), t.read(m.RMP, size)
    if not (frames[m.RMP]['end'] == m.RMP+size and alt != target):
        raise AssertionError()
    plain = visitor('3Key', 'String')[2].data()
    opt = visitor('3Key', '6Option')[2].data()
    if not (len(opt) == 685):
        raise AssertionError()
    if not ([i for i, (x, y) in enumerate(zip(plain, code, strict=True)) if x != y] == [0x1c2]):
        raise AssertionError()
    if not (code[0x1c2] == 0x7e and plain[0x1c2] == 0x74):
        raise AssertionError()
    print('plain JE vs JLE at', hex(START+0x1c2), m.sha(plain), 'Option', len(opt), m.sha(opt))
    offsets = m.operands(decoder, code, START)
    if not (offsets == m.operands(decoder, target, START)):
        raise AssertionError()
    fields, names, helpers = [], [], {}

    def refs(o, section):
        table = o.get_section_by_name('.symtab')
        for r in o.get_section_by_name('.rela'+section.name).iter_relocations():
            ref = table.get_symbol(r['r_info_sym'])
            yield r, ref, ref.name or o.get_section(ref['st_shndx']).name

    sibling_names = []
    for off, kind, role, slot, local, old in zip(offsets, m.KINDS, m.ROLES, DEST,
                                                  refs(obj, sec), refs(sibling, twin), strict=True):
        r, ref, name = local
        for entry in (r, old[0]):
            if not ((entry['r_offset'], entry['r_info_type'], entry['r_addend']) == (off, kind, -4)):
                raise AssertionError()
        if not (role in name and role in old[2]):
            raise AssertionError()
        names.append(name)
        sibling_names.append(old[2])
        fields.append(dict(offset=off, kind=kind, width=4, addend=-4))
        addr = m.SLOTS.get(slot, slot)
        print(hex(off), kind, role, hex(slot), hex(addr))
        if role == 'rodata':
            if not (obj.get_section(ref['st_shndx']).data() == t.read(slot, 13) == b'duplicate key'):
                raise AssertionError()
        if role in ('next_element_seed', 'custom'):
            if not ('rmp_serde' in name):
                raise AssertionError()
        if role in ('grow_one', 'from_unique_rows', 'next_element_seed'):
            if not ('4Coin' in name and '3Key' in old[2] and '4Text' in name):
                raise AssertionError()
        if role.startswith('drop'):
            if not ('3Key' in name and '4Text' in name):
                raise AssertionError()
        if role in ('grow_one', 'from_unique_rows', 'next_element_seed', 'custom') or role.startswith('drop'):
            if role not in helpers:
                helpers[role] = m.helper(build, name.removeprefix('.text.'), addr, t.read, frames, obj, ref)
    if not ([i for i, x in enumerate(names) if x != sibling_names[i]] == [2, 3, 6]):
        raise AssertionError()
    if not (names[10] == names[12]):
        raise AssertionError()
    for role in ('grow_one', 'custom', 'drop_in_placeI'):
        if not (not helpers[role]['diff']):
            raise AssertionError()
    if not (m.prior.equal(START, target, code, fields, DEST)):
        raise AssertionError()
    if not (m.prior.equal(m.RMP, alt, code, fields, SIBLING)):
        raise AssertionError()
    if not (not m.prior.equal(START, target, code, fields, SIBLING)):
        raise AssertionError()
    if not (not m.prior.equal(m.RMP, alt, code, fields, DEST)):
        raise AssertionError()
    for i in (2, 3, 6):
        changed = DEST.copy()
        changed[i] = SIBLING[i]
        if not (not m.prior.equal(START, target, code, fields, changed)):
            raise AssertionError()
    for bad in (target[:-1], target+b'\0', t.read(START-1, size), t.read(START+1, size), alt):
        if not (not m.prior.equal(START, bad, code, fields, DEST)):
            raise AssertionError()
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not m.prior.equal(START, bad, code, fields, DEST)):
            raise AssertionError()
    print('rejected shifts, extent changes, 680 low-bit changes and binding swaps at 2, 3, 6')
    unwind = m.unwind(obj, sym, frames[START], t.read)
    result = census.byte_progress.compare(code, target, fields)
    if not (result['relocation_qualified']):
        raise AssertionError()
    print(hex(START), size, result['raw_equal_bytes'], result['equal_non_relocation_bytes'])
    symbol, = census.demangle([sym.name])
    return code, dict(start=START, end=START+size, offset=0, component='foundation', dependency=None,
                      symbol=symbol, body_sha256=m.sha(code), target_body_sha256=m.sha(target),
                      references=names, destinations=DEST, relocations=fields, helpers=helpers,
                      cfi=unwind, exception_table=unwind['lsda'], **result)


def main():
    if not (__debug__):
        raise AssertionError()
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = census.Target()
    if not (m.sha(t.raw) == m.SHA == census.SHA):
        raise AssertionError()
    print('node115', m.SHA)
    frames = {f['start']: f for f in eh_frame_records(t.raw)[1]}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    m.dispatch(decoder, t.read, frames)
    for slot, addr in m.SLOTS.items():
        if not (t.rel[slot] == addr):
            raise AssertionError()
    for pc, dst in [(0x21e9b75, 0x2121af0), (0x21e9c73, 0x200cd60), (0x2dad036, 0x23b07e0)]:
        if not (t.read(pc, 1) == b'\xe8' and m.rel(t.read(pc, 5), 1, pc)+4 == dst):
            raise AssertionError()
        print(hex(pc), 'calls', hex(dst))
    elf = m.ELFFile(m.io.BytesIO(t.raw))
    slot = m.rel(t.read(m.RESUME, 6), 2, m.RESUME)+4
    if not (t.read(m.RESUME, 2) == b'\xff\x25' and slot == 0x64ee178):
        raise AssertionError()
    r, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == slot]
    if not (r['r_info_type'] == 7 and not r['r_addend']):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
    a, b = args.root / '2', args.root / '3'
    if not (not a.samefile(b)):
        raise AssertionError()
    code, w = compare(a, t, frames, decoder)
    if not ((code, w) == compare(b, t, frames, decoder)):
        raise AssertionError()
    doc = dict(target_sha256=m.SHA, windows_total=1, bytes_total=len(code),
               raw_equal_bytes=w['raw_equal_bytes'], windows=[w])
    for name, data in [('bodies.bin', code), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, m.sha(data))
    census.HERE = HERE
    census.verify()


if __name__ == '__main__':
    main()
