"""MIT. RE-001 static Linux node #115 L1Map Content visitors."""
import importlib.util
import io
import json
import struct
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    'text_rows', Path('research/work-items') / 'RE-001-foundation-optional-text-281be30/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
sha, rel, prior = base.sha, base.rel, base.prior
functions, lookup, unwind = base.functions, base.lookup, base.unwind
operands, helper = base.operands, base.helper
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not (base.SHA == SHA):
    raise AssertionError()

WINDOW_PREFIX = 'node115-foundation-oracle-objects-'
RMP, JSON = 0x278e8f0, 0x2794d60
TARGETS = [RMP, JSON]
FREE, RESUME = 0x64df4a0, 0x63f0a50
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, FREE: 0x635de30,
         0x64e65a8: 0x43bc2f0, 0x64efa28: 0x5cad7b0, 0x642b818: 0x5e6c37,
         0x642bdd8: 0x5e8395}
BINDINGS = [0x64df480, 0x64df498, 0x64e65a8, 0x21e6c70, FREE, FREE, 0x2da2310,
            0x5f7454, 0x18bdb30, 0x277ade0, 0x277b800, RESUME, 0x277b800, RESUME]
KINDS = [9, 9, 9, 4, 9, 9, 4, 2, 4, 4, 4, 4, 4, 4]
ROLES = ['_rjem_malloc', 'handle_error', 'grow_one', 'next_entry_seed',
         '_rjem_sdallocx', '_rjem_sdallocx', 'from_unique_rows', 'rodata',
         'custom', 'drop_in_placeT', 'drop_in_placeI', '_Unwind_Resume',
         'drop_in_placeI', '_Unwind_Resume']


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a = r['start']
        windows.append(dict(
            id=WINDOW_PREFIX+f'{a:x}', target='node115', component='foundation',
            label='L1Map consuming Content map visitor, reference oracle changes, ' + ('MessagePack' if a == RMP else 'JSON'),
            start=a, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                        length=r['end']-a, body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 layout model of 72-byte rows, string-like key unresolved',
            boundary_basis='Complete #115 FDE and ThinLTO FUNC, caller, destinations, CFI and LSDA checked.',
            evidence=doc, relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def compare(root, read, frames, decoder):
    build = functions(root)
    rows = {}
    for name in build:
        if all(s in name for s in ['4Rows', '3Key', 'visit_map', 'MapDeserializer']):
            if not ('6Change' in name):
                raise AssertionError()
            model = 'text' if '4Text' in name else 'option' if '6Option' in name else 'plain'
            codec = 'rmp_serde' if 'rmp_serde' in name else 'serde_json'
            if not (codec in name and (codec, model) not in rows):
                raise AssertionError()
            rows[codec, model] = name
    if not (len(rows) == 6):
        raise AssertionError()
    records, blob = [], b''
    for start in TARGETS:
        codec = 'rmp_serde' if start == RMP else 'serde_json'
        bindings = BINDINGS.copy()
        if start == JSON:
            bindings[3], bindings[8] = 0x21e2bb0, 0x2e322d0
        guard = 0x212 if start == RMP else 0x1f2
        obj, sym, sec = lookup(build, rows[codec, 'text'])
        print(hex(start), sym.name)
        frame = frames[start]
        target = read(start, frame['end']-start)
        code = sec.data()
        if not (len(code) == len(target) == (776 if start == RMP else 733)):
            raise AssertionError()
        offsets = operands(decoder, target, start)
        if not (offsets == operands(decoder, code, start)):
            raise AssertionError()
        control = lookup(build, rows[codec, 'plain'])[2].data()
        option = lookup(build, rows[codec, 'option'])[2].data()
        if not (len(option) == (799 if start == RMP else 736)):
            raise AssertionError()
        if not ([i for i, (a, b) in enumerate(zip(code, control, strict=True)) if a != b] == [guard]):
            raise AssertionError()
        if not (code[guard] == 0x7e and control[guard] == 0x74):
            raise AssertionError()
        print('controls', len(option), sha(option), 'plain JE vs JLE at', hex(guard), sha(control))
        table = obj.get_section_by_name('.symtab')
        refs = obj.get_section_by_name('.rela'+sec.name)
        fields, helpers, names = [], {}, []
        for off, kind, r, dest, role in zip(offsets, KINDS, refs.iter_relocations(), bindings, ROLES, strict=True):
            if not ((off, kind, -4) == (r['r_offset'], r['r_info_type'], r['r_addend'])):
                raise AssertionError()
            ref = table.get_symbol(r['r_info_sym'])
            name = ref.name or obj.get_section(ref['st_shndx']).name
            if not (role in name):
                raise AssertionError((role, name))
            names.append(name)
            fields.append(dict(offset=off, width=4, addend=-4, kind=kind))
            addr = SLOTS.get(dest, dest)
            print(hex(off), kind, role, hex(dest), hex(addr))
            if role == 'rodata':
                if not (obj.get_section(ref['st_shndx']).data() == read(dest, 13) == b'duplicate key'):
                    raise AssertionError()
            if role in ('next_entry_seed', 'custom'):
                if not (codec in name):
                    raise AssertionError()
            if role in ('grow_one', 'from_unique_rows', 'next_entry_seed') or role.startswith('drop'):
                if not ('3Key' in name and '4Text' in name):
                    raise AssertionError()
            if role in ('grow_one', 'from_unique_rows', 'next_entry_seed', 'custom') or role.startswith('drop'):
                if role not in helpers:
                    helpers[role] = helper(build, name.removeprefix('.text.'), addr, read, frames, obj, ref)
        if not (names[10] == names[12]):
            raise AssertionError()
        if not (helpers['custom']['diff'] == []):
            raise AssertionError()
        if start == JSON:
            if not (helpers['next_entry_seed']['diff'] == []):
                raise AssertionError()
            if not ([r[2] for r in helpers['next_entry_seed']['fields']][:3] == [0x211eb80, 0x21d8eb0, 0x2062270]):
                raise AssertionError()
        for key in ("grow_one", "drop_in_placeI"):
            if not (helpers[key]["diff"] == []):
                raise AssertionError()
        if not ([r[2] for r in helpers["drop_in_placeI"]["fields"]] == [FREE, FREE]):
            raise AssertionError()
        if not ([r[2] for r in helpers["grow_one"]["fields"]] == [0x43bd550, 0x64df498]):
            raise AssertionError()
        if not (prior.equal(start, target, code, fields, bindings)):
            raise AssertionError()
        masked = {off+i for off in offsets for i in range(4)}
        def layout(b):
            return all(b[j] == code[j] for j in range(len(code)) if j not in masked)
        peers = [p for p, f in frames.items() if f['end']-p == len(code)
                 and layout(read(p, len(code)))]
        print('equal outside fields', list(map(hex, peers)))
        if not (peers == [start]):
            raise AssertionError()
        differences = [i for i, (x, y) in enumerate(zip(code, target)) if x != y]
        for bad in (target[:-1], target+b'\xcc', read(start+1, len(code))):
            if not (not prior.equal(start, bad, code, fields, bindings)):
                raise AssertionError()
        for index in (3, 8):
            bad = bytearray(target)
            off = fields[index]['offset']
            alternate = {0x21e6c70: 0x21e2bb0, 0x21e2bb0: 0x21e6c70,
                         0x18bdb30: 0x2e322d0, 0x2e322d0: 0x18bdb30}[bindings[index]]
            struct.pack_into('<i', bad, off, alternate-start-off-4)
            if not (not prior.equal(start, bad, code, fields, bindings)):
                raise AssertionError()
            print('rejected sibling', hex(off), hex(alternate))
        for j in range(8*len(target)):
            bad = bytearray(target)
            bad[j//8] ^= 1 << (j%8)
            if not (not prior.equal(start, bad, code, fields, bindings)):
                raise AssertionError()
        cfi = unwind(obj, sym, frame, read)
        raw = sum(x == y for x, y in zip(code, target))
        print('raw', raw, '/', len(code), 'equal outside fields', len(code)-56,
              'size, shift and all single-bit mutations rejected')
        records.append(dict(start=start, end=frame['end'], frame=frame, symbol=sym.name,
                            raw_difference_offsets=differences, raw_equal=raw, source_offset=len(blob), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), relocations=fields, destinations=bindings,
                            references=names, unwind=cfi, helpers=helpers,
                            plain=control.hex(), option=option.hex()))
        blob += code
    return blob, records


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    sys.path.insert(0, 'tools')
    from fde_extents import eh_frame_records
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print('RE-001 #3906 Linux x86-64 node #115', SHA, sys.version.split()[0],
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    prior.run(['rustc', '+1.95.0', '-Vv'])
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    frames = {f['start']: f for f in eh_frame_records(image)[1]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    dyn = {r['r_offset']: r for sec in ('.rela.dyn', '.rela.plt')
           for r in elf.get_section_by_name(sec).iter_relocations()}
    for slot, addr in SLOTS.items():
        r = dyn[slot]
        if not (r['r_info_type'] == 8 and not r['r_info_sym'] and r['r_addend'] == addr):
            raise AssertionError()
        print('RELATIVE', hex(slot), hex(addr))
    stub = read(RESUME, 6)
    if not (stub[:2] == b'\xff\x25' and rel(stub, 2, RESUME)+4 == 0x64ee178):
        raise AssertionError()
    r = dyn[0x64ee178]
    if not (r['r_info_type'] == 7 and r['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    for start in TARGETS:
        if not (text['sh_addr'] <= start < frames[start]['end'] <= text['sh_addr'] + text.data_size):
            raise AssertionError()
    decoder.detail = True
    for a, site, dest in [
        (0x2872b10, 0x28749d2, 0x2181100),
        (0x2181100, 0x21815da, 0x2124520), (0x2181100, 0x2181f3b, 0x2124520),
        (0x2124520, 0x2124563, 0x1fcc080), (0x2124520, 0x21245c1, 0x1fcc080),
        (0x2124520, 0x212460c, 0x1fcc080),
        (0x1fcc080, 0x1fcc1c6, RMP), (RMP, 0x278e9f1, 0x21e6c70),
        (0x21e6c70, 0x21e6d21, 0x2121af0), (0x21e6c70, 0x21e6d45, 0x2100f20),
        (0x213e700, 0x213ebde, 0x2125830),
        (0x2125830, 0x2125880, 0x1fda8d0), (0x2125830, 0x21258e7, 0x1fda8d0),
        (0x2125830, 0x2125937, 0x1fda8d0), (0x1fda8d0, 0x1fdaa57, JSON),
        (JSON, 0x2794e64, 0x21e2bb0), (0x21e2bb0, 0x21e2c60, 0x211eb80),
        (0x21e2bb0, 0x21e2c9e, 0x2062270),
        (0x1fcc080, 0x1fcc106, 0x281e590),
        (0x21ef360, 0x21ef4c2, 0x2121af0), (0x21ef360, 0x21ef5c2, 0x2100f20),
        (0x2100f20, 0x21016b9, 0x200c700), (0x2100f20, 0x2101720, 0x200ce60),
        (0x2100f20, 0x2101a52, 0x200cd60), (0x2100f20, 0x2101b85, 0x200bdf0),
        (0x2100f20, 0x2101eb8, 0x200bdf0), (0x200cd60, 0x200cdb9, 0x2121af0),
        (0x200cd60, 0x200cdde, 0x2121af0),
    ]:
        if not (a <= site <= frames[a]['end']-5):
            raise AssertionError()
        i = list(decoder.disasm(read(a, site+5-a), a))[-1]
        if not (i.address == site and i.bytes[0] == 0xe8 and rel(i.bytes, 1, site)+4 == dest):
            raise AssertionError()
        print('caller', hex(a), hex(site), i.bytes.hex(), hex(dest))
    # Resolve the sequence length error's expected-type argument and
    # map duplicate branches independently of the compiled visitor.
    def lea(a, off):
        ins, = decoder.disasm(read(a+off, 7), a+off)
        if not (ins.mnemonic == 'lea' and 'rip' in ins.op_str):
            raise AssertionError()
        return ins.address+ins.size+ins.disp

    parent = b'struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements'
    if not (lea(0x2181100, 0x616) == 0x642bdd8):
        raise AssertionError()
    if not (read(0x5e8395, len(parent)) == parent):
        raise AssertionError()
    if not (struct.unpack('<Q', read(0x642bde0, 8))[0] == len(parent)):
        raise AssertionError()
    print('parent descriptor', hex(0x642bdd8), parent)
    a = 0x2100f20
    if not (lea(a, 0x12c) == 0x642b818):
        raise AssertionError()
    desc = b'struct UnvalidatedReferenceOracleConfigChange with 5 elements'
    if not (read(0x5e6c37, len(desc)) == desc):
        raise AssertionError()
    if not (struct.unpack('<Q', read(0x642b820, 8))[0] == len(desc)):
        raise AssertionError()
    print('descriptor', hex(lea(a, 0x12c)), desc)
    for site, label in [(0x213ece7, parent), (0x206238a, desc)]:
        ptr = lea(site, 0)
        r = dyn[ptr]
        if not (r['r_info_type'] == 8 and not r['r_info_sym']):
            raise AssertionError()
        if not (read(ptr+8, 8) == struct.pack('<Q', len(label))):
            raise AssertionError()
        if not (read(r['r_addend'], len(label)) == label):
            raise AssertionError()
        print('JSON descriptor', hex(site), hex(ptr), hex(r['r_addend']), label)
    for key, branch, duplicate, parse, callee in [
        ('m', 0x3cc, 0xcfb, 0x414, 0x200c700),
        ('n', 0x5b8, 0xe64, 0x600, 0x200ce60),
        ('r', 0x4aa, 0xe0c, 0x504, 0x200cd60),
        ('k', 0x547, 0xdb1, 0x58f, 0x200bdf0),
        ('c', 0x430, 0xd56, 0x478, 0x200bdf0),
    ]:
        if not (read(a+branch, 2) == b'\x0f\x85'):
            raise AssertionError()
        if not (rel(read(a+branch, 6), 2, a+branch)+4 == a+duplicate):
            raise AssertionError()
        addr = lea(a, duplicate+16)
        if not (read(addr, 1) == key.encode()):
            raise AssertionError()
        if not (read(a+duplicate+28, 9).hex() == '48c744247801000000'):
            raise AssertionError()
        if not (read(a+parse, 1) == b'\xe8' and rel(read(a+parse, 5), 1, a+parse)+4 == callee):
            raise AssertionError()
        print('duplicate', key, hex(addr), hex(a+branch), hex(a+duplicate), 'reader', hex(callee))
    for addr, expected in [
        (0x200c71c, '66c7030903'), (0x200be0d, '66c7030902'),
        (0x200cd6d, '83f810740a83f811742383f812755f48b8000000000000008048894308c60309'),
        (0x277adf8, '488b73284889f048f7d8700f730d'), (0x277b84d, '498b7424f84885f67ed9'),
        (0x43bc316, '41b80800000041b948000000'),
    ]:
        if not (read(addr, len(expected)//2).hex() == expected):
            raise AssertionError()
        print('layout', hex(addr), expected)
    a, b = [Path(d).resolve() for d in sys.argv[1:3]]
    if not (a != b):
        raise AssertionError()
    body, records = compare(a, read, frames, decoder)
    if not (compare(b, read, frames, decoder) == (body, records)):
        raise AssertionError()
    doc = dict(target_sha256=SHA, records=records)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
