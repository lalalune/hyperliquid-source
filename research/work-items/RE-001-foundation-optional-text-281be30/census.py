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
    'rows', Path('research/work-items') / 'RE-001-node115-l1map-composite-rows/census.py')
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
sha, rel, prior = rows.sha, rows.rel, rows.prior
record = prior.record
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

WINDOW_PREFIX = 'node115-foundation-optional-text-'
JSON, RMP, TWIN = 0x281be30, 0x2818590, 0x2821c50
TARGETS = [JSON, RMP, TWIN]
FREE, RESUME = 0x64df4a0, 0x63f0a50
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, FREE: 0x635de30,
         0x64e6670: 0x43bc3d0, 0x64e6528: 0x43bc3d0, 0x64efa28: 0x5cad7b0}
BINDINGS = [0x64df480, 0x64df498, 0x21eff90, 0x64e6670, FREE, FREE, 0x2da67e0,
            0x5f7454, 0x2e322d0, 0x277c0d0, 0x277d7d0, RESUME, 0x277d7d0, RESUME]
KINDS = [9, 9, 4, 9, 9, 9, 4, 2, 4, 4, 4, 4, 4, 4]
ROLES = ['_rjem_malloc', 'handle_error', 'next_element_seed', 'grow_one',
         '_rjem_sdallocx', '_rjem_sdallocx', 'from_unique_rows', 'rodata',
         'custom', 'drop_in_placeT', 'drop_in_placeI', '_Unwind_Resume',
         'drop_in_placeI', '_Unwind_Resume']


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a = r['start']
        codec = 'MessagePack' if a == RMP else 'JSON'
        tags = 'iii/ppp' if a == TWIN else 'ggg'
        windows.append(dict(
            id=WINDOW_PREFIX+f'{a:x}', target='node115', component='foundation',
            label=f'L1Map consuming Content sequence visitor, {codec} error, {tags} optional text layout',
            start=a, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                        length=r['end']-a, body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 layout model of 48-byte rows, nominal types unresolved',
            boundary_basis='Complete #115 FDE and ThinLTO FUNC, caller, destinations, CFI and LSDA checked.',
            evidence=doc, relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def functions(root):
    output = {}
    for path in sorted(root.glob('out/x86_64-unknown-linux-gnu/release/deps/*.*alt_state_decode-*.rcgu.o')):
        if 'no-opt' in path.name:
            continue
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'):
            raise AssertionError()
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                output.setdefault(sym.name, []).append((obj, sym, obj.get_section(sym['st_shndx'])))
    return output


def lookup(build, name):
    choices = build[name]
    (obj, sym, section), = choices
    if not (sym['st_value'] == 0 and sym['st_size'] == section.data_size):
        raise AssertionError()
    return obj, sym, section


def unwind(obj, sym, frame, read):
    data = obj.get_section_by_name('.eh_frame').data()
    table = obj.get_section_by_name('.symtab')
    refs = {r['r_offset']: table.get_symbol(r['r_info_sym'])
            for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()}
    loc, = [off for off, s in refs.items() if s['st_shndx'] == sym['st_shndx']]
    src = record(data, loc-8)
    co = loc-4-struct.unpack_from('<I', src, 4)[0]
    cie = record(data, co)
    tc = record(read(frame['cie'], 64), 0)
    dest = record(read(frame['fde'], 256), 0)
    if not (rel(dest, 8, frame['fde']) == frame['start']):
        raise AssertionError()
    if not (dest[12:17] == src[12:17]):
        raise AssertionError()
    lsda = b''
    if frame['lsda']:
        if not (refs[co+19].name == 'DW.ref.rust_eh_personality'):
            raise AssertionError()
        if not (rel(tc, 19, frame['cie']) == 0x64efa28):
            raise AssertionError()
        if not (tc[:19] == cie[:19] and tc[23:] == cie[23:]):
            raise AssertionError()
        if not (src[16] == 4 and rel(dest, 17, frame['fde']) == frame['lsda']):
            raise AssertionError()
        section = obj.get_section(refs[loc+9]['st_shndx'])
        if not (section.name == '.gcc_except_table.' + sym.name):
            raise AssertionError()
        lsda = section.data()
        size = len(lsda)
        if not (size == 28):
            raise AssertionError()
        target = read(frame['lsda'], size)
        if not (target == lsda):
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


def operands(decoder, code, start):
    instructions = list(decoder.disasm(code, start))
    if not (sum(i.size for i in instructions) == len(code)):
        raise AssertionError()
    out = []
    for i in instructions:
        if i.mnemonic == 'call' and i.imm_size == 4:
            out.append(i.address-start+i.imm_offset)
        if i.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and
                                   o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands):
            out.append(i.address-start+i.disp_offset)
    return out


def helper(build, name, dest, read, frames, caller, ref):
    if isinstance(ref["st_shndx"], int):
        obj, sec = caller, caller.get_section(ref["st_shndx"])
        if not (any(o is caller and s["st_shndx"] == ref["st_shndx"] and s["st_size"] == sec.data_size
                   for o, s, _ in build[name])):
            raise AssertionError()
    else:
        obj, _, sec = lookup(build, name)
    body = sec.data()
    target = read(dest, frames[dest]['end']-dest)
    gap = dict(address=dest, size=len(body), target_size=len(target),
               source_sha256=sha(body), target_sha256=sha(target))
    if len(body) == len(target):
        refs = obj.get_section_by_name('.rela'+sec.name)
        mask = set()
        gap['fields'] = []
        for r in refs.iter_relocations():
            off = r['r_offset']
            if not (r['r_info_type'] in KINDS and r['r_addend'] == -4):
                raise AssertionError()
            mask.update(range(off, off+4))
            gap['fields'].append((off, r['r_info_type'], rel(target, off, dest)+4))
        gap['diff'] = [i for i in range(len(body)) if i not in mask and body[i] != target[i]]
    print('helper', hex(dest), len(body), len(target), gap.get('diff', 'different extent'))
    return gap


def compare(root, read, frames, decoder):
    build = functions(root)
    rows = {}
    for name in build:
        if '4Coin' in name and '4Rows' in name and 'visit_seq' in name:
            if not ('serde_json' in name and '4Text' in name and (TWIN, 'text') not in rows):
                raise AssertionError()
            rows[TWIN, 'text'] = name
        if all(s in name for s in ['4Rows', '3Key', 'visit_seq', '15SeqDeserializer']):
            codec = JSON if 'serde_json' in name else RMP
            if not ('serde_json' in name or 'rmp_serde' in name):
                raise AssertionError()
            model = 'text' if '4Text' in name else 'option' if '6Option' in name else 'plain'
            if not ((codec, model) not in rows):
                raise AssertionError()
            rows[codec, model] = name
    if not (len(rows) == 7):
        raise AssertionError()
    records, blob = [], b''
    for start in TARGETS:
        control_start = JSON if start == TWIN else start
        codec = 'serde_json' if control_start == JSON else 'rmp_serde'
        bindings = BINDINGS.copy()
        if start == TWIN:
            bindings[2], bindings[3], bindings[6] = 0x21ed800, 0x64e6528, 0x2dacee0
        if start == RMP:
            bindings[2], bindings[8] = 0x21edbb0, 0x18bdb30
        obj, sym, sec = lookup(build, rows[start, 'text'])
        print(hex(start), sym.name)
        frame = frames[start]
        target = read(start, frame['end']-start)
        code = sec.data()
        if not (len(code) == len(target) == (678 if control_start == JSON else 680)):
            raise AssertionError()
        offsets = operands(decoder, target, start)
        if not (offsets == operands(decoder, code, start)):
            raise AssertionError()
        control = lookup(build, rows[control_start, 'plain'])[2].data()
        option = lookup(build, rows[control_start, 'option'])[2].data()
        if not (len(option) == (661 if control_start == JSON else 685)):
            raise AssertionError()
        if not ([i for i, (a, b) in enumerate(zip(code, control, strict=True)) if a != b] == [0x1c2]):
            raise AssertionError()
        if not (code[0x1c2] == 0x7e and control[0x1c2] == 0x74):
            raise AssertionError()
        print('controls', len(option), sha(option), 'plain JE vs JLE at +0x1c2', sha(control))
        table = obj.get_section_by_name('.symtab')
        refs = obj.get_section_by_name('.rela'+sec.name)
        fields, helpers, names = [], {}, []
        for off, kind, r, dest, role in zip(offsets, KINDS, refs.iter_relocations(), bindings, ROLES, strict=True):
            if not ((off, kind, -4) == (r['r_offset'], r['r_info_type'], r['r_addend'])):
                raise AssertionError()
            ref = table.get_symbol(r['r_info_sym'])
            name = ref.name or obj.get_section(ref['st_shndx']).name
            if not (role in name):
                raise AssertionError()
            names.append(name)
            fields.append(dict(offset=off, width=4, addend=-4, kind=kind))
            addr = SLOTS.get(dest, dest)
            print(hex(off), kind, role, hex(dest), hex(addr))
            if role == 'rodata':
                if not (obj.get_section(ref['st_shndx']).data() == read(dest, 13) == b'duplicate key'):
                    raise AssertionError()
            if role in ('next_element_seed', 'custom'):
                if not (codec in name):
                    raise AssertionError()
            if role in ('grow_one', 'from_unique_rows', 'next_element_seed') or role.startswith('drop'):
                key = '4Coin' if start == TWIN and not role.startswith('drop') else '3Key'
                if not (key in name and '4Text' in name):
                    raise AssertionError()
            if role in ('grow_one', 'from_unique_rows', 'next_element_seed', 'custom') or role.startswith('drop'):
                if role not in helpers:
                    helpers[role] = helper(build, name.removeprefix('.text.'), addr, read, frames, obj, ref)
        if not (names[10] == names[12]):
            raise AssertionError()
        for key in ("grow_one", "drop_in_placeI", "custom"):
            if not (helpers[key]["diff"] == []):
                raise AssertionError()
        if not ([r[2] for r in helpers["drop_in_placeI"]["fields"]] == [FREE, FREE]):
            raise AssertionError()
        if not ([r[2] for r in helpers["grow_one"]["fields"]] == [0x43bd550, 0x64df498]):
            raise AssertionError()
        if not ([r[2] for r in helpers["custom"]["fields"]] == (
            [0x64df498, 0x64df480, 0x64df508, 0x64e14f0, 0x64df498] if control_start == JSON else
            [0x64df498, 0x64df480, 0x64df508, 0x64df498])):
            raise AssertionError()
        if not (prior.equal(start, target, code, fields, bindings)):
            raise AssertionError()
        for bad in (target[:-1], target+b'\xcc', read(start+1, len(code))):
            if not (not prior.equal(start, bad, code, fields, bindings)):
                raise AssertionError()
        for j in range(len(target)):
            bad = bytearray(target)
            bad[j] ^= 1
            if not (not prior.equal(start, bad, code, fields, bindings)):
                raise AssertionError()
        if start == JSON:
            other = read(TWIN, frames[TWIN]['end']-TWIN)
            if not (not prior.equal(TWIN, other, code, fields, bindings)):
                raise AssertionError()
            changed = bindings.copy()
            changed[2], changed[3], changed[6] = 0x21ed800, 0x64e6528, 0x2dacee0
            if not (prior.equal(TWIN, other, code, fields, changed)):
                raise AssertionError()
            print('wrong instance rejected', hex(TWIN), sha(other), 'different bindings at fields 2, 3, 6')
        if start == TWIN:
            first = records[0]
            if not (first['symbol'] != sym.name):
                raise AssertionError()
            if not ([i for i, name in enumerate(names) if name != first['references'][i]] == [2, 3, 6]):
                raise AssertionError()
            if not (not prior.equal(start, target, code, fields, BINDINGS)):
                raise AssertionError()
            if not (not prior.equal(JSON, read(JSON, len(code)), code, fields, bindings)):
                raise AssertionError()
            print('distinct JSON monomorphizations, swapped destinations rejected both ways')
        cfi = unwind(obj, sym, frame, read)
        raw = sum(x == y for x, y in zip(code, target))
        print('raw', raw, '/', len(code), 'equal outside fields', len(code)-56,
              'size, shift and all low-bit mutations rejected')
        records.append(dict(start=start, end=frame['end'], frame=frame, symbol=sym.name,
                            raw_equal=raw, source_offset=len(blob), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), relocations=fields, destinations=bindings,
                            references=names, unwind=cfi, helpers=helpers,
                            plain=control.hex(), option=option.hex()))
        blob += code
    return blob, records


def dispatch(decoder, read, frames):
    # Decode the same three dispatch indices independently at each table.
    def arm(table, index):
        return table + struct.unpack('<i', read(table + index*4, 4))[0]

    def ins(addr):
        return next(decoder.disasm(read(addr, 15), addr))

    def rip(addr):
        i = ins(addr)
        if not (i.mnemonic == 'lea' and 'rip' in i.op_str):
            raise AssertionError()
        return addr + i.size + i.disp

    def edge(a, off, dest, op='call'):
        site = a+off
        if not (a <= site <= frames[a]['end']-5):
            raise AssertionError()
        i = ins(site)
        if not (i.mnemonic == op and i.imm_size == 4 and i.operands[0].imm == dest):
            raise AssertionError()
        print(op, hex(site), i.bytes.hex(), hex(dest))

    if not (rip(0x2874ae0+0x51) == 0x5f94e0):
        raise AssertionError()
    if not (rip(0x2872b10+0x5c) == 0x5f9318):
        raise AssertionError()
    for index, key, lea, writer in [(100, b'ggg', 0x4723e21, 0x46c5d81),
                                     (102, b'iii', 0x46c41a5, 0x46c41a1),
                                     (109, b'ppp', 0x46c3dca, 0x46c3dc6)]:
        if not (arm(0x7d7904, index) == writer and read(rip(lea), 3) == key):
            raise AssertionError()
        j, m, drop = [arm(t, index) for t in (0x5f94e0, 0x5f9318, 0x5cf618)]
        print(index, key, 'writer', hex(writer), hex(rip(lea)), 'JSON', hex(j),
              'MessagePack', hex(m), 'drop', hex(drop))
        first = index == 100
        if not (drop == (0x1db1d82 if first else 0x1db1c5f)):
            raise AssertionError()
        edge(0x2874ae0, j+36-0x2874ae0, 0x21cd180 if first else 0x21ce520)
        edge(0x2872b10, m+34-0x2872b10, 0x21ce6c0 if first else 0x21cf140)
        if not (read(j+80, 5) == b'\xb8' + struct.pack('<I', index+20)):
            raise AssertionError()
        tag = ins(m+66)
        if not (tag.mnemonic == ('add' if index == 109 else 'mov')):
            raise AssertionError()
        if not (tag.operands[1].imm == index+20):
            raise AssertionError()
    edge(0x46c3d40, 0x46c5d8e-0x46c3d40, 0x4723da0)
    edge(0x46c3d40, 0x46c3dd1-0x46c3d40, 0x46c41ac, 'jmp')
    edge(0x46c3d40, 0x46c41b5-0x46c3d40, 0x4726aa0)
    for wrapper, optional, reader, visitor in [
        (0x21cd180, 0x2125180, 0x1fdb610, JSON),
        (0x21ce520, 0x2123110, 0x1fbd640, TWIN),
        (0x21ce6c0, 0x21266c0, 0x1fda320, RMP),
        (0x21cf140, 0x2125cc0, 0x1fc0070, 0x27f8dd0),
    ]:
        edge(wrapper, 16, optional)
        is_json = visitor in (JSON, TWIN)
        for off in ([0x50, 0xb7, 0x107] if is_json else [0x43, 0xa1, 0xec]):
            edge(optional, off, reader)
        edge(reader, 0xb5 if is_json else 0x86, visitor)
        edge(visitor, 0x216 if is_json else 0x214,
             0x2da67e0 if visitor in (JSON, RMP) else 0x2dacee0)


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
    dispatch(decoder, read, frames)
    for a, site, dest in [
        (0x1fdb610, 0x1fdb6c5, JSON), (0x1fda320, 0x1fda3a6, RMP),
        (0x1fbd640, 0x1fbd6f5, TWIN), (0x21ed800, 0x21eda0b, 0x2009c20),
        (0x21eff90, 0x21f00f5, 0x211eb80), (0x21eff90, 0x21f019b, 0x2009c20),
        (0x2009c20, 0x2009c74, 0x211eb80), (0x2009c20, 0x2009ca0, 0x211eb80),
        (0x21edbb0, 0x21edd25, 0x2121af0), (0x21edbb0, 0x21ede23, 0x200cd60),
        (0x200cd60, 0x200cdb9, 0x2121af0), (0x200cd60, 0x200cdde, 0x2121af0),
        (0x2da67e0, 0x2da6936, 0x23a5680), (0x2dacee0, 0x2dad036, 0x23b07e0),
    ]:
        if not (a <= site <= frames[a]['end']-5):
            raise AssertionError()
        i = list(decoder.disasm(read(a, site+5-a), a))[-1]
        if not (i.address == site and i.bytes[0] == 0xe8 and rel(i.bytes, 1, site)+4 == dest):
            raise AssertionError()
        print('caller', hex(a), hex(site), i.bytes.hex(), hex(dest))
    for addr, expected in [
        (0x2009c2d, '83f810740a83f811741f83f812756148b80000000000000080488903'),
        (0x200cd6d, '83f810740a83f811742383f812755f48b8000000000000008048894308c60309'),
        (0x277c0e8, '488b73184889f048f7d8700f730d'), (0x277d81d, '498b7424f84885f67ed9'),
        (0x43bc3f6, '41b80800000041b930000000'),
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
