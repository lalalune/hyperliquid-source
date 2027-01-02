"""MIT. Static Linux node #115 SmallMap JSON reader comparison."""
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

READER = 0x2d7ac80
WINDOW_PREFIX = 'node115-foundation-state-maps-'
WIDE = 0x2d7b3a0
TARGETS = [READER, WIDE]
START = 0x2de5c90
FREE, RESUME = 0x64df4a0, 0x63f0a50
SLOTS = {FREE: 0x635de30, 0x64efa28: 0x5cad7b0}
BINDINGS = [
    0x1d75420, 0x612f54, 0x281a470, 0x1d77cf0, 0x2df7230, 0x1d76380,
    0x1d76380, 0x27c4c60, 0x1d77b70, FREE, 0x64e08f8, 0x24fce00,
    0x2479aa0, 0x24fce00, FREE, 0x2df7230, FREE, 0x1d77b20,
    0x6439138, 0x64e0900, 0x2cf8390, 0x1d75420, 0x64528a0, 0x64df520,
    0x6453388, 0x64df848, 0x64533a0, 0x64df848, 0x6453388, 0x64df520,
    0x64533a0, 0x64df520, FREE, RESUME, FREE, RESUME, START, START,
    START, START, RESUME, 0x64df4c0,
]


WIDE_DROP = 0x2de6980
WIDE_BINDINGS = [
    0x1d75420, 0x612fd8, 0x1dc5600, 0x1d76380, 0x1d76380, 0x2796400,
    0x1d77b70, 0x2df7230, 0x64e08f8, 0x24d3ec0, 0x1d77cf0, FREE,
    0x2477960, FREE, 0x2df7230, FREE, 0x1d77b20, 0x64386b8, 0x64e0900,
    0x2cf8390, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64528a0, 0x64df520,
    0x6453388, 0x64df848, 0x64533a0, 0x64df848, 0x64533a0, 0x64df520,
    0x6453388, 0x64df520, FREE, RESUME, FREE, RESUME, WIDE_DROP,
    WIDE_DROP, WIDE_DROP, WIDE_DROP, RESUME, 0x64df4c0,
]


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    r, wide = records
    window = dict(id=WINDOW_PREFIX+'2d7ac80', target='node115', component='foundation',
                  label='SmallMap JSON reader with a 20-byte key and 32-byte set-bearing value model',
                  start=READER, end=r['end'], target_body_sha256=r['target_body_sha256'],
                  source=dict(path=blob, encoding='binary', offset=0, length=r['end']-READER,
                              body_sha256=r['source_body_sha256']),
                  source_kind='Independent Rust 1.95.0 layout model, nominal types unresolved',
                  boundary_basis='Complete #115 FDE and ThinLTO FUNC, callers, destinations, CFI and LSDA checked.',
                  evidence=doc, relocations=dict(path=doc, pointer=['records', 0, 'relocations']))
    second = dict(window, id=WINDOW_PREFIX+'2d7b3a0', start=WIDE, end=wide['end'],
                  label='SmallMap JSON reader with an empty key enum and 72-byte rows in ValueState',
                  target_body_sha256=wide['target_body_sha256'],
                  source=dict(path=blob, encoding='binary', offset=wide['source_offset'],
                              length=wide['end']-WIDE, body_sha256=wide['source_body_sha256']),
                  relocations=dict(path=doc, pointer=['records', 1, 'relocations']))
    return dict(windows=[window, second], evidence_sha256={blob: bodies_sha, doc: census_sha})


def functions(root):
    output = {}
    for path in sorted(root.glob('out/x86_64-unknown-linux-gnu/release/deps/json_small_map_w4-*.json_small_map_w4.*.rcgu.o')):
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


def reader(root, read, frames, decoder, module, image, start, source_offset):
    wide = start == WIDE
    bindings = WIDE_BINDINGS if wide else BINDINGS
    drop_va, drop_size = (WIDE_DROP, 173) if wide else (START, 190)
    types = '5NeverAyj9_' if wide else '7Members'
    callers = [0x1f45c2a, 0x1f45f9c] if wide else [0x1e59217, 0x1e5931b]
    import tempfile
    import shutil
    directory = root / 'out/x86_64-unknown-linux-gnu/release/deps'
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for path in directory.glob('json_small_map_w4-*.json_small_map_w4.*.rcgu.o'):
            if 'no-opt' not in path.name:
                shutil.copyfile(path, Path(tmp) / path.name)
        objects = module.Objects(Path(tmp))
        models = list(objects.functions())
    build = functions(root)
    obj, sym, sec = lookup(build, 'm_0')
    body = sec.data()
    frame = frames[start]
    target = read(start, frame['end']-start)

    if not (len(body) == len(target) == (2022 if wide else 1810)):
        raise AssertionError()
    alt = [lookup(build, k)[2].data() for k in ('m_1','m_2')]
    if not ([len(b) for b in alt] == ([2014, 1739] if wide else [1735, 1801])):
        raise AssertionError()
    print('alternative rows', [(len(b), sha(b)) for b in alt])
    model, = [m for m in models if m['role'] == module.ROOT and m['body'] == body.hex()]
    edges = module.match(model, target, start, image)
    if not (edges and ('MapVisitor::fmt', 0x2772ff0) in edges):
        raise AssertionError()
    if not (edges.count(('drop Result<SmallMap>', drop_va)) == 4):
        raise AssertionError()

    if wide:
        if not (('SeqAccess::next_element_seed', 0x1dc5600) in edges):
            raise AssertionError()
        if not (('MapVisitor::visit_map', 0x2796400) in edges):
            raise AssertionError()
        if not (('VecDeque::shrink_to', 0x24d3ec0) in edges):
            raise AssertionError()
        if not (('BTreeMap::drop', 0x2477960) in edges):
            raise AssertionError()
    else:
        if not (('MapVisitor::visit_seq', 0x281a470) in edges):
            raise AssertionError()
        if not (('MapVisitor::visit_map', 0x27c4c60) in edges):
            raise AssertionError()
        if not (('BTreeMap::drop', 0x2479aa0) in edges):
            raise AssertionError()
        if not (edges.count(('VecDeque::drop', 0x24fce00)) == 2):
            raise AssertionError()
    table = obj.get_section_by_name('.symtab')
    fields, locations, calls = [], [], []
    helpers = {}
    decoder.detail = True
    for data in (body, target):
        instructions = list(decoder.disasm(data, start))
        if not (sum(i.size for i in instructions) == len(data)):
            raise AssertionError()
        ops = set()
        for i in instructions:
            if i.mnemonic == 'call' and i.imm_size == 4:
                ops.add(i.address - start + i.imm_offset)
            if i.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands):
                ops.add(i.address - start + i.disp_offset)
        if not (ops == {r['offset'] for r in model['fields']}):
            raise AssertionError()
    relas = obj.get_section_by_name('.rela.text.m_0')
    for r, field, dest in zip(relas.iter_relocations(), model['fields'], bindings, strict=True):
        off = field['offset']
        if not ((off, field['kind'], field['addend']) == (r['r_offset'], r['r_info_type'], -4)):
            raise AssertionError()
        if not (r['r_addend'] == -4):
            raise AssertionError()
        fields.append(dict(offset=off, width=4, addend=-4, kind=field['kind']))
        ref = table.get_symbol(r['r_info_sym'])
        symbol = ref.name or obj.get_section(ref['st_shndx']).name

        if dest == drop_va:
            local = obj.get_section(ref['st_shndx'])
            if not (types in symbol and len(local.data()) == drop_size):
                raise AssertionError()
            copies = [m for m in models if m['body'] == local.data().hex() and m['role'] == field['role']]
            drop = copies[0]
            if not (all(m == drop for m in copies)):
                raise AssertionError()
            drop_edges = module.match(drop, read(dest, drop_size), dest, image)
            if not (drop_edges and frames[dest]['end'] == dest + drop_size):
                raise AssertionError()
            helpers['result'] = (drop, drop_edges)
        if 'location' in field:
            idx = ref['st_shndx']
            loc = obj.get_section(idx)
            _, size, line, col = struct.unpack('<QQII', loc.data())
            name_ref, = obj.get_section_by_name('.rela'+loc.name).iter_relocations()
            if not (name_ref['r_info_type'] == 1 and name_ref['r_offset'] == 0):
                raise AssertionError()
            s = table.get_symbol(name_ref['r_info_sym'])
            pos = name_ref['r_addend'] + s['st_value']
            file = obj.get_section(s['st_shndx']).data()[pos:pos+size].split(b'/')[-1].decode()
            _, n, tl, tc = struct.unpack('<QQII', read(dest, 24))
            if not (read(image.relative[dest], n).endswith(b'/serde_json/src/' + file.encode())):
                raise AssertionError()
            if not (col == tc and ((line, tl) == (597, 570) if file == 'read.rs' else line == tl)):
                raise AssertionError()
            locations.append((file, line, tl, tc))
        if 'role' in field:
            address = image.relative[dest] if field['kind'] == 9 else dest
            if not ((field['role'], address) in edges):
                raise AssertionError()
            if symbol in build and len(build[symbol]) == 1 and address in frames:
                code = lookup(build, symbol)[2].data()
                calls.append((field['role'], hex(address), len(code), frames[address]['end']-address))

                if wide and address in (0x1dc5600, 0x2796400, 0x2477960):
                    if not (types in symbol):
                        raise AssertionError()
                    candidates = [m for m in models if m['body'] == code.hex() and m['role'] == field['role']]
                    helper = candidates[0]
                    if not (all(m == helper for m in candidates)):
                        raise AssertionError()
                    ref_code = read(address, frames[address]['end'] - address)
                    if not (len(code) == len(ref_code)):
                        raise AssertionError()
                    mask = {i for f in helper['fields'] for i in range(f['offset'], f['offset'] + 4)}
                    diff = [i for i, x in enumerate(code) if x != ref_code[i] and i not in mask]
                    links = module.match(helper, ref_code, address, image)
                    if address == 0x1dc5600:
                        if not (not diff and links and ('Deserializer::deserialize_enum', 0x2831760) in links):
                            raise AssertionError()
                    else:
                        if not (links is None):
                            raise AssertionError()
                        if address == 0x2796400:
                            if not (diff == [0x23, 0x24]):
                                raise AssertionError()
                            if not (code[0x20:0x26].hex() == '803c24017507'):
                                raise AssertionError()
                            if not (ref_code[0x20:0x26].hex() == '803c24007407'):
                                raise AssertionError()
                            print('visit_map +0x20 object and target', code[0x20:0x26].hex(), ref_code[0x20:0x26].hex())
                        else:
                            if not (len(diff) == 14):
                                raise AssertionError()
                    print('helper', hex(address), symbol, 'unmasked differences', diff)
                    helpers[field['role']] = dict(model=helper, symbol=symbol, differences=diff, links=links)
                if address in (0x281a470, 0x27c4c60):
                    if not ('7Members' in symbol and '3Key' in symbol):
                        raise AssertionError()
                    if not (len(code) == (575 if address == 0x281a470 else 900)):
                        raise AssertionError()
                    helpers[field['role']] = dict(symbol=symbol, body=code.hex())
        print(hex(off), field['kind'], hex(dest), field.get('role', 'data'))
    if not (len(helpers) == (4 if wide else 3)):
        raise AssertionError()
    extra = ('Deserializer::deserialize_enum', 0x2831760) if wide else ('BTreeMap::drop', 0x246e3a0)
    for role, a in [extra, ('drop Error', 0x2df7230)]:
        code = read(a, frames[a]['end'] - a)
        m, = [m for m in models if m['role'] == role and module.match(m, code, a, image)]
        helpers[hex(a)] = (m, module.match(m, code, a, image))
        print(role, hex(a), len(code), helpers[hex(a)][1])
    if not (len(locations) == 5 and len(model['fields'][1]['table']) == 33):
        raise AssertionError()
    if not (prior.equal(start, target, body, fields, bindings)):
        raise AssertionError()
    for bad in (target[:-1], target+b'\xcc'):
        if not (not prior.equal(start, bad, body, fields, bindings)):
            raise AssertionError()
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        if not (not prior.equal(start, bad, body, fields, bindings)):
            raise AssertionError()
    cfi = unwind(obj, sym, frame, read)
    raw = sum(x == y for x, y in zip(body, target))
    print('locations (file, object line, target line, column)', locations)
    print('available helper lengths (object, target)', calls)
    print(hex(start), 'raw', raw, '/', len(body), 'outside equal', len(body)-4*len(fields),
          'rejected both length changes and all low-bit mutations')
    return body, dict(start=start, end=frame['end'], frame=frame, symbol='m_0', unwind=cfi,
                      source_offset=source_offset, raw_equal=raw, source_body_sha256=sha(body),
                      target_body_sha256=sha(target), relocations=fields, destinations=bindings,

                      helpers=helpers, model_fields=model['fields'], edges=edges, locations=locations,
                      helper_sizes=calls, callers=callers, controls=[b.hex() for b in alt])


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
        if not (size == (92 if frame['start'] == WIDE else 104)):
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
    for a, site, dest in [(0x1f45980, 0x1f45c2a, WIDE), (0x1f45980, 0x1f45f9c, WIDE),
                          (0x2796400, 0x2796439, 0x2831760), (0x1dc5600, 0x1dc571e, 0x2831760),
                          (0x281a470, 0x281a52a, 0x1dca800), (0x1dca800, 0x1dcaab6, 0x1ee08e0),
                          (0x1e58fa0, 0x1e59217, READER), (0x1e58fa0, 0x1e5931b, READER),
                          (0x281a470, 0x281a676, 0x2447f90), (0x281a470, 0x281a6db, 0x2da74d0),
                          (0x281a470, 0x281a73e, 0x246e3a0), (0x27c4c60, 0x27c4f44, 0x2da74d0)]:
        if not (a <= site <= frames[a]['end']-5):
            raise AssertionError()
        i = list(decoder.disasm(read(a, site+5-a), a))[-1]
        if not (i.address == site and i.bytes[0] == 0xe8 and rel(i.bytes, 1, site)+4 == dest):
            raise AssertionError()
        print('caller', hex(a), hex(site), i.bytes.hex(), hex(dest))
    spec = importlib.util.spec_from_file_location('small', Path('research/work-items') / 'RE-002-node115-elf-json-small-map/replay.py')
    small = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(small)
    mapped = small.Image()

    decoder.detail = True
    for a, site, addr, string in (
        (0x1f45980, 0x1f46381, 0x5d637c, b'struct ValueState with 2 elements'),
        (0x1f45980, 0x1f45f2b, 0x5d5168, b'vks'),
        (0x1f45980, 0x1f462f5, 0x5d516b, b'hvs'),
        (0x1e58fa0, 0x1e5942e, 0x5d3643, b'user_to_multi_sig_signers'),
        (0x1e58fa0, 0x1e59642, 0x5d365c, b'struct MultiSigTracker with 1 element'),
        (0x1ee08e0, 0x1ee0f2e, 0x5d3605, b'authorizedUsers'),
        (0x1ee08e0, 0x1ee134b, 0x5d3614, b'threshold'),
        (0x1ee08e0, 0x1ee0f89, 0x5d361d, b'struct MultiSigSigners with 2 elements'),
        (0x27c4c60, 0x27c4f7d, 0x5f7454, b'duplicate key'),
        (0x281a470, 0x281a714, 0x5f7454, b'duplicate key'),
    ):
        if not (a <= site <= frames[a]['end'] - 7):
            raise AssertionError()
        i = list(decoder.disasm(read(a, site+7-a), a))[-1]
        if not (i.address == site and i.mnemonic == 'lea' and i.operands[1].mem.base == capstone.x86.X86_REG_RIP):
            raise AssertionError()
        ref = site + i.size + i.disp
        if ref in mapped.relative:
            if not (struct.unpack('<Q', read(ref+8, 8))[0] == len(string)):
                raise AssertionError()
        if not (mapped.relative.get(ref, ref) == addr and read(addr, len(string)) == string):
            raise AssertionError()
        print('context', hex(a), hex(site), i.bytes.hex(), hex(ref), hex(addr), string.decode())

    a, b, c, x, y, z = [Path(d).resolve() for d in sys.argv[1:7]]
    if not (len({a, b, c, x, y, z}) == 6):
        raise AssertionError()
    body, row = reader(a, read, frames, decoder, small, mapped, READER, 0)
    if not (reader(b, read, frames, decoder, small, mapped, READER, 0) == (body, row)):
        raise AssertionError()
    old = lookup(functions(c), 'm_0')[2].data()
    if not (len(old) == 1801):
        raise AssertionError()
    print('two fresh builds agree, no consuming iterator control rejected', len(old), sha(old))
    second, other = reader(x, read, frames, decoder, small, mapped, WIDE, len(body))
    if not (reader(y, read, frames, decoder, small, mapped, WIDE, len(body)) == (second, other)):
        raise AssertionError()
    four = lookup(functions(z), 'm_0')[2].data()
    if not (len(four) == 2103):
        raise AssertionError()
    print('two wide builds agree, four-unit control rejected', len(four), sha(four))
    body += second
    doc = dict(target_sha256=SHA, records=[row, other], no_iterator=old.hex(), four_units=four.hex())
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
