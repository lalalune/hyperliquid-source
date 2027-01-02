"""MIT. Static Linux node #115 zero-sized map drop comparison."""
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
    'rows', HERE.parent / 'RE-001-node115-l1map-composite-rows/census.py')
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
sha, rel, prior = rows.sha, rows.rel, rows.prior
record = prior.record
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-foundation-empty-result-'
START, TREE, IO = 0x2de2820, 0x24752b0, 0x2df7230
TARGETS = [START, 0x2d6b250]
CALLERS = [(0x2d6b250, site) for site in (0x2d6b94c, 0x2d6b95b, 0x2d6b96a, 0x2d6b979)]
FREE, RESUME = 0x64df4a0, 0x63f0a50
SLOTS = {FREE: 0x635de30, 0x64efa28: 0x5cad7b0}
DEALLOC = (9, '_rjem_sdallocx', FREE)
RAISE = (4, '_Unwind_Resume', RESUME)
EDGES = {
    START: [(4, '8BTreeMapuuE', TREE), DEALLOC, (4, '3std2io5error5Error', IO), DEALLOC, DEALLOC, RAISE],
    IO: [DEALLOC] * 4 + [RAISE],
}


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    r, reader_row = records
    window = dict(id=WINDOW_PREFIX + '2de2820', target='node115', component='foundation', dependency='rust-core',
                  label='drop_in_place of Result<SmallMap<(), ()>, serde_json::Error>, zero-sized row model',
                  start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                  source=dict(path=blob, encoding='binary', offset=0, length=r['end']-START,
                              body_sha256=r['source_body_sha256']),
                  source_kind='Rust 1.95.0 compiler drop glue over a foundation layout model',
                  boundary_basis='Complete #115 FDE and Rust 1.95.0 ThinLTO FUNC, callers, destinations, LSDA and CFI checked.',
                  evidence=doc, relocations=dict(path=doc, pointer=['records', 0, 'relocations']))
    visit = dict(window, id=WINDOW_PREFIX+'2d6b250', start=reader_row['start'], end=reader_row['end'],
                 label='SmallMap JSON reader with an uninhabited key layout',
                 source_kind='Independent Rust 1.95.0 layout model, empty enum key, value type unresolved',
                 target_body_sha256=reader_row['target_body_sha256'],
                 source=dict(path=blob, encoding='binary', offset=reader_row['source_offset'],
                             length=reader_row['end']-reader_row['start'], body_sha256=reader_row['source_body_sha256']),
                 relocations=dict(path=doc, pointer=['records', 1, 'relocations']))
    del visit['dependency']
    return dict(windows=[window, visit], evidence_sha256={blob: bodies_sha, doc: census_sha})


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
    if '8SmallMapuuE' in name and '13drop_in_place' in name:
        reader, = build['m_0']
        refs = reader[0].get_section_by_name('.rela.text.m_0')
        table = reader[0].get_section_by_name('.symtab')
        hits = []
        for r in refs.iter_relocations():
            ref = table.get_symbol(r['r_info_sym'])
            if ref.name == name or (isinstance(ref['st_shndx'], int) and
                                    reader[0].get_section(ref['st_shndx']).name == '.text.' + name):
                hits.append(r['r_offset'])
        print('reader local drop operands', hits, 'instances', [s['st_size'] for _, s, _ in choices])
        if not (len(hits) == 4):
            raise AssertionError()
        choices = [item for item in choices if item[0] is reader[0]]
    (obj, sym, section), = choices
    if not (sym['st_value'] == 0 and sym['st_size'] == section.data_size):
        raise AssertionError()
    return obj, sym, section


def result(build):
    name, = [k for k in build if '13drop_in_place' in k and '6Result' in k
             and '8SmallMapuuE' in k and '10serde_json5error5Error' in k]
    return name


def reject(directory, read, body):
    build = functions(directory)
    obj, _, sec = lookup(build, result(build))
    code = sec.data()
    edges = list(EDGES[START])
    edges[2] = (4, 'repr_bitpacked4Repr', IO)
    fields, names = prior.extract(obj, sec, edges, read)
    if not (len(body) == len(code)):
        raise AssertionError()
    diff = [i for i, (x, y) in enumerate(zip(body, code)) if x != y]
    if not (diff == [0x5d]):
        raise AssertionError()
    if not (not prior.equal(START, read(START, len(code)), code, fields, [d for _, _, d in edges])):
        raise AssertionError()
    print('by-value control +0x5d', hex(body[0x5d]), 'vs', hex(code[0x5d]), names[2])
    return dict(symbol=result(build), body=code.hex(), fields=fields, references=names, differences=diff)


def inspect(directory, read, frames, decoder):
    build = functions(directory)

    def check(a, name):
        obj, sym, sec = lookup(build, name)
        code = sec.data()
        frame = frames[a]
        target = read(a, frame['end']-a)
        fields, names = prior.extract(obj, sec, EDGES[a], read)
        dests = [d for _, _, d in EDGES[a]]
        if not (prior.equal(a, target, code, fields, dests)):
            raise AssertionError()
        for data in (target, code):
            insns = list(decoder.disasm(data, a))
            if not (sum(i.size for i in insns) == len(data)):
                raise AssertionError()
            ends = {i.address + i.size - a: i for i in insns}
            for f in fields:
                i = ends[f['offset']+4]
                if not (i.mnemonic in ('call', 'jmp')):
                    raise AssertionError()
                if not (i.bytes[:-4] in ((b'\xff\x15', b'\xff\x25') if f['kind'] == 9 else (b'\xe8', b'\xe9'))):
                    raise AssertionError()
        for bad in (target[:-1], target+b'\xcc'):
            if not (not prior.equal(a, bad, code, fields, dests)):
                raise AssertionError()
        for j in range(len(target)):
            bad = bytearray(target)
            bad[j] ^= 1
            if not (not prior.equal(a, bad, code, fields, dests)):
                raise AssertionError()
        cfi = unwind(obj, sym, frame, read)
        raw = sum(x == y for x, y in zip(code, target))
        print(hex(a), name, 'raw', raw, '/', len(code), 'outside equal', len(code)-4*len(fields),
              'rejected short, long and', len(code), 'mutations')
        for f, d, role in zip(fields, dests, names):
            print(hex(f['offset']), f['kind'], hex(d), role)
        return code, dict(start=a, end=frame['end'], symbol=name, frame=frame, unwind=cfi,
                          relocations=fields, destinations=dests, symbols=names, raw_equal=raw,
                          source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(target))

    code, row = check(START, result(build))
    # A one-byte value reintroduces ring storage, even with the same unit key.
    one = result(build).replace('8SmallMapuuE', '8SmallMapuhE')
    reader, = build['m_1']
    other, = [sec.data() for obj, sym, sec in build[one] if obj is reader[0]]
    if not (len(other) == 165):
        raise AssertionError()
    print('one-byte row control rejected', len(other), sha(other))
    row['nonzero_control'] = dict(symbol=one, body=other.hex())
    helper, io_row = check(IO, row['symbols'][2])
    io_row.pop('source_offset')
    io_row['body'] = helper.hex()
    row['io_drop'] = io_row
    tree = row['symbols'][0]
    obj, sym, sec = lookup(build, tree)
    source = sec.data()
    target = read(TREE, frames[TREE]['end'] - TREE)
    if not (len(source) == len(target) == 730):
        raise AssertionError()
    relas = list(obj.get_section_by_name('.rela'+sec.name).iter_relocations())
    if not ([(r['r_offset'], r['r_info_type'], r['r_addend']) for r in relas] == [
        (51, 9, -4), (586, 9, -4), (669, 9, -4), (709, 9, -4), (716, 2, -4), (722, 9, -4)]):
        raise AssertionError()
    mask = {r['r_offset']+i for r in relas for i in range(4)}
    diff = [i for i in range(len(source)) if i not in mask and source[i] != target[i]]
    if not (len(diff) == 18):
        raise AssertionError()
    swaps = []
    for lo, hi in [(0x43, 0x4b), (0xf6, 0xfb), (0x1ac, 0x1b4)]:
        a, b = [bytes(i.bytes) for i in decoder.disasm(source[lo:hi], lo)]
        if not (target[lo:hi] == b+a and all(j not in mask for j in range(lo, hi))):
            raise AssertionError()
        swaps.append(dict(offset=lo, source=(a+b).hex(), target=(b+a).hex()))
    print('unmatched tree', hex(TREE), len(source), diff, swaps)
    row['tree_gap'] = dict(symbol=tree, frame=frames[TREE], source_sha256=sha(source),
                           target_sha256=sha(target), differences=diff, swaps=swaps)
    for name in ['m_0', 'm_1', 'm_2']:
        candidate = lookup(build, name)[2].data()
        print('reader', name, len(candidate), 'target', frames[0x2d6b250]['end']-0x2d6b250)
    return code, row


READER = 0x2d6b250
BINDINGS = [
    0x1d75420, 0x611cc4, 0x1dd3ca0, 0x1d76380, 0x1d76380, 0x1db9350,
    0x64e08f8, 0x2831760, 0x1d77cf0, IO, 0x1d77b70, FREE, TREE, IO,
    FREE, 0x1d77b20, 0x6438e98, 0x64e0900, 0x2cf8390, 0x1d75420,
    0x64528a0, 0x64df520, 0x6453388, 0x64df848, 0x64533a0, 0x64df848,
    0x6453388, 0x64df520, 0x64533a0, 0x64df520, FREE, RESUME, START,
    START, START, START, RESUME, 0x64df4c0,
]


def reader(root, read, frames, decoder, drop_body, module, image):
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
    frame = frames[READER]
    target = read(READER, frame['end']-READER)
    if not (body == lookup(build, 'm_1')[2].data()):
        raise AssertionError()
    if not (len(body) == len(target) == 1852):
        raise AssertionError()
    alt = lookup(build, 'm_2')[2].data()
    if not (len(alt) == 1751):
        raise AssertionError()
    print('uninhabited key: unit and uninhabited values give identical text. Reversed types', len(alt))
    candidates = [m for m in models if m['role'] == module.ROOT and m['body'] == body.hex()]
    if not (len(candidates) == 2 and candidates[0]['fields'] == candidates[1]['fields']):
        raise AssertionError()
    model = candidates[0]
    edges = module.match(model, target, READER, image)
    if not (edges and ('MapVisitor::fmt', 0x2772ff0) in edges):
        raise AssertionError()
    if not (edges.count(('drop Result<SmallMap>', START)) == 4):
        raise AssertionError()
    if not (('Deserializer::deserialize_enum', 0x2831760) in edges):
        raise AssertionError()
    if not (('SeqAccess::next_element_seed', 0x1dd3ca0) in edges):
        raise AssertionError()
    table = obj.get_section_by_name('.symtab')
    fields, locations, calls = [], [], []
    seq = None
    decoder.detail = True
    for data in (body, target):
        instructions = list(decoder.disasm(data, READER))
        if not (sum(i.size for i in instructions) == len(data)):
            raise AssertionError()
        ops = set()
        for i in instructions:
            if i.mnemonic == 'call' and i.imm_size == 4:
                ops.add(i.address - READER + i.imm_offset)
            if i.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands):
                ops.add(i.address - READER + i.disp_offset)
        if not (ops == {r['offset'] for r in model['fields']}):
            raise AssertionError()
    relas = obj.get_section_by_name('.rela.text.m_0')
    for r, field, dest in zip(relas.iter_relocations(), model['fields'], BINDINGS, strict=True):
        off = field['offset']
        if not ((off, field['kind'], field['addend']) == (r['r_offset'], r['r_info_type'], -4)):
            raise AssertionError()
        if not (r['r_addend'] == -4):
            raise AssertionError()
        fields.append(dict(offset=off, width=4, addend=-4, kind=field['kind']))
        ref = table.get_symbol(r['r_info_sym'])
        symbol = ref.name or obj.get_section(ref['st_shndx']).name
        if dest == 0x1dd3ca0:
            seq_body = lookup(build, symbol)[2].data()
            seq_size = frames[dest]['end'] - dest
            if not (len(seq_body) == seq_size == 506):
                raise AssertionError()
            seq_models = [m for m in models if m['body'] == seq_body.hex() and m['role'] == field['role']]
            seq = seq_models[0]
            seq_links = module.match(seq, read(dest, seq_size), dest, image)
            if not (seq_links and ('Deserializer::deserialize_enum', 0x2831760) in seq_links):
                raise AssertionError()
            print('sequence helper', hex(dest), seq_size, 'same enum helper as map')
        if dest == 0x2831760:
            enum_body = lookup(build, symbol)[2].data()
            enum_size = frames[dest]['end'] - dest
            if not (len(enum_body) == enum_size == 285):
                raise AssertionError()
            enum_model, = [m for m in models if m['body'] == enum_body.hex() and m['role'] == field['role']]
            enum_links = module.match(enum_model, read(dest, enum_size), dest, image)
            if not (enum_links and ('VariantAccess::variant_seed', 0x1deb410) in enum_links):
                raise AssertionError()
            if not (('UnitVariantAccess::variant_seed', 0x1e1f930) in enum_links):
                raise AssertionError()
            print('enum helper', hex(dest), enum_size, 'both variant paths')
        if dest == START:
            local = obj.get_section(ref['st_shndx'])
            if not ('5NeveruE' in symbol and local.data() == drop_body):
                raise AssertionError()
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
        print(hex(off), field['kind'], hex(dest), field.get('role', 'data'))
    if not (len(locations) == 5 and len(model['fields'][1]['table']) == 33):
        raise AssertionError()
    if not (prior.equal(READER, target, body, fields, BINDINGS)):
        raise AssertionError()
    for bad in (target[:-1], target+b'\xcc'):
        if not (not prior.equal(READER, bad, body, fields, BINDINGS)):
            raise AssertionError()
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        if not (not prior.equal(READER, bad, body, fields, BINDINGS)):
            raise AssertionError()
    cfi = unwind(obj, sym, frame, read)
    raw = sum(x == y for x, y in zip(body, target))
    print('locations (file, object line, target line, column)', locations)
    print('available helper lengths (object, target)', calls)
    print(hex(READER), 'raw', raw, '/', len(body), 'outside equal', len(body)-4*len(fields),
          'rejected both length changes and all low-bit mutations')
    return body, dict(start=READER, end=frame['end'], frame=frame, symbol='m_0', unwind=cfi,
                      source_offset=len(drop_body), raw_equal=raw, source_body_sha256=sha(body),
                      target_body_sha256=sha(target), relocations=fields, destinations=BINDINGS,
                      enum_model=enum_model, enum_links=enum_links, seq_model=seq, seq_links=seq_links, model_fields=model['fields'], edges=edges, locations=locations, helper_sizes=calls,
                      callers=[0x1eed600, 0x1eed973], reversed_type_sha256=sha(alt))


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
        if not (size == (80 if frame["start"] == READER else 16)):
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
    for a in EDGES:
        if not (text['sh_addr'] <= a < frames[a]['end'] <= text['sh_addr'] + text.data_size):
            raise AssertionError()
    for start, site in CALLERS:
        if not (start <= site <= frames[start]['end']-5):
            raise AssertionError()
        i = list(decoder.disasm(read(start, site+5-start), start))[-1]
        if not (i.address == site and i.bytes[0] == 0xe8 and rel(i.bytes, 1, site)+4 == START):
            raise AssertionError()
        print('caller', hex(start), hex(site), i.bytes.hex())
    dirs = [Path(d).resolve() for d in sys.argv[1:4]]
    if not (len(set(dirs)) == 3):
        raise AssertionError()
    body, row = inspect(dirs[0], read, frames, decoder)
    if not (inspect(dirs[1], read, frames, decoder) == (body, row)):
        raise AssertionError()
    control = reject(dirs[2], read, body)
    print('two fresh builds agree, by-value control rejected')
    spec = importlib.util.spec_from_file_location('small', HERE.parent / 'RE-002-node115-elf-json-small-map/replay.py')
    small = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(small)
    mapped = small.Image()
    for site in (0x1eed600, 0x1eed973):
        start = 0x1eed360
        if not (start <= site <= frames[start]['end']-5):
            raise AssertionError()
        i = list(decoder.disasm(read(start, site+5-start), start))[-1]
        if not (i.address == site and i.bytes[0] == 0xe8 and rel(i.bytes, 1, site)+4 == READER):
            raise AssertionError()
        print('reader caller', hex(site), i.bytes.hex())
    roots = [Path(d).resolve() for d in sys.argv[4:6]]
    if not (len(set(roots + dirs)) == 5):
        raise AssertionError()
    result = reader(roots[0], read, frames, decoder, body, small, mapped)
    if not (reader(roots[1], read, frames, decoder, body, small, mapped) == result):
        raise AssertionError()
    body += result[0]
    doc = dict(target_sha256=SHA, records=[row, result[1]], control=control)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
