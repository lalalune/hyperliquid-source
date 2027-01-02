"""MIT. Static Linux node #115 constructor and callee comparison."""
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
WINDOW_PREFIX = 'node115-foundation-limb-rows-'
START, TREE, RING, SORT = 0x2da83d0, 0x23a5350, 0x24d5b00, 0x26cbc00
TARGETS = [START]
CALLERS = [(0x27c4220, 0x27c44ba), (0x27c52d0, 0x27c55e1), (0x27f8610, 0x27f8775),
           (0x2804710, 0x280495b), (0x280e0a0, 0x280e287)]
FREE, RESUME = 0x64df4a0, 0x63f0a50
SLOTS = {FREE: 0x635de30, 0x64e8470: 0x3702b10, 0x64e5360: 0x36fd800,
         0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df588: 0x635a7a0,
         0x64df498: 0x141e264, 0x64efa28: 0x5cad7b0}
EDGES = {
    START: [(9, '_rjem_sdallocx', FREE), (4, 'BTreeMap', TREE), (4, 'shrink_to', RING),
            (4, 'insertion_sort_shift_left', SORT), (9, 'driftsort_main', 0x64e8470),
            (9, '_rjem_sdallocx', FREE), (4, '_Unwind_Resume', RESUME)],
    TREE: [(4, 'SpecFromIter', 0x22ccea0), (9, '_rjem_malloc', 0x64df480),
           (4, 'DedupSortedIter', 0x1cecb80), (9, '_rjem_sdallocx', FREE),
           (4, 'insertion_sort_shift_left', SORT), (9, 'handle_alloc_error', 0x64df490),
           (9, 'driftsort_main', 0x64e5360), (9, '_rjem_sdallocx', FREE),
           (4, '_Unwind_Resume', RESUME)],
    RING: [(9, 'memcpy', 0x64df508), (9, 'memcpy', 0x64df508), (9, 'memmove', 0x64df568),
           (9, '_rjem_realloc', 0x64df588), (9, 'handle_error', 0x64df498),
           (9, '_rjem_sdallocx', FREE), (4, '5Guard', 0x2489770), (4, '_Unwind_Resume', RESUME)],
    SORT: [],
}


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    r, = records
    window = dict(id=WINDOW_PREFIX + '2da83d0', target='node115', component='foundation',
                  label='L1Map::from_unique_rows 0x2da83d0, limb-order layout, distinct tree 0x23a5350, shrink 0x24d5b00 and short sort 0x26cbc00',
                  start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                  source=dict(path=blob, encoding='binary', offset=0, length=r['end']-START,
                              body_sha256=r['source_body_sha256']),
                  source_kind='Rust node115-base specialization with layout witnesses',
                  boundary_basis='Complete #115 FDE and Rust 1.95.0 ThinLTO FUNC, callers, destinations, LSDA and CFI checked.',
                  evidence=doc, relocations=dict(path=doc, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={blob: bodies_sha, doc: census_sha})


def objects(root):
    result = {}
    for path in sorted(root.glob('driver.rows.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'):
            raise AssertionError()
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                sec = obj.get_section(sym['st_shndx'])
                if not (sym['st_value'] == 0 and sec.data_size == sym['st_size']):
                    raise AssertionError()
                if not (sym.name not in result):
                    raise AssertionError()
                result[sym.name] = obj, sym, sec
    return result


def inspect(build, read, frames, decoder, native=False):
    parent, = [k for k in build if '5L1Map' in k and '16from_unique_rows' in k and k.startswith('_RNv')]
    if not ('5ruint4UintKj100_Kj4_' in parent and ('3Key' in parent) != native):
        raise AssertionError()

    def check(addr, symbol):
        obj, sym, sec = build[symbol]
        code = sec.data()
        f = frames[addr]
        target = read(addr, f['end']-addr)
        fields, names = prior.extract(obj, sec, EDGES[addr], read)
        dests = [d for _, _, d in EDGES[addr]]
        if not (prior.equal(addr, target, code, fields, dests)):
            raise AssertionError()
        for b in (target, code):
            inst = list(decoder.disasm(b, addr))
            if not (sum(i.size for i in inst) == len(b)):
                raise AssertionError()
            for i, field in zip((i for i in inst if i.mnemonic == 'call'), fields, strict=True):
                if not (i.address+i.size-addr-4 == field['offset']):
                    raise AssertionError()
                if not (i.bytes[:-4] == (b'\xff\x15' if field['kind'] == 9 else b'\xe8')):
                    raise AssertionError()
        for b in (target[:-1], target+b'\xcc'):
            if not (not prior.equal(addr, b, code, fields, dests)):
                raise AssertionError()
        for j in range(len(target)):
            bad = bytearray(target)
            bad[j] ^= 1
            if not (not prior.equal(addr, bad, code, fields, dests)):
                raise AssertionError()
        cfi = unwind(obj, sym, f, read, native)
        raw = sum(x == y for x, y in zip(code, target))
        print(hex(addr), 'raw', raw, '/', len(code), 'outside equal', len(code)-4*len(fields),
              'rejected short, long and', len(code), 'mutations')
        return code, dict(start=addr, end=f['end'], symbol=symbol, frame=f, unwind=cfi,
                          relocations=fields, destinations=dests, symbols=names, raw_equal=raw,
                          source_body_sha256=sha(code), target_body_sha256=sha(target))

    code, row = check(START, parent)
    names = row['symbols']
    if native:
        short = build[names[3]][2].data()
        if not (len(short) == 277 and short != read(SORT, frames[SORT]['end']-SORT)):
            raise AssertionError()
        return code, dict(symbol=parent, short_sort_sha256=sha(short), length=len(short), unwind=row["unwind"])
    _, tree = check(TREE, names[1])
    _, ring = check(RING, names[2])
    short, sort = check(SORT, names[3])
    if not (len(short) == 323 and build[tree['symbols'][4]][2].data() == short):
        raise AssertionError()
    gaps = []
    for symbol, slot in ((names[4], 0x64e8470), (tree['symbols'][6], 0x64e5360)):
        src = build[symbol][2].data()
        a = SLOTS[slot]
        t = read(a, frames[a]['end']-a)
        print('driftsort_main', hex(a), len(src), len(t))
        gaps.append(dict(start=a, symbol=symbol, target_length=len(t), source_length=len(src),
                         source_sha256=sha(src), target_sha256=sha(t)))
    if not (all(g['source_length'] == 267 and g['target_length'] == 259 for g in gaps)):
        raise AssertionError()
    for twin in (0x3cb2780, 0x4dafd10):
        b = read(twin, frames[twin]['end']-twin)
        fields = row['relocations']
        ds = [rel(b, f['offset'], twin)+4 for f in fields]
        if not (prior.equal(twin, b, code, fields, ds)):
            raise AssertionError()
        if not (not prior.equal(twin, b, code, fields, row['destinations'])):
            raise AssertionError()
        if not ([i for i, d in enumerate(ds) if d != row['destinations'][i]] == [1, 2, 3]):
            raise AssertionError()
        print('excluded', hex(twin), 'distinct destinations', *map(hex, ds[1:4]))
    return code, dict(row, source_offset=0, callers=CALLERS, helpers=[tree, ring, sort], open_sorts=gaps)


def unwind(obj, sym, frame, read, native):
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
        if not (size == {START: 28, TREE: 32, RING: 20}[frame['start']]):
            raise AssertionError()
        target = read(frame['lsda'], size)
        if native:
            if not (frame['start'] == START):
                raise AssertionError()
            # Third LSDA call-site interval. ULEB128 start, length, landing pad, action.
            if not (target[15:21] == bytes.fromhex('d5022b850300')):
                raise AssertionError()
            if not (lsda[15:21] == bytes.fromhex('ef0211850300')):
                raise AssertionError()
            if not (target[:15] == lsda[:15] and target[21:] == lsda[21:]):
                raise AssertionError()
        else:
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
    for slot, name in [(0x64df508, 'memcpy'), (0x64df568, 'memmove')]:
        r = dyn[slot]
        if not (r['r_info_type'] == 6 and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == name):
            raise AssertionError()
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
    body, row = inspect(objects(dirs[0]), read, frames, decoder)
    if not (inspect(objects(dirs[1]), read, frames, decoder) == (body, row)):
        raise AssertionError()
    other, control = inspect(objects(dirs[2]), read, frames, decoder, native=True)
    if not (body == other):
        raise AssertionError()
    print('two builds agree, native U256 text identical but LSDA differs and short sort 277 vs 323')
    doc = dict(target_sha256=SHA, records=[row], native_control=control)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
