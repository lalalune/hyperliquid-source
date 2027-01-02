"""Static node #115 L1Map comparisons. Run at the repository root, Python assertions enabled."""
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
WINDOW_PREFIX = 'node115-foundation-entry-layout3-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Direct destinations in relocation order. A = allocator slot, U = unwind PLT.
A, U = 0x64df4a0, 0x63f0a50
TARGETS = {
    0x2db4d10: (0x2db50ea, 'wide',
                [0x234bbe0, 0x2446970, 0x24cc730, 0x23a5800, A, 0x2446970,
                 0x1d65ea0, U, U], [0x29a96b7]),
    0x2dba5e0: (0x2dbab3c, 'revbool',
                [0x2368fe0, 0x2441910, A, 0x2441910, 0x24c8c30, 0x23a2250,
                 A, A, 0x2441910, A, 0x2441910, 0x1d660c0, A, U, U],
                [0x2a8574c, 0x2a857c5]),
}
ROLES = dict.fromkeys([0x234bbe0, 0x2368fe0], 'SpecFromIter')
ROLES.update(dict.fromkeys([0x2446970, 0x2441910], 'dying_next'))
ROLES.update(dict.fromkeys([0x24cc730, 0x24c8c30], 'binary_search_by'))
ROLES.update(dict.fromkeys([0x23a5800, 0x23a2250], 'BTreeMap'))
ROLES.update(dict.fromkeys([0x1d65ea0, 0x1d660c0], 'search_tree'))
ROLES.update({A: '_rjem_sdallocx', U: '_Unwind_Resume'})
def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        windows.append(dict(
            id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
            label=f"foundation L1Map {r['method']} (0x{a:x}, layout witnesses)",
            start=a, end=end, target_body_sha256=r['target_body_sha256'],
            source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                        length=end-a, body_sha256=r['source_body_sha256']),
            source_kind='First-party Rust entry with layout witnesses, callee identities open',
            boundary_basis='Complete #115 .text FDE and Rust 1.95.0 FUNC from src/node115-base/src/l1_map.rs agree outside object relocations. Caller and destination checks in census.py.',
            evidence=doc, relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def record(data, off):
    return data[off:off+4+struct.unpack_from('<I', data, off)[0]]


def destination(code, a, off):
    return a + off + 4 + struct.unpack_from('<i', code, off)[0]


def compare(a, target, code, fields, expected):
    if len(target) != len(code):
        return False
    pos = 0
    for f, dest in zip(fields, expected, strict=True):
        off = f['offset']
        if not pos <= off <= len(code)-4 or code[pos:off] != target[pos:off]:
            return False
        if code[off:off+4] != bytes(4) or destination(target, a, off) != dest:
            return False
        pos = off + 4
    return target[pos:] == code[pos:]


def extract(folder, dests):
    # Locate the only entry in post-ThinLTO objects, never the linked library.
    objs = [ELFFile(io.BytesIO(path.read_bytes()))
            for path in sorted(folder.glob('down.down.*.rcgu.o'))]
    (obj, sym), = [(o, s) for o in objs for s in o.get_section_by_name('.symtab').iter_symbols()
                if 'L1Map' in s.name and '5entry' in s.name and s['st_info']['type'] == 'STT_FUNC'
                and s['st_size']]
    idx = sym['st_shndx']
    sec = obj.get_section(idx)
    if not (sym['st_value'] == 0 and sym['st_size'] == sec.data_size and sec.name == '.text.' + sym.name):
        raise AssertionError()
    st = obj.get_section_by_name('.symtab')
    fields, names = [], []
    for r, d in zip(obj.get_section_by_name('.rela' + sec.name).iter_relocations(), dests, strict=True):
        s = st.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        if not (ROLES[d] in name and r['r_addend'] == -4):
            raise AssertionError()
        if not (r['r_info_type'] == (9 if d == A else 4)):
            raise AssertionError()
        fields.append(dict(offset=r['r_offset'], kind=r['r_info_type'], width=4, addend=-4))
        names.append(name.removeprefix('.text.'))
    lsda = obj.get_section_by_name('.gcc_except_table.' + sym.name)
    if not (obj.get_section_by_name('.rela' + lsda.name) is None):
        raise AssertionError()
    frame = obj.get_section_by_name('.eh_frame').data()
    loc, = [r['r_offset'] for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
            if st.get_symbol(r['r_info_sym'])['st_shndx'] == idx]
    fde = record(frame, loc - 8)
    cie = record(frame, loc - 4 - struct.unpack_from('<I', fde, 4)[0])
    sizes = {s.name:s['st_size'] for o in objs for s in o.get_section_by_name('.symtab').iter_symbols()
             if s['st_size'] and s.name in names}
    return sec.data(), fields, sym.name, names, lsda.data(), cie, fde, sizes


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    sys.path.insert(0, 'tools')
    from fde_extents import fde_extents
    sys.path.insert(0, str(HERE.parent / 'RE-008-node115-l1map-entry-layouts'))
    from verify import imports, rel32_callers
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print(HERE, 'Linux x86-64 node #115', SHA)
    print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    base = Path('src/node115-base/src/l1_map.rs')
    print(base, sha(base.read_bytes()))
    imp, _ = imports(image)
    print(imp[hex(A)], imp[hex(U)])
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    frames = fde_extents(image)[1]
    by_start = {f['start']: f for f in frames}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    blob, records = b'', []
    for a, (end, unit, dests, calls) in TARGETS.items():
        builds = []
        for root in sys.argv[1:3]:
            folder = Path(root) / unit
            if not ((folder / 'l1map.rs').read_bytes() == base.read_bytes() + (HERE / (unit+'-users.rs')).read_bytes()):
                raise AssertionError()
            if not ((folder / 'test.rs').read_bytes() == (HERE / (unit+'.rs')).read_bytes()):
                raise AssertionError()
            if not ((folder / 'allocator.rs').read_bytes() == (HERE / 'allocator.rs').read_bytes()):
                raise AssertionError()
            builds.append(extract(folder, dests))
            print(unit, 'object body', sha(builds[-1][0]))
        if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve() and builds[0] == builds[1]):
            raise AssertionError()
        code, fields, symbol, names, lsda, cie, fde, sizes = builds[0]
        frame = by_start[a]
        if not (frame['end'] == end and frame['lsda'] and frame['section'] == '.text'):
            raise AssertionError()
        target = read(a, end-a)
        print(hex(a), hex(end), symbol, 'FDE', hex(frame['fde']), 'LSDA', hex(frame['lsda']))
        tf = read(frame['fde'], 4 + int.from_bytes(read(frame['fde'], 4), 'little'))
        tc = read(frame['cie'], len(cie))
        if not (tc[:19] == cie[:19] and tc[23:] == cie[23:] and tc[18] == 0x9b):
            raise AssertionError()
        if not (tf[12:17] == fde[12:17] and tf[16] == 4):
            raise AssertionError()
        if not (tf[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0')):
            raise AssertionError()
        if not (read(frame['lsda'], len(lsda)) == lsda):
            raise AssertionError()
        print('CIE', tc.hex(), cie.hex(), 'FDE', tf.hex(), fde.hex(), 'LSDA', lsda.hex())
        if not (compare(a, target, code, fields, dests)):
            raise AssertionError()
        if not (not compare(a, target[:-1], code, fields, dests)):
            raise AssertionError()
        if not (not compare(a, target+b'\x00', code, fields, dests)):
            raise AssertionError()
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            if not (not compare(a, bad, code, fields, dests)):
                raise AssertionError()
        raw = sum(x == y for x, y in zip(target, code))
        print('raw', raw, '/', len(code), 'outside fields equal', len(code)-4*len(fields),
              'rejected short, long and', len(code), 'single-byte mutations')
        if not (rel32_callers(image, a) == calls):
            raise AssertionError()
        for call in calls:
            parent, = [f for f in frames if f['start'] <= call < f['end']]
            start = parent['start']
            inst = list(decoder.disasm(read(start, call+5-start), start))[-1]
            if not (inst.address == call and inst.mnemonic == 'call' and inst.bytes[0] == 0xe8):
                raise AssertionError()
            if not (destination(inst.bytes, call, 1) == a):
                raise AssertionError()
            print('caller', hex(start), 'site', hex(call), inst.bytes.hex())
        for f, d, name in zip(fields, dests, names):
            if d not in (A, U):
                if not (by_start[d]['section'] == '.text'):
                    raise AssertionError()
            print('+%#x kind %d -> %#x' % (f['offset'], f['kind'], d), name,
                  'source/target sizes', sizes.get(name), by_start[d]['end']-d if d in by_start else None)
        records.append(dict(start=a, end=end, method='entry '+unit, symbol=symbol, raw_equal=raw,
                            source_offset=len(blob), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), relocations=fields, destinations=dests,
                            calls=calls, fde=frame, fde_sha256=sha(tf), source_references=names))
        blob += code
    doc = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
