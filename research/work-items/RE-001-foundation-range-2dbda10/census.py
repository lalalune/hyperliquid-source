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
WINDOW_PREFIX = 'node115-foundation-prefix-range-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x2dbda10
TARGETS = [START]
DESTS = [0x1d66bc0, 0x24c4480, 0x644f690, 0x64df570]
CALL = 0x2be83f5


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
            source_kind='First-party Rust range with layout witnesses, callee identities open',
            boundary_basis='Complete #115 .text FDE and Rust 1.95.0 FUNC from probe.rs agree outside object relocations. Caller and destination checks in census.py.',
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


def extract(folder):
    if not ((folder / 'probe.rs').read_bytes() == (HERE / 'probe.rs').read_bytes()):
        raise AssertionError()
    objects = [ELFFile(io.BytesIO(path.read_bytes())) for path in sorted(folder.glob('down.down.*.rcgu.o'))]

    def find(name):
        (obj, sym), = [(obj, s) for obj in objects
                       for s in obj.get_section_by_name('.symtab').iter_symbols()
                       if s.name == name and s['st_size']]
        return obj, sym

    def body(name):
        obj, sym = find(name)
        sec = obj.get_section(sym['st_shndx'])
        if not (sym['st_info']['type'] == 'STT_FUNC'):
            raise AssertionError()
        if not (sym['st_value'] == 0 and sym['st_size'] == sec.data_size):
            raise AssertionError()
        return sec.data()

    obj, sym = find('prefix')
    fields, names = [], []
    st = obj.get_section_by_name('.symtab')
    for r in obj.get_section_by_name('.rela.text.prefix').iter_relocations():
        fields.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'], addend=r['r_addend']))
        names.append(st.get_symbol(r['r_info_sym']).name)
    if not ('find_leaf_edges_spanning_range' in names[0] and 'partition_point' in names[1]):
        raise AssertionError()
    if not ('slice_index_fail' in names[3]):
        raise AssertionError()
    if not ([f['kind'] for f in fields] == [4, 4, 2, 9] and all(f['addend'] == -4 for f in fields)):
        raise AssertionError()
    lo, ls = find(names[2])
    sec = lo.get_section(ls['st_shndx'])
    ptr, = lo.get_section_by_name('.rela'+sec.name).iter_relocations()
    if not (ptr['r_offset'] == ptr['r_addend'] == 0 and ptr['r_info_type'] == 1):
        raise AssertionError()
    path = lo.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym'])
    i = path['st_value']
    filename = lo.get_section(path['st_shndx']).data()[i:i+79]
    if not (filename == b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/slice/index.rs'):
        raise AssertionError()
    if not (sec.data() == struct.pack('<QQII',0,79,1020,51)):
        raise AssertionError()
    loc, = [r['r_offset'] for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
            if st.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx']]
    frame = obj.get_section_by_name('.eh_frame').data()
    fde = record(frame, loc-8)
    cie = record(frame, loc-4-struct.unpack_from('<I', fde, 4)[0])
    return (body('prefix'), fields, names, sec.data(), filename, fde, cie,
            [find(n)[1]['st_size'] for n in names[:2]], body('priority'), body('address'))


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    sys.path.insert(0, 'tools')
    from fde_extents import fde_extents
    sys.path.insert(0, str(HERE.parent / 'RE-008-node115-l1map-entry-layouts'))
    from verify import rel32_callers
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print(HERE, 'Linux x86-64 node #115', SHA)
    print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    by_start = {f['start']: f for f in fde_extents(image)[1]}
    def target(va):
        f = by_start[va]
        if not (f['section'] == '.text'):
            raise AssertionError()
        return read(va, f['end']-va)

    paths = [Path(p) for p in sys.argv[1:3]]
    if not (paths[0].resolve() != paths[1].resolve()):
        raise AssertionError()
    first = extract(paths[0])
    if not (first == extract(paths[1])):
        raise AssertionError()
    code, fields, names, location, filename, fde, cie, sizes, priority, address = first
    print('Two builds agree', sha(code))
    for va, candidate in [(0x2dbd590, priority), (0x2dbd7c0, address)]:
        print('Unregistered', hex(va), 'target', len(target(va)), 'compiled', len(candidate), sha(candidate))
    frame = by_start[START]
    if not (frame['end'] == 0x2dbdb1d and frame['lsda'] is None):
        raise AssertionError()
    t = target(START)
    if not (compare(START, t, code, fields, DESTS)):
        raise AssertionError()
    if not (not compare(START, t[:-1], code, fields, DESTS)):
        raise AssertionError()
    if not (not compare(START, t+b'\0', code, fields, DESTS)):
        raise AssertionError()
    for i in range(len(t)):
        bad = bytearray(t)
        bad[i] ^= 1
        if not (not compare(START, bad, code, fields, DESTS)):
            raise AssertionError()
    raw = sum(x == y for x,y in zip(t,code))
    print(hex(START), len(t), 'raw', raw, 'equal outside fields', len(t)-16,
          'rejected short, extended and all single-byte low-bit flips')
    tf = record(image, next(elf.address_offsets(frame['fde'])))
    print('target/source FDE', tf.hex(), fde.hex(), 'CIE', cie.hex())
    if not (read(frame['cie'],len(cie)) == cie):
        raise AssertionError()
    if not (tf[:4] == fde[:4] and tf[12:] == fde[12:]):
        raise AssertionError()
    if not (rel32_callers(image, START) == [CALL]):
        raise AssertionError()
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    start = 0x2bdf8f0
    if not (by_start[start]['end'] >= CALL+5):
        raise AssertionError()
    for site, va in [(0x2be83c8,0x2dbd7c0),(CALL,START)]:
        ins = list(cs.disasm(read(start,site+5-start),start))[-1]
        if not (ins.address == site and ins.bytes[0] == 0xe8 and destination(ins.bytes,site,1)==va):
            raise AssertionError()
        print('caller',hex(start),hex(site),ins.bytes.hex(),hex(va))
    # The boundary predicate lives in the reached helper, outside prefix.
    call, zero, test, flag, add_base, add_flag = cs.disasm(read(0x24c45ee,19),0x24c45ee)
    if not (call.bytes[:2] == b'\xff\x15' and destination(call.bytes, call.address, 2) == 0x64dfb50):
        raise AssertionError()
    sym, = [elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
            for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_offset']==0x64dfb50 and r['r_info_type']==6]
    if not (sym == 'memcmp' and test.op_str == 'eax, eax' and test.mnemonic == 'test'):
        raise AssertionError()
    if not (flag.mnemonic == 'setle' and flag.op_str == 'cl'):
        raise AssertionError()
    if not (add_flag.mnemonic == 'add' and add_flag.op_str == 'r14, rcx'):
        raise AssertionError()
    print('partition tail',hex(call.address),sym,read(0x24c45ee,19).hex(),flag.mnemonic)
    for f,n,v in zip(fields,names,DESTS):
        print(hex(f['offset']),n,'->',hex(v))
    print('helper sizes source',sizes,'target',list(map(lambda a:len(target(a)), DESTS[:2])))
    rel = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type']==8 and r['r_info_sym']==0}
    if not (rel[DESTS[2]] == 0x44d3f6 and read(0x44d3f6,79) == filename):
        raise AssertionError()
    if not (read(DESTS[2]+8,16)==location[8:] and rel[DESTS[3]]==0x16817e0):
        raise AssertionError()
    if not (0x16817e0 in by_start):
        raise AssertionError()
    print(filename.decode(), '1020:51',location.hex(),'GOT -> 0x16817e0')
    rec = dict(start=START,end=frame['end'],method='range through inclusive 20-byte key',symbol='prefix',
               raw_equal=raw,source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(t),
               relocations=fields,destinations=DESTS,source_references=names,caller=CALL,fde=frame)
    doc = json.dumps(dict(target_sha256=SHA, records=[rec]), indent=2)+'\n'
    for name, data in [('census.json',doc.encode()),('bodies.bin',code)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes()==data):
            raise AssertionError()
        print(name,sha(data))


if __name__ == '__main__':
    main()
