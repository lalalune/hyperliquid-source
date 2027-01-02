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
WINDOW_PREFIX = 'node115-foundation-level-defaults-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# End, Rust method, pinned helper/data destinations, selected caller instruction VAs.
ORDERING = HERE.parent / 'RE-001-node115-alt-vote-ordering'
VOTE = 0x4da6910
TARGETS = {
    0x3f15740: (0x3f1595f, 'or_insert_with', [0x370cfd0, 0x454c5e0, 0x7c624d, 0x647dc88, 0x64df770],
                [0x447563f, 0x4475918]),
    0x4da5f90: (0x4da61e7, 'or_default', [0x51ec330, 0x57eaa70, 0x9171a2, 0x649cc08, 0x64df770],
                [0x591190b]),
    0x4da7010: (0x4da7267, 'or_default', [0x51f1b30, 0x57ec5f0, 0x9171a2, 0x649cc08, 0x64df770],
                [0x5911bab]),
    VOTE: (0x4da6aaf, 'or_default', [0x64df508, 0x57ea950, 0x64df508, 0x51f4c80,
                                     0x9171a2, 0x649cc08, 0x64df770], [0x5378a52]),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    windows = []
    for i, r in enumerate(records):
        a, end = r['start'], r['end']
        windows.append(dict(
            id=WINDOW_PREFIX + format(a, 'x'), target='node115', component='foundation',
            label=f"foundation L1Map Entry::{r['method']} (0x{a:x}, layout witnesses)",
            start=a, end=end, target_body_sha256=r['target_body_sha256'],
            source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                        length=end-a, body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 .text FDE and Rust 1.95.0 FUNC from src/node115-base/src/l1_map.rs agree outside object relocations. Caller and destination checks in census.py.',
            evidence=doc, relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={blob: bodies_sha, doc: census_sha})


def build(unit):
    out = Path('work/level-defaults')
    out.mkdir(parents=True, exist_ok=True)
    cmd = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
           '--crate-type=lib', '-Copt-level=3', '-Coverflow-checks=on', '-Crelocation-model=pie',
           '-Clto=off', '-Ccodegen-units=1', '--emit=obj', str(HERE / (unit+'.rs'))]
    if unit == 'vote':
        dep = out / 'libbase_types.rlib'
        base = cmd[:4] + ['--crate-type=rlib', '--crate-name=base_types', '-O',
                          str(ORDERING / 'base-types/src/lib.rs'), '-o', str(dep)]
        print(*base)
        subprocess.run(base, check=True)
        cmd += ['--extern', 'base_types=' + str(dep)]
    objects = []
    for i in range(2):
        path = out / f'{unit}{i}.o'
        print(*cmd, '-o', path)
        subprocess.run(cmd + ['-o', path], check=True)
        objects.append(path.read_bytes())
        print('object', sha(objects[-1]))
    if not (objects[0] == objects[1]):
        raise AssertionError()
    return ELFFile(io.BytesIO(objects[0]))


def extract(obj, method, vote):
    symbols = obj.get_section_by_name('.symtab')
    sym, = [s for s in symbols.iter_symbols() if method in s.name and s['st_info']['type'] == 'STT_FUNC']
    idx = sym['st_shndx']
    sec = obj.get_section(idx)
    code = sec.data()
    if not (sym['st_value'] == 0 and sym['st_size'] == len(code)):
        raise AssertionError()
    fields = []
    roles = ['12insert_entry', '10insert_mut', '.rodata.', '.data.rel.ro.', 'expect_failed']
    kinds = [4, 4, 2, 2, 9]
    if vote:
        roles = ['memcpy', '10insert_mut', 'memcpy', '12insert_entry'] + roles[-3:]
        kinds = [9, 4, 9, 4, 2, 2, 9]
    for r in obj.get_section_by_name('.rela' + sec.name).iter_relocations():
        s = symbols.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        k, off = r['r_info_type'], r['r_offset']
        if not (roles[len(fields)] in name and r['r_addend'] == -4):
            raise AssertionError()
        if k == 4:
            print('helper', name, 'source length', obj.get_section(s['st_shndx']).data_size)
        if roles[len(fields)] == '.rodata.':
            if not (obj.get_section(s['st_shndx']).data() == b'Out of bounds access'):
                raise AssertionError()
        fields.append(dict(offset=off, kind=k, width=4, addend=-4))
    if not ([f['kind'] for f in fields] == kinds):
        raise AssertionError()
    frame = obj.get_section_by_name('.eh_frame').data()
    loc, = [r['r_offset'] for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
            if symbols.get_symbol(r['r_info_sym'])['st_shndx'] == idx]
    fde = record(frame, loc - 8)
    if not (struct.unpack_from('<I', fde, 12)[0] == len(code)):
        raise AssertionError()
    cie = record(frame, loc - 4 - struct.unpack_from('<I', fde, 4)[0])
    return code, fields, fde, cie, sym.name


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


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    sys.path.insert(0, 'tools')
    from fde_extents import eh_frame_records
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print(HERE, 'Linux x86-64 node #115', SHA)
    print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    for path in (HERE / 'roots.rs', Path('src/node115-base/src/l1_map.rs'),
                 HERE / 'vote.rs', ORDERING / 'src/action.rs', ORDERING / 'src/l1_map.rs',
                 ORDERING / 'base-types/src/lib.rs'):
        print(path, sha(path.read_bytes()))
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    _, frames = eh_frame_records(image)
    by_start = {f['start']: f for f in frames}
    reloc = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and r['r_info_sym'] == 0}
    imports = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] == 0x64df508]
    imp, = imports
    if not (imp['r_info_type'] == 6 and imp['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(imp['r_info_sym']).name == 'memcpy'):
        raise AssertionError()
    objects = {unit: build(unit) for unit in ['roots', 'vote']}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    blob, offsets, records = b'', {}, []
    for a, (end, method, dests, calls) in TARGETS.items():
        frame = by_start[a]
        if not (frame['end'] == end and frame['lsda'] is None):
            raise AssertionError()
        if not (text['sh_addr'] <= a < end <= text['sh_addr'] + text.data_size):
            raise AssertionError()
        target = read(a, end-a)
        print(hex(a), hex(end), method, 'FDE', hex(frame['fde']), 'LSDA absent')
        unit = 'vote' if a == VOTE else 'roots'
        code, fields, fde, cie, symbol = extract(objects[unit], method, a == VOTE)
        if a == VOTE:
            if not (read(0x5378a45, 1) == b'\xe8'):
                raise AssertionError()
            if not (destination(read(0x5378a45, 5), 0x5378a45, 1) == 0x4dcc0a0):
                raise AssertionError()
            print('previous call 0x5378a45 -> 0x4dcc0a0, GLOB_DAT 0x64df508 memcpy')
        # Only CIE distance and initial PC are link-dependent in these zR FDEs.
        if not (read(frame['cie'], len(cie)) == cie):
            raise AssertionError()
        tf = read(frame['fde'], len(fde))
        if not (tf[:4] == fde[:4] and tf[12:] == fde[12:]):
            raise AssertionError()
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
              'CIE + FDE program equal, rejected short, long and', len(code), 'single-byte mutations')
        for call in calls:
            parent, = [f for f in frames if f['start'] <= call < f['end']]
            start = parent['start']
            inst = list(decoder.disasm(read(start, call+5-start), start))[-1]
            if not (inst.address == call and inst.mnemonic == 'call' and inst.bytes[0] == 0xe8):
                raise AssertionError()
            if not (destination(inst.bytes, call, 1) == a):
                raise AssertionError()
            print('caller', hex(start), 'site', hex(call), inst.bytes.hex())
        for f, d in zip(fields, dests):
            print('+%#x kind %d -> %#x' % (f['offset'], f['kind'], d),
                  'target length ' + str(by_start[d]['end']-d) if f['kind'] == 4 else '-')
        if not (read(dests[-3], 20) == b'Out of bounds access'):
            raise AssertionError()
        loc = dests[-2]
        if not (struct.unpack('<QII', read(loc+8, 16)) == (24, 64, 17)):
            raise AssertionError()
        if not (read(reloc[loc], 24) == b'base/src/l1_map/entry.rs'):
            raise AssertionError()
        if not (reloc[dests[-1]] == 0x1680bd0 and 0x1680bd0 in by_start):
            raise AssertionError()
        key = (unit, method)
        if key not in offsets:
            offsets[key] = len(blob)
            blob += code
        if not (blob[offsets[key]:offsets[key]+len(code)] == code):
            raise AssertionError()
        records.append(dict(start=a, end=end, method=method, symbol=symbol, raw_equal=raw,
                            source_offset=offsets[key], source_body_sha256=sha(code),
                            target_body_sha256=sha(target), relocations=fields, destinations=dests,
                            calls=calls, fde=frame, fde_sha256=sha(tf)))
    doc = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
