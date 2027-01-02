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
WINDOW_PREFIX = 'node115-foundation-insert-set-'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2dbe480, 0x2dbe641
TARGETS = [START]
MESSAGE, LOCATION = 0x5ee15f, 0x642faf0
EXPECT, PANIC, RESUME = 0x64df770, 0x64df4c0, 0x63f0a50
DROPS = (0x2476150, 0x243a880)
DESTS = [0x2db40b0, 0x26d7e10, 0x24bf670, MESSAGE, LOCATION, EXPECT,
         MESSAGE, LOCATION, EXPECT, DROPS[0], PANIC, DROPS[1], RESUME, PANIC]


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
            source_kind='First-party Rust insert with layout witnesses, callee identities open',
            boundary_basis='Complete #115 .text FDE and Rust 1.95.0 FUNC from two-crate insert harness agree outside object relocations. Caller and destination checks in census.py.',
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


def extract(root):
    # Resolve all symbols against the post-ThinLTO object set before linking.
    defs = {}
    for path in sorted(root.glob('nested.*.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s['st_size'] and s.name:
                defs.setdefault(s.name, []).append((elf, s))

    def section(name):
        (obj, sym), = defs[name]
        sec = obj.get_section(sym['st_shndx'])
        off = sym['st_value']
        return obj, sec, sec.data()[off:off+sym['st_size']]

    def relas(obj, sec):
        table = obj.get_section_by_name('.rela' + sec.name)
        syms = obj.get_section_by_name('.symtab')
        for r in table.iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            name = sym.name or obj.get_section(sym['st_shndx']).name.removeprefix('.text.')
            yield r['r_offset'], r['r_info_type'], r['r_addend'], name

    def body(name):
        obj, sec, code = section(name)
        if not (sec.name == '.text.' + name and len(code) == sec.data_size):
            raise AssertionError()
        fields, names = [], []
        for off, kind, add, ref in relas(obj, sec):
            if not (kind in (2, 4, 9) and add == -4):
                raise AssertionError()
            fields.append(dict(offset=off, kind=kind, width=4, addend=add))
            names.append(ref)
        return code, fields, names

    symbol, = [s for s in defs if '5L1Mapy' in s and s.endswith('6insert')]
    code, fields, names = body(symbol)
    if not ([f['kind'] for f in fields] == [4,4,4,2,2,9,2,2,9,4,9,4,4,9]):
        raise AssertionError()
    roles = ['5entry', '12insert_entry', '10insert_mut', 'anon.', 'anon.', 'expect_failed',
             'anon.', 'anon.', 'expect_failed', '4Drop4drop', 'panic_in_cleanup',
             '4Drop4drop', '_Unwind_Resume', 'panic_in_cleanup']
    if not (all(role in name for role, name in zip(roles, names, strict=True))):
        raise AssertionError()
    for idx in (3, 6):
        if not (section(names[idx])[2] == b'Out of bounds access'):
            raise AssertionError()
        obj, sec, loc = section(names[idx+1])
        if not (loc == struct.pack('<QQII', 0, 24, 64, 17)):
            raise AssertionError()
        (off, kind, add, ref), = relas(obj, sec)
        if not ((off, kind, add) == (0, 1, 0)):
            raise AssertionError()
        if not (section(ref)[2].rstrip(b'\0') == b'base/src/l1_map/entry.rs'):
            raise AssertionError()

    obj, sec, _ = section(symbol)
    lsda = obj.get_section_by_name('.gcc_except_table.' + symbol)
    if not (not obj.get_section_by_name('.rela' + lsda.name)):
        raise AssertionError()
    frame = obj.get_section_by_name('.eh_frame')
    pc, = [off for off, kind, add, name in relas(obj, frame) if name == symbol]
    fde = record(frame.data(), pc-8)
    cie = record(frame.data(), pc-4-struct.unpack_from('<I', fde, 4)[0])
    if not (names[9].endswith('6nested') and names[11].endswith('5views')):
        raise AssertionError()
    extra = {}
    for idx in (0, 1, 2, 9, 11):
        dest = DESTS[idx]
        extra[dest] = body(names[idx])
        if dest in DROPS:
            child, = extra[dest][2]
            if not ('10dying_next' in child):
                raise AssertionError()
            extra[child] = body(child)
    return code, fields, symbol, names, lsda.data(), cie, fde, extra


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    sys.path.insert(0, 'tools')
    from fde_extents import fde_extents
    sys.path.insert(0, str(HERE.parent / 'RE-008-node115-l1map-entry-layouts'))
    import verify
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print(HERE, 'Linux x86-64 node #115', SHA)
    print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    roots = [Path(x).resolve() for x in sys.argv[1:3]]
    if not (roots[0] != roots[1]):
        raise AssertionError()
    for path in sorted(roots[0].rglob('*.rs')):
        rel = path.relative_to(roots[0])
        if not (path.read_bytes() == (roots[1] / rel).read_bytes()):
            raise AssertionError()
        print(rel, sha(path.read_bytes()))
    first = extract(roots[0])
    if not (first == extract(roots[1])):
        raise AssertionError()
    code, fields, symbol, names, lsda, cie, fde, extra = first
    print('Two builds agree', symbol, sha(code))
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    imp, _ = verify.imports(image)
    for slot, addr in [(PANIC, 0x1680cab), (EXPECT, 0x1680bd0), (LOCATION, 0x4402cd)]:
        if not (verify.RELATIVE[slot] == addr):
            raise AssertionError()
        print(hex(slot), 'RELATIVE', hex(addr))
    if not (read(MESSAGE, 20) == b'Out of bounds access'):
        raise AssertionError()
    if not (read(LOCATION, 24) == struct.pack('<QQII', 0, 24, 64, 17)):
        raise AssertionError()
    if not (read(0x4402cd, 24) == b'base/src/l1_map/entry.rs'):
        raise AssertionError()
    print(imp[hex(RESUME)], read(MESSAGE, 20), read(LOCATION, 24).hex(), read(0x4402cd, 24))
    frames = fde_extents(image)[1]
    by_start = {f['start']: f for f in frames}
    frame = by_start[START]
    if not (frame['end'] == END and frame['lsda'] and frame['section'] == '.text'):
        raise AssertionError()
    target = read(START, END-START)
    tf = read(frame['fde'], 4 + int.from_bytes(read(frame['fde'], 4), 'little'))
    tc = read(frame['cie'], len(cie))
    print('CIE', tc.hex(), cie.hex(), 'FDE', tf.hex(), fde.hex(), 'LSDA', lsda.hex())
    if not (tc[:19] == cie[:19] and tc[23:] == cie[23:] and tc[18] == 0x9b):
        raise AssertionError()
    if not (tf[12:17] == fde[12:17] and tf[16] == 4):
        raise AssertionError()
    if not (tf[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0')):
        raise AssertionError()
    if not (read(frame['lsda'], len(lsda)) == lsda):
        raise AssertionError()
    if not (compare(START, target, code, fields, DESTS)):
        raise AssertionError()
    if not (not compare(START, target[:-1], code, fields, DESTS)):
        raise AssertionError()
    if not (not compare(START, target+b'\0', code, fields, DESTS)):
        raise AssertionError()
    if not (not compare(START, target, code, fields, [DROPS[0] if d == DROPS[1] else d for d in DESTS])):
        raise AssertionError()
    for i in range(len(code)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not compare(START, bad, code, fields, DESTS)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(target, code))
    print(hex(START), len(code), 'raw', raw, 'outside fields equal', len(code)-4*len(fields),
          'rejected collapsed drops, short, long and', len(code), 'single-byte mutations')
    calls = verify.rel32_callers(image, START)
    if not (calls == [0x28cf82e]):
        raise AssertionError()
    call, = calls
    parent, = [f['start'] for f in frames if f['start'] <= call < f['end']]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    inst = list(decoder.disasm(read(parent, call+5-parent), parent))[-1]
    if not (inst.address == call and inst.mnemonic == 'call' and inst.bytes[0] == 0xe8):
        raise AssertionError()
    if not (destination(inst.bytes, call, 1) == START):
        raise AssertionError()
    print('caller', hex(parent), 'site', hex(call), read(call, 23).hex())
    for f, d, name in zip(fields, DESTS, names):
        print('+%#x kind %d -> %#x' % (f['offset'], f['kind'], d), name)
    for key, (buf, mask, refs) in extra.items():
        addr = key if isinstance(key, int) else 0x2444c50
        fr = by_start[addr]
        if not (fr['section'] == '.text'):
            raise AssertionError()
        data = read(addr, fr['end']-addr)
        print('Uncredited', hex(addr), 'source/target', len(buf), len(data), sha(buf), sha(data))
        if addr in DROPS:
            if not (len(buf) == 139 and mask == [dict(offset=119, kind=4, width=4, addend=-4)]):
                raise AssertionError()
            if not (compare(addr, data, buf, mask, [0x2444c50])):
                raise AssertionError()
            print('drop -> 0x2444c50', refs[0])
        elif len(buf) == len(data):
            observed = [destination(data, addr, f['offset']) for f in mask]
            if not (compare(addr, data, buf, mask, observed)):
                raise AssertionError()
            print('equal outside fields only, observed', [hex(d) for d in observed])
    records = [dict(start=START, end=END, method='insert u64 / set', symbol=symbol, raw_equal=raw,
                    source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(target),
                    relocations=fields, destinations=DESTS, calls=calls, fde=frame,
                    fde_sha256=sha(tf), source_references=names)]
    doc = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', code)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
