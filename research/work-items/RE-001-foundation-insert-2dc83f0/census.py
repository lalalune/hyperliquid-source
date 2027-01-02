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
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = {
    0x2dbdf80: ('tag', [0x2adf7a2, 0x2cc8b63], 1273, 1270),
    0x2dc83f0: ('vectors', [0x2be7161], 1450, 1462),
}
MESSAGE, LOCATION = 0x5ee15f, 0x642faf0
EXPECT, PANIC, RESUME = 0x64df770, 0x64df4c0, 0x63f0a50
FREE = 0x64df4a0


WINDOW_PREFIX = 'node115-foundation-insert-tagvec-'
TARGETS = {
    0x2dbdf80: "four-byte key / tagged 48-byte value",
    0x2dc83f0: "u64 / 104-byte vector record",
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
            label=f"foundation L1Map {r['method']} (0x{a:x}, layout witnesses)",
            start=a, end=end, target_body_sha256=r['target_body_sha256'],
            source=dict(path=blob, encoding='binary', offset=r['source_offset'],
                        length=end-a, body_sha256=r['source_body_sha256']),
            source_kind='First-party Rust insert with layout witnesses, callee identities open',
            boundary_basis='Complete #115 .text FDE and Rust 1.95.0 FUNC from ThinLTO insert harness agree outside object relocations. Caller and destination checks in census.py.',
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


def extract(root, layout):
    # Resolve all symbols against the post-ThinLTO object set before linking.
    defs = {}
    for path in sorted((root / layout).glob('probe.probe*.o')):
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
        if table is None:
            return
        syms = obj.get_section_by_name('.symtab')
        for r in table.iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            name = sym.name or obj.get_section(sym['st_shndx']).name.removeprefix('.text.')
            yield r['r_offset'], r['r_info_type'], r['r_addend'], name

    def body(name):
        obj, sec, code = section(name)
        if not (sec.name.startswith('.text.') and defs[name][0][1]['st_info']['type'] == 'STT_FUNC' and len(code) == sec.data_size):
            raise AssertionError()
        fields, names = [], []
        for off, kind, add, ref in relas(obj, sec):
            if not (kind in (2, 4, 9) and add == -4):
                raise AssertionError()
            fields.append(dict(offset=off, kind=kind, width=4, addend=add))
            names.append(ref)
        return code, fields, names

    symbol, = [s for s in defs if '5L1Map' in s and '6insert' in s]
    code, fields, names = body(symbol)
    obj, sec, _ = section(symbol)
    lsda = obj.get_section_by_name('.gcc_except_table.' + symbol)
    if not (not obj.get_section_by_name('.rela' + lsda.name)):
        raise AssertionError()
    frame = obj.get_section_by_name('.eh_frame')
    pc, = [off for off, kind, add, name in relas(obj, frame) if name == symbol]
    fde = record(frame.data(), pc-8)
    cie = record(frame.data(), pc-4-struct.unpack_from('<I', fde, 4)[0])
    for i in ((8,) if layout == 'tag' else (9, 12)):
        if not (section(names[i])[2] == b'Out of bounds access'):
            raise AssertionError()
        obj, sec, loc = section(names[i+1])
        if not (loc == struct.pack('<QQII', 0, 24, 64, 17)):
            raise AssertionError()
        (off, kind, add, ref), = relas(obj, sec)
        if not ((off, kind, add) == (0, 1, 0)):
            raise AssertionError()
        if not (section(ref)[2].rstrip(b'\0') == b'base/src/l1_map/entry.rs'):
            raise AssertionError()
    if layout == "vectors":
        indices = (0, 1, 2, 3, 5, 6, 8, 16, 22)
        if not (names[16] == names[18] == names[20] != names[22]):
            raise AssertionError()
    else:
        indices = (0, 1, 2, 3, 4, 7)
    helpers = {i: body(names[i]) for i in indices}
    if not ({"_Unwind_Resume", "_rjem_sdallocx"} <= set(names)):
        raise AssertionError()
    return code, fields, symbol, names, lsda.data(), cie, fde, helpers


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    sys.path.insert(0, 'tools')
    from fde_extents import fde_extents
    sys.path.insert(0, 'research/work-items/RE-008-node115-l1map-entry-layouts')
    import verify
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print(HERE, 'Linux x86-64 node #115', SHA)
    print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    qualified = '--negative' not in sys.argv
    roots = [Path(x).resolve() for x in sys.argv[1:3]]
    if not (roots[0] != roots[1]):
        raise AssertionError()
    for path in sorted(roots[0].rglob('*.rs')):
        rel = path.relative_to(roots[0])
        if not (path.read_bytes() == (roots[1] / rel).read_bytes()):
            raise AssertionError()
        print(rel, sha(path.read_bytes()))
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    imp, _ = verify.imports(image)
    if not (verify.RELATIVE[FREE] == 0x635de30):
        raise AssertionError()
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
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records, blob = [], bytearray()
    for start, (layout, calls, length, negative) in CASES.items():
        first = extract(roots[0], layout)
        if not (first == extract(roots[1], layout)):
            raise AssertionError()
        code, fields, symbol, names, lsda, cie, fde, helpers = first
        print('Two builds agree', symbol, sha(code))
        control = [destination(code, 0, f['offset']) for f in fields]
        if not (compare(0, code, code, fields, control)):
            raise AssertionError()
        for bad in (code[:-1], code+b'\0'):
            if not (not compare(0, bad, code, fields, control)):
                raise AssertionError()
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            if not (not compare(0, bad, code, fields, control)):
                raise AssertionError()
        print('control accepted object, rejected short, extended and', len(code), 'low-bit flips')
        frame = by_start[start]
        if not (frame['section'] == '.text' and frame['end'] == start + length):
            raise AssertionError()
        target = read(start, length)
        print('target', hex(start), hex(frame['end']), sha(target))
        if not (verify.rel32_callers(image, start) == calls):
            raise AssertionError()
        for call in calls:
            parent, = [f['start'] for f in frames if f['start'] <= call < f['end']]
            inst = list(cs.disasm(read(parent, call+5-parent), parent))[-1]
            if not (inst.address == call and inst.bytes[0] == 0xe8 and inst.mnemonic == 'call'):
                raise AssertionError()
            if not (destination(inst.bytes, call, 1) == start):
                raise AssertionError()
            print('caller', hex(parent), 'site', hex(call), inst.bytes.hex())
        tf = read(frame['fde'], 4 + int.from_bytes(read(frame['fde'], 4), 'little'))
        tc = read(frame['cie'], len(cie))
        print('CIE', tc.hex(), cie.hex(), 'FDE', hex(frame['fde']), tf.hex(), fde.hex())
        if not (tc[:19] == cie[:19] and tc[23:] == cie[23:] and tc[18] == 0x9b):
            raise AssertionError()
        if not qualified:
            if not (len(code) == negative):
                raise AssertionError()
            if not (not compare(start, target, code, fields, [])):
                raise AssertionError()
            print("rejected original insert", len(code), len(target), "LSDA", lsda.hex())
            continue
        if not (len(code) == len(target)):
            raise AssertionError()
        if not (tf[12:17] == fde[12:17] and tf[16] == 4):
            raise AssertionError()
        if not (tf[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0')):
            raise AssertionError()
        print('LSDA', hex(frame['lsda']), read(frame['lsda'], len(lsda)).hex(), lsda.hex())
        if not (read(frame['lsda'], len(lsda)) == lsda):
            raise AssertionError()
        if layout == "tag":
            if not (target[0x3c6:0x3cc].hex() == "410fca410fcb"):
                raise AssertionError()
            if not (target[0x489:0x491].hex() == "48c7450002000000"):
                raise AssertionError()
            dests = [0x23679e0, 0x2440ab0, 0x24cc5b0, 0x23aefe0, 0x24bf460, FREE,
                     0x2440ab0, 0x26d8d20, MESSAGE, LOCATION, EXPECT, RESUME, RESUME]
        else:
            dests = [0x2352840, 0x247a840, 0x24c8160, 0x23afcc0, 0x247a840, 0x24bf1e0,
                     0x24fee80, FREE, 0x26d6950, MESSAGE, LOCATION, EXPECT, MESSAGE, LOCATION,
                     EXPECT, FREE, 0x2e02b20, RESUME, 0x2e02b20, RESUME, 0x2e02b20, RESUME,
                     0x243a410, RESUME, PANIC]
        mask = set()
        bindings = {}
        for f, n, addr in zip(fields, names, dests, strict=True):
            i = f['offset']
            if not (code[i:i+4] == bytes(4) and destination(target, start, i) == addr):
                raise AssertionError()
            if not (bindings.setdefault(n, addr) == addr):
                raise AssertionError()
            if addr in (MESSAGE, LOCATION):
                if not (f['kind'] == 2):
                    raise AssertionError()
            elif addr in (FREE, PANIC, EXPECT):
                if not (f['kind'] == 9):
                    raise AssertionError()
            else:
                if not (f['kind'] == 4):
                    raise AssertionError()
            mask.update(range(i, i+4))
            if f['kind'] == 4 and addr != RESUME:
                info = by_start[addr]['end'] - addr
            elif f['kind'] == 9:
                info = hex(verify.RELATIVE[addr]) if addr in (EXPECT, PANIC, FREE) else imp[hex(addr)]
            else:
                info = 'data' if f['kind'] == 2 else imp[hex(addr)]
            print(hex(i), f['kind'], hex(addr), info, n)
        if not (len(mask) == 4*len(dests)):
            raise AssertionError()
        if not (compare(start, target, code, fields, dests)):
            raise AssertionError()
        print('outside fields', len(code)-len(mask))
        for idx, (body, rel, refs) in helpers.items():
            addr = dests[idx]
            extent = by_start[addr]['end'] - addr
            captured = read(addr, extent)
            print('callee', hex(addr), extent, len(body), sha(captured), sha(body))
            if idx in (16, 22):
                if not (extent == len(body) == 189):
                    raise AssertionError()
            if idx == 2:
                if not (not rel and captured == body):
                    raise AssertionError()
            if extent != len(body):
                continue
            excluded = {r['offset']+j for r in rel for j in range(4)}
            diff = [i for i, (x,y) in enumerate(zip(captured, body)) if i not in excluded and x != y]
            print('  non-field differences', len(diff), 'fields', len(rel))
            if idx in (16, 22):
                if not (refs == ['_rjem_sdallocx'] * 5):
                    raise AssertionError()
                if not (compare(addr, captured, body, rel, [FREE] * 5)):
                    raise AssertionError()
                if not (not diff):
                    raise AssertionError()
            if diff:
                continue
            for f, ref in zip(rel, refs, strict=True):
                off = f['offset']
                print('  ', hex(off), f['kind'], hex(destination(captured, addr, off)), ref)
        publish(records, blob, start, target, code, fields, dests, symbol, names, calls, frame, tf)
    if not qualified:
        return
    if not ([r['start'] for r in records] == list(TARGETS)):
        raise AssertionError()
    doc = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', bytes(blob))]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


def publish(records, blob, start, target, code, fields, dests, symbol, names, calls, frame, tf):
    if not (compare(start, target, code, fields, dests)):
        raise AssertionError()
    for bad in (target[:-1], target+b'\0'):
        if not (not compare(start, bad, code, fields, dests)):
            raise AssertionError()
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not compare(start, bad, code, fields, dests)):
            raise AssertionError()
    raw = sum(a == b for a, b in zip(target, code))
    print('qualified', hex(start), 'raw', raw, 'outside fields', len(code)-4*len(fields),
          'short, extended and', len(target), 'target mutations rejected')
    if start not in TARGETS:
        return
    records.append(dict(start=start, end=start+len(code), method='insert ' + TARGETS[start], symbol=symbol, raw_equal=raw,
                    source_offset=len(blob), source_body_sha256=sha(code), target_body_sha256=sha(target),
                    relocations=fields, destinations=dests, calls=calls, fde=frame,
                    fde_sha256=sha(tf), source_references=names))
    blob.extend(code)


if __name__ == '__main__':
    main()
