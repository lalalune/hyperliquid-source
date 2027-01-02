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
START = 0x2dc6610
MESSAGE, LOCATION = 0x5ee15f, 0x642faf0
EXPECT, RESUME = 0x64df770, 0x63f0a50
FREE = 0x64df4a0


WINDOW_PREFIX = 'node115-foundation-insert-twap-'
TARGETS = [0x2dc6610]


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


def extract(root):
    # Resolve all symbols against the post-ThinLTO object set before linking.
    defs = {}
    for path in sorted(root.glob('probe.probe*.o')):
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
        if not (sec.name == '.text.' + name and len(code) == sec.data_size):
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
    for i in (14,17):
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
    helpers = {i: body(names[i]) for i in (0, 1, 4, 5, 6, 12)}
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
    qualified = '--qualified' in sys.argv or '--write' in sys.argv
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
    code, fields, symbol, names, lsda, cie, fde, helpers = first
    print('Two builds agree', symbol, sha(code))
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    imp, _ = verify.imports(image)
    if not (verify.RELATIVE[FREE] == 0x635de30):
        raise AssertionError()
    for slot, addr in [(EXPECT, 0x1680bd0), (LOCATION, 0x4402cd)]:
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
    frame = by_start[START]
    start, calls = START, [0x2b7e545]
    if not (frame['section'] == '.text' and frame['end'] == START + 2115):
        raise AssertionError()
    target = read(START, 2115)
    if not (len(code) == len(target)):
        raise AssertionError()
    print('target', hex(START), hex(frame['end']), sha(target))
    if not (verify.rel32_callers(image, START) == calls):
        raise AssertionError()
    parent = by_start[0x2b7d0a0]
    call = 0x2b7e545
    if not (parent['start'] <= call < parent['end']):
        raise AssertionError()
    inst = list(cs.disasm(read(parent['start'], call+5-parent['start']), parent['start']))[-1]
    if not (inst.address == call and inst.bytes[0] == 0xe8 and inst.mnemonic == 'call'):
        raise AssertionError()
    if not (destination(inst.bytes, call, 1) == START):
        raise AssertionError()
    print('caller', hex(parent['start']), hex(parent['end']), 'site', hex(call), inst.bytes.hex())
    tf = read(frame['fde'], 4 + int.from_bytes(read(frame['fde'], 4), 'little'))
    tc = read(frame['cie'], len(cie))
    print('CIE', tc.hex(), cie.hex(), 'FDE', hex(frame['fde']), tf.hex(), fde.hex())
    if not (tc[:19] == cie[:19] and tc[23:] == cie[23:] and tc[18] == 0x9b):
        raise AssertionError()
    if not (tf[12:17] == fde[12:17] and tf[16] == 4):
        raise AssertionError()
    if not (tf[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0')):
        raise AssertionError()
    print('LSDA', hex(frame['lsda']), read(frame['lsda'], len(lsda)).hex(), lsda.hex())
    if not (read(frame['lsda'], len(lsda)) == lsda):
        raise AssertionError()

    dests = [0x2363bf0, 0x2449d10, FREE, 0x2449d10, 0x24ca6c0, 0x23aaf20, 0x24bfc20,
             FREE, FREE, 0x2449d10, FREE, 0x2449d10, 0x26dd870, FREE, MESSAGE, LOCATION,
             EXPECT, MESSAGE, LOCATION, EXPECT, FREE, RESUME]
    bindings = {}
    print('operand offsets compiled, target, type, destination, symbol')
    for j, (f, n, addr) in enumerate(zip(fields, names, dests, strict=True)):
        i = f['offset']
        off = 0x392 if j == 7 and not qualified else i
        if j == 7 and not qualified:
            if not (i == 0x399 and code[i-3:i] == target[off-3:off] == bytes.fromhex('4c8b35')):
                raise AssertionError()
        if not (code[i:i+4] == bytes(4) and destination(target, START, off) == addr):
            raise AssertionError()
        if not (bindings.setdefault(n, addr) == addr):
            raise AssertionError()
        print(hex(i), hex(off), f['kind'], hex(addr), n)
    if not (bindings['_rjem_sdallocx'] == FREE and bindings['_Unwind_Resume'] == RESUME):
        raise AssertionError()
    if qualified:
        if not (fields[7]['offset'] == 0x392):
            raise AssertionError()
    else:
        # Offset 0x399 is in padding in the target. Never mask this shifted field.
        if not (not compare(START, target, code, fields, dests)):
            raise AssertionError()
        if not (target[0x31d:0x325] == bytes.fromhex('4889d8e9fa030000')):
            raise AssertionError()
        if not (code[0x31d:0x32c] == bytes.fromhex('493b5f180f82fe030000e957040000')):
            raise AssertionError()
        if not (target[0x71f:0x725] == bytes.fromhex('493b4718735e')):
            raise AssertionError()
        if not (code[0x71f:0x725] == bytes.fromhex('483b4818735e')):
            raise AssertionError()
        if not (target[0x6f3:0x709] == code[0x6f3:0x709]):
            raise AssertionError()
        if not (target[0x725:0x72c] == code[0x725:0x72c] == bytes.fromhex('49c70602000000')):
            raise AssertionError()
        raw = sum(x == y for x, y in zip(target, code))
        if not (raw == 1899 and len(fields) == 22):
            raise AssertionError()
        print('raw', raw, '/', len(code), 'rejected, no shared relocation mask')
    for label, buf in [('target', target), ('compiled', code)]:
        for insn in cs.disasm(buf, START):
            off = insn.address - START
            if (off in (0xa, 0x256, 0x318, 0x767) or 0x31d <= off <= 0x32c
                    or 0x38f <= off < 0x3a0 or 0x6f3 <= off <= 0x725):
                print(label, hex(off), insn.bytes.hex(), (insn.mnemonic + ' ' + insn.op_str).rstrip())

    for idx, (body, rel, refs) in helpers.items():
        addr = dests[idx]
        extent = by_start[addr]['end'] - addr
        cap = read(addr, extent)
        print('callee', hex(addr), extent, len(body), sha(cap), sha(body))
        if idx in (0, 5, 6):
            if not ((extent, len(body)) == {0: (917, 825), 5: (392, 391), 6: (346, 345)}[idx]):
                raise AssertionError()
            continue
        if not (extent == len(body)):
            raise AssertionError()
        count = sum(x == y for x, y in zip(cap, body))
        print('  raw', count, 'fields', len(rel))
        if idx == 1:
            if not (count == 140 and cap[23] != body[23]):
                raise AssertionError()
            if not (all(not f['offset'] <= 23 < f['offset'] + 4 for f in rel)):
                raise AssertionError()
            print('  rejected even at equal extent', cap[:32].hex(), body[:32].hex())
            continue
        expected = [] if idx == 4 else [
            0x1c93e40, 0x64df480, 0x64df490, 0x4585c0, 0x641fab8,
            0x64df730, FREE, RESUME,
        ]
        for f, ref, dst in zip(rel, refs, expected, strict=True):
            print('  ', hex(f['offset']), f['kind'], hex(dst), ref)
        if not ((extent, count, len(rel)) == {4: (289, 289, 0), 12: (433, 401, 8)}[idx]):
            raise AssertionError()
        if not (compare(addr, cap, body, rel, expected)):
            raise AssertionError()
        for j in range(extent):
            bad = bytearray(cap)
            bad[j] ^= 1
            if not (not compare(addr, bad, body, rel, expected)):
                raise AssertionError()
        print('  fixed destination control rejected', extent, 'mutations')


    if qualified:
        publish(start, target, code, fields, dests, symbol, names, calls, frame, tf)


def publish(start, target, code, fields, dests, symbol, names, calls, frame, tf):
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
    records = [dict(start=start, end=start+len(code), method='insert u64 / TWAP state layout', symbol=symbol, raw_equal=raw,
                    source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(target),
                    relocations=fields, destinations=dests, calls=calls, fde=frame,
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
