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
        assert sec.name == '.text.' + name and len(code) == sec.data_size
        fields, names = [], []
        for off, kind, add, ref in relas(obj, sec):
            assert kind in (2, 4, 9) and add == -4
            fields.append(dict(offset=off, kind=kind, width=4, addend=add))
            names.append(ref)
        return code, fields, names

    symbol, = [s for s in defs if '5L1Map' in s and '6insert' in s]
    code, fields, names = body(symbol)
    obj, sec, _ = section(symbol)
    lsda = obj.get_section_by_name('.gcc_except_table.' + symbol)
    assert not obj.get_section_by_name('.rela' + lsda.name)
    frame = obj.get_section_by_name('.eh_frame')
    pc, = [off for off, kind, add, name in relas(obj, frame) if name == symbol]
    fde = record(frame.data(), pc-8)
    cie = record(frame.data(), pc-4-struct.unpack_from('<I', fde, 4)[0])
    for i in (14,17):
        assert section(names[i])[2] == b'Out of bounds access'
        obj, sec, loc = section(names[i+1])
        assert loc == struct.pack('<QQII', 0, 24, 64, 17)
        (off, kind, add, ref), = relas(obj, sec)
        assert (off, kind, add) == (0, 1, 0)
        assert section(ref)[2].rstrip(b'\0') == b'base/src/l1_map/entry.rs'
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
    assert sha(image) == SHA
    print(HERE, 'Linux x86-64 node #115', SHA, flush=True)
    print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__, flush=True)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip(), flush=True)
    qualified = '--qualified' in sys.argv or '--write' in sys.argv
    roots = [Path(x).resolve() for x in sys.argv[1:3]]
    assert roots[0] != roots[1]
    for path in sorted(roots[0].rglob('*.rs')):
        rel = path.relative_to(roots[0])
        assert path.read_bytes() == (roots[1] / rel).read_bytes()
        print(rel, sha(path.read_bytes()), flush=True)
    first = extract(roots[0])
    assert first == extract(roots[1])
    code, fields, symbol, names, lsda, cie, fde, helpers = first
    print('Two builds agree', symbol, sha(code), flush=True)
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    imp, _ = verify.imports(image)
    assert verify.RELATIVE[FREE] == 0x635de30
    for slot, addr in [(EXPECT, 0x1680bd0), (LOCATION, 0x4402cd)]:
        assert verify.RELATIVE[slot] == addr
        print(hex(slot), 'RELATIVE', hex(addr), flush=True)
    assert read(MESSAGE, 20) == b'Out of bounds access'
    assert read(LOCATION, 24) == struct.pack('<QQII', 0, 24, 64, 17)
    assert read(0x4402cd, 24) == b'base/src/l1_map/entry.rs'
    print(imp[hex(RESUME)], read(MESSAGE, 20), read(LOCATION, 24).hex(), read(0x4402cd, 24), flush=True)
    frames = fde_extents(image)[1]
    by_start = {f['start']: f for f in frames}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    control = [destination(code, 0, f['offset']) for f in fields]
    assert compare(0, code, code, fields, control)
    for bad in (code[:-1], code+b'\0'):
        assert not compare(0, bad, code, fields, control)
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        assert not compare(0, bad, code, fields, control)
    print('control accepted object, rejected short, extended and', len(code), 'low-bit flips', flush=True)
    frame = by_start[START]
    start, calls = START, [0x2b7e545]
    assert frame['section'] == '.text' and frame['end'] == START + 2115
    target = read(START, 2115)
    assert len(code) == len(target)
    print('target', hex(START), hex(frame['end']), sha(target), flush=True)
    assert verify.rel32_callers(image, START) == calls
    parent = by_start[0x2b7d0a0]
    call = 0x2b7e545
    assert parent['start'] <= call < parent['end']
    inst = list(cs.disasm(read(parent['start'], call+5-parent['start']), parent['start']))[-1]
    assert inst.address == call and inst.bytes[0] == 0xe8 and inst.mnemonic == 'call'
    assert destination(inst.bytes, call, 1) == START
    print('caller', hex(parent['start']), hex(parent['end']), 'site', hex(call), inst.bytes.hex(), flush=True)
    tf = read(frame['fde'], 4 + int.from_bytes(read(frame['fde'], 4), 'little'))
    tc = read(frame['cie'], len(cie))
    print('CIE', tc.hex(), cie.hex(), 'FDE', hex(frame['fde']), tf.hex(), fde.hex(), flush=True)
    assert tc[:19] == cie[:19] and tc[23:] == cie[23:] and tc[18] == 0x9b
    assert tf[12:17] == fde[12:17] and tf[16] == 4
    assert tf[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0')
    print('LSDA', hex(frame['lsda']), read(frame['lsda'], len(lsda)).hex(), lsda.hex(), flush=True)
    assert read(frame['lsda'], len(lsda)) == lsda

    dests = [0x2363bf0, 0x2449d10, FREE, 0x2449d10, 0x24ca6c0, 0x23aaf20, 0x24bfc20,
             FREE, FREE, 0x2449d10, FREE, 0x2449d10, 0x26dd870, FREE, MESSAGE, LOCATION,
             EXPECT, MESSAGE, LOCATION, EXPECT, FREE, RESUME]
    bindings = {}
    print('operand offsets compiled, target, type, destination, symbol', flush=True)
    for j, (f, n, addr) in enumerate(zip(fields, names, dests, strict=True)):
        i = f['offset']
        off = 0x392 if j == 7 and not qualified else i
        if j == 7 and not qualified:
            assert i == 0x399 and code[i-3:i] == target[off-3:off] == bytes.fromhex('4c8b35')
        assert code[i:i+4] == bytes(4) and destination(target, START, off) == addr
        assert bindings.setdefault(n, addr) == addr
        print(hex(i), hex(off), f['kind'], hex(addr), n, flush=True)
    assert bindings['_rjem_sdallocx'] == FREE and bindings['_Unwind_Resume'] == RESUME
    if qualified:
        assert fields[7]['offset'] == 0x392
    else:
        # Offset 0x399 is in padding in the target. Never mask this shifted field.
        assert not compare(START, target, code, fields, dests)
        assert target[0x31d:0x325] == bytes.fromhex('4889d8e9fa030000')
        assert code[0x31d:0x32c] == bytes.fromhex('493b5f180f82fe030000e957040000')
        assert target[0x71f:0x725] == bytes.fromhex('493b4718735e')
        assert code[0x71f:0x725] == bytes.fromhex('483b4818735e')
        assert target[0x6f3:0x709] == code[0x6f3:0x709]
        assert target[0x725:0x72c] == code[0x725:0x72c] == bytes.fromhex('49c70602000000')
        raw = sum(x == y for x, y in zip(target, code))
        assert raw == 1899 and len(fields) == 22
        print('raw', raw, '/', len(code), 'rejected, no shared relocation mask', flush=True)
    for label, buf in [('target', target), ('compiled', code)]:
        for insn in cs.disasm(buf, START):
            off = insn.address - START
            if (off in (0xa, 0x256, 0x318, 0x767) or 0x31d <= off <= 0x32c
                    or 0x38f <= off < 0x3a0 or 0x6f3 <= off <= 0x725):
                print(label, hex(off), insn.bytes.hex(), (insn.mnemonic + ' ' + insn.op_str).rstrip(), flush=True)

    for idx, (body, rel, refs) in helpers.items():
        addr = dests[idx]
        extent = by_start[addr]['end'] - addr
        cap = read(addr, extent)
        print('callee', hex(addr), extent, len(body), sha(cap), sha(body), flush=True)
        if idx in (0, 5, 6):
            assert (extent, len(body)) == {0: (917, 825), 5: (392, 391), 6: (346, 345)}[idx]
            continue
        assert extent == len(body)
        count = sum(x == y for x, y in zip(cap, body))
        print('  raw', count, 'fields', len(rel), flush=True)
        if idx == 1:
            assert count == 140 and cap[23] != body[23]
            assert all(not f['offset'] <= 23 < f['offset'] + 4 for f in rel)
            print('  rejected even at equal extent', cap[:32].hex(), body[:32].hex(), flush=True)
            continue
        expected = [] if idx == 4 else [
            0x1c93e40, 0x64df480, 0x64df490, 0x4585c0, 0x641fab8,
            0x64df730, FREE, RESUME,
        ]
        for f, ref, dst in zip(rel, refs, expected, strict=True):
            print('  ', hex(f['offset']), f['kind'], hex(dst), ref, flush=True)
        assert (extent, count, len(rel)) == {4: (289, 289, 0), 12: (433, 401, 8)}[idx]
        assert compare(addr, cap, body, rel, expected)
        for j in range(extent):
            bad = bytearray(cap)
            bad[j] ^= 1
            assert not compare(addr, bad, body, rel, expected)
        print('  fixed destination control rejected', extent, 'mutations', flush=True)


    if qualified:
        publish(start, target, code, fields, dests, symbol, names, calls, frame, tf)


def publish(start, target, code, fields, dests, symbol, names, calls, frame, tf):
    assert compare(start, target, code, fields, dests)
    for bad in (target[:-1], target+b'\0'):
        assert not compare(start, bad, code, fields, dests)
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not compare(start, bad, code, fields, dests)
    raw = sum(a == b for a, b in zip(target, code))
    print('qualified', hex(start), 'raw', raw, 'outside fields', len(code)-4*len(fields),
          'short, extended and', len(target), 'target mutations rejected', flush=True)
    records = [dict(start=start, end=start+len(code), method='insert u64 / TWAP state layout', symbol=symbol, raw_equal=raw,
                    source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(target),
                    relocations=fields, destinations=dests, calls=calls, fde=frame,
                    fde_sha256=sha(tf), source_references=names)]
    doc = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', code)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, sha(data), flush=True)


if __name__ == '__main__':
    main()
