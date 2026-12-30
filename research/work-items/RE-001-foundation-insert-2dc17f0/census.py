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
    0x2daee20: ('priority', [0x23eea6a, 0x23f3b18], 1215, 1190),
    0x2dc17f0: ('record', [0x2ace2e7, 0x2ad2308], 1110, 1126),
    0x2dc4cf0: ('vector', [0x2a86f36], 1773, 1733),
}
SHARED, COPY = 0x642fad8, 0x64df508
MESSAGE, LOCATION = 0x5ee15f, 0x642faf0
EXPECT, PANIC, RESUME = 0x64df770, 0x64df4c0, 0x63f0a50
FREE = 0x64df4a0


WINDOW_PREFIX = 'node115-foundation-insert-ordered-'
TARGETS = {
    0x2daee20: "descending u32 then ascending u64 / u64",
    0x2dc17f0: "u64 / 168-byte record",
    0x2dc4cf0: "u64 / vector of eight-byte elements",
}
DESTINATIONS = {
    'priority': [0x23525b0, 0x2447830, 0x24cacc0, 0x23a7ff0, 0x24bd180, FREE,
                 0x2447830, 0x26de3d0, MESSAGE, LOCATION, EXPECT, MESSAGE, SHARED,
                 EXPECT, RESUME, RESUME],
    'record': [0x2362530, 0x247b3b0, 0x24c64a0, 0x23a1f10, 0x247b3b0, COPY,
               0x24b98a0, 0x2501670, FREE, COPY, COPY, COPY, 0x26def20, COPY,
               MESSAGE, LOCATION, EXPECT, MESSAGE, LOCATION, EXPECT, FREE,
               0x2dfa400, PANIC, 0x2437be0, RESUME, PANIC],
    'vector': [0x23692f0, 0x2441210, FREE, 0x2441210, 0x24c5770, 0x23ae4c0,
               0x24c0490, FREE, FREE, 0x2441210, FREE, 0x2441210, 0x26df0b0,
               FREE, MESSAGE, LOCATION, EXPECT, MESSAGE, LOCATION, EXPECT, FREE, RESUME],
}


def operands(code):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    result = {}
    size = 0
    for ins in cs.disasm(code, 0):
        size += ins.size
        if ins.mnemonic == 'call' and ins.imm_size == 4:
            result[ins.address+ins.imm_offset] = 4
        if ins.disp_size == 4 and any(op.type == capstone.x86.X86_OP_MEM and
                op.mem.base == capstone.x86.X86_REG_RIP for op in ins.operands):
            result[ins.address+ins.disp_offset] = 2 if ins.mnemonic == 'lea' else 9
    assert size == len(code)
    return result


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
        assert sec.name.startswith('.text.') and defs[name][0][1]['st_info']['type'] == 'STT_FUNC' and len(code) == sec.data_size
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
    messages = [i for i, name in enumerate(names) if name.endswith('13expect_failed')]
    locations = {}
    for idx in messages:
        i = idx - 2
        assert section(names[i])[2] == b'Out of bounds access'
        obj, sec, loc = section(names[i+1])
        locations[i+1] = {struct.pack('<QQII', 0, 24, 60, 13): SHARED,
                          struct.pack('<QQII', 0, 24, 64, 17): LOCATION}[loc]
        print('index', layout, hex(fields[i+1]['offset']), loc.hex(), hex(locations[i+1]), flush=True)
        (off, kind, add, ref), = relas(obj, sec)
        assert (off, kind, add) == (0, 1, 0)
        assert section(ref)[2].rstrip(b'\0') == b'base/src/l1_map/entry.rs'
    indices = []
    for i, field in enumerate(fields):
        if field['kind'] == 4 and names[i] != '_Unwind_Resume' and names[i] not in names[:i]:
            indices.append(i)
    helpers = {i: body(names[i]) for i in indices}
    assert {"_Unwind_Resume", "_rjem_sdallocx"} <= set(names)
    return code, fields, symbol, names, lsda.data(), cie, fde, helpers, locations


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
    swapped = '--swapped' in sys.argv
    qualified = '--negative' not in sys.argv
    roots = [Path(x).resolve() for x in sys.argv[1:3]]
    assert roots[0] != roots[1]
    for path in sorted(roots[0].rglob('*.rs')):
        rel = path.relative_to(roots[0])
        assert path.read_bytes() == (roots[1] / rel).read_bytes()
        print(rel, sha(path.read_bytes()), flush=True)
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    imp, _ = verify.imports(image)
    assert read(SHARED, 24) == struct.pack('<QQII', 0, 24, 60, 13)
    rows = subprocess.check_output(['readelf', '-rW', 'artifacts/node/115/hl-node'], text=True)
    row, = [l.split() for l in rows.splitlines() if l.startswith(f'{COPY:016x} ')]
    assert row[2] == 'R_X86_64_GLOB_DAT' and row[4] == 'memcpy@GLIBC_2.14'
    imp[hex(COPY)] = row[2] + ' ' + row[4]
    print('shared index', hex(SHARED), read(SHARED, 24).hex(), imp[hex(COPY)], flush=True)
    assert 'memcpy' in str(imp[hex(COPY)])
    assert verify.RELATIVE[FREE] == 0x635de30
    for slot, addr in [(PANIC, 0x1680cab), (EXPECT, 0x1680bd0), (LOCATION, 0x4402cd), (SHARED, 0x4402cd)]:
        assert verify.RELATIVE[slot] == addr
        print(hex(slot), 'RELATIVE', hex(addr), flush=True)
    assert read(MESSAGE, 20) == b'Out of bounds access'
    assert read(LOCATION, 24) == struct.pack('<QQII', 0, 24, 64, 17)
    assert read(0x4402cd, 24) == b'base/src/l1_map/entry.rs'
    print(imp[hex(RESUME)], read(MESSAGE, 20), read(LOCATION, 24).hex(), read(0x4402cd, 24), flush=True)
    frames = fde_extents(image)[1]
    by_start = {f['start']: f for f in frames}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records, blob = [], bytearray()
    for start, (layout, calls, length, negative) in CASES.items():
        if swapped and layout != 'priority':
            continue
        first = extract(roots[0], layout)
        assert first == extract(roots[1], layout)
        code, fields, symbol, names, lsda, cie, fde, helpers, locations = first
        print('Two builds agree', symbol, sha(code), flush=True)
        control = [destination(code, 0, f['offset']) for f in fields]
        assert compare(0, code, code, fields, control)
        for bad in (code[:-1], code+b'\0'):
            assert not compare(0, bad, code, fields, control)
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            assert not compare(0, bad, code, fields, control)
        print('control accepted object, rejected short, extended and', len(code), 'low-bit flips', flush=True)
        frame = by_start[start]
        assert frame['section'] == '.text' and frame['end'] == start + length
        target = read(start, length)
        print('target', hex(start), hex(frame['end']), sha(target), flush=True)
        assert verify.rel32_callers(image, start) == calls
        for call in calls:
            parent, = [f['start'] for f in frames if f['start'] <= call < f['end']]
            inst = list(cs.disasm(read(parent, call+5-parent), parent))[-1]
            assert inst.address == call and inst.bytes[0] == 0xe8 and inst.mnemonic == 'call'
            assert destination(inst.bytes, call, 1) == start
            print('caller', hex(parent), 'site', hex(call), inst.bytes.hex(), flush=True)
        tf = read(frame['fde'], 4 + int.from_bytes(read(frame['fde'], 4), 'little'))
        tc = read(frame['cie'], len(cie))
        print('CIE', tc.hex(), cie.hex(), 'FDE', hex(frame['fde']), tf.hex(), fde.hex(), flush=True)
        assert tc[:19] == cie[:19] and tc[23:] == cie[23:] and tc[18] == 0x9b
        if not qualified:
            assert len(code) == negative
            assert not compare(start, target, code, fields, [])
            print("rejected control insert", len(code), len(target), "LSDA", lsda.hex(), flush=True)
            continue
        assert len(code) == len(target)
        assert tf[12:17] == fde[12:17] and tf[16] == 4
        assert tf[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0')
        print('LSDA', hex(frame['lsda']), read(frame['lsda'], len(lsda)).hex(), lsda.hex(), flush=True)
        assert read(frame['lsda'], len(lsda)) == lsda
        dests = DESTINATIONS[layout]
        assert operands(target) == operands(code) == {f['offset']: f['kind'] for f in fields}
        with_locations = [locations.get(i, addr) for i, addr in enumerate(dests)]
        if swapped:
            assert locations == {9: SHARED, 12: LOCATION}
            assert compare(start, target, code, fields, dests)
            assert not compare(start, target, code, fields, with_locations)
            print('rejected swapped index locations, identical outside relocation fields',
                  [(hex(fields[i]['offset']), hex(dests[i]), hex(addr)) for i, addr in locations.items()], flush=True)
            return
        assert with_locations == dests
        if layout == 'record':
            assert names[21] != names[23]
        assert [i for i, n in enumerate(names) if n.endswith('13expect_failed')] == [
            i for i, addr in enumerate(dests) if addr == EXPECT]
        mask = set()
        bindings = {}
        for f, n, addr in zip(fields, names, dests, strict=True):
            i = f['offset']
            assert code[i:i+4] == bytes(4) and destination(target, start, i) == addr
            assert bindings.setdefault(n, addr) == addr
            if addr in (MESSAGE, LOCATION, SHARED):
                assert f['kind'] == 2
            elif addr in (FREE, PANIC, EXPECT, COPY):
                if addr == COPY:
                    assert n == 'memcpy'
                if addr == FREE:
                    assert n == '_rjem_sdallocx'
                if addr == PANIC:
                    assert n.endswith('16panic_in_cleanup')
                assert f['kind'] == 9
            else:
                assert f['kind'] == 4
            mask.update(range(i, i+4))
            if f['kind'] == 4 and addr != RESUME:
                info = by_start[addr]['end'] - addr
            elif f['kind'] == 9:
                info = hex(verify.RELATIVE[addr]) if addr in (EXPECT, PANIC, FREE) else imp[hex(addr)]
            else:
                info = 'data' if f['kind'] == 2 else imp[hex(addr)]
            print(hex(i), f['kind'], hex(addr), info, n, flush=True)
        assert len(mask) == 4*len(dests)
        assert compare(start, target, code, fields, dests)
        print('outside fields', len(code)-len(mask), flush=True)
        for idx, (body, rel, refs) in helpers.items():
            addr = dests[idx]
            extent = by_start[addr]['end'] - addr
            captured = read(addr, extent)
            print('callee', hex(addr), extent, len(body), sha(captured), sha(body), flush=True)
            if addr in (0x24cacc0, 0x24c64a0, 0x24c5770):
                assert not rel and captured == body
            if extent != len(body):
                continue
            excluded = {r['offset']+j for r in rel for j in range(4)}
            diff = [i for i, (x,y) in enumerate(zip(captured, body)) if i not in excluded and x != y]
            print('  non-field differences', len(diff), 'fields', len(rel), flush=True)
            if diff:
                continue
            for f, ref in zip(rel, refs, strict=True):
                off = f['offset']
                print('  ', hex(off), f['kind'], hex(destination(captured, addr, off)), ref, flush=True)
        publish(records, blob, start, target, code, fields, dests, symbol, names, calls, frame, tf)
    if not qualified:
        return
    assert [r['start'] for r in records] == list(TARGETS)
    doc = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', bytes(blob))]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, sha(data), flush=True)


def publish(records, blob, start, target, code, fields, dests, symbol, names, calls, frame, tf):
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
    if start not in TARGETS:
        return
    records.append(dict(start=start, end=start+len(code), method='insert ' + TARGETS[start], symbol=symbol, raw_equal=raw,
                    source_offset=len(blob), source_body_sha256=sha(code), target_body_sha256=sha(target),
                    relocations=fields, destinations=dests, calls=calls, fde=frame,
                    fde_sha256=sha(tf), source_references=names))
    blob.extend(code)


if __name__ == '__main__':
    main()
