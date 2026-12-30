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
    0x2dc2a60: ('Swap208', [0x22b67f3, 0x22b80b3],
                [0x234fb30, 0x2480b30, 0x23b5020, 0x24c0350, 0x25006c0, 0x26d6fb0, 0x2dd7600, 0x2428410]),
    0x2dc31b0: ('Swap200', [0x22b7033, 0x22b7873],
                [0x235fc00, 0x24832e0, 0x239f4d0, 0x24bb5a0, 0x24ff0b0, 0x26dcf60, 0x2dd80f0, 0x2428930]),
    0x2dbf410: ('address', [0x262b74a], None),
    0x2dbf9f0: ('record', [0x2b9116f, 0x2c14944], None),
}
MESSAGE, LOCATION = 0x5ee15f, 0x642faf0
EXPECT, PANIC, RESUME = 0x64df770, 0x64df4c0, 0x63f0a50
MEMCMP, FREE = 0x64dfb50, 0x64df4a0


WINDOW_PREFIX = 'node115-foundation-insert-borrow-'
TARGETS = {
    0x2dc2a60: "String / snapshot pair or trio of Vecs (208-byte stride)",
    0x2dbf410: "20-byte key / BTreeSet<u64>",
    0x2dbf9f0: "20-byte key / 36-byte value",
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
    snapshot = layout.startswith("Swap")
    directory = root / ("snapshot" if snapshot else layout)
    pattern = "nested.*.o" if layout == "address" else "probe.probe*.o"
    for path in sorted(directory.glob(pattern)):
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

    symbol, = [s for s in defs if '5L1Map' in s and '6insert' in s and (not snapshot or layout in s)]
    code, fields, names = body(symbol)
    obj, sec, _ = section(symbol)
    lsda = obj.get_section_by_name('.gcc_except_table.' + symbol)
    assert not obj.get_section_by_name('.rela' + lsda.name)
    frame = obj.get_section_by_name('.eh_frame')
    pc, = [off for off, kind, add, name in relas(obj, frame) if name == symbol]
    fde = record(frame.data(), pc-8)
    cie = record(frame.data(), pc-4-struct.unpack_from('<I', fde, 4)[0])
    for i in ((12, 15) if snapshot else (10, 13) if layout == 'address' else (9,)):
        assert section(names[i])[2] == b'Out of bounds access'
        obj, sec, loc = section(names[i+1])
        assert loc == struct.pack('<QQII', 0, 24, 64, 17)
        (off, kind, add, ref), = relas(obj, sec)
        assert (off, kind, add) == (0, 1, 0)
        assert section(ref)[2].rstrip(b'\0') == b'base/src/l1_map/entry.rs'
    if snapshot:
        indices = (0, 1, 2, 3, 4, 5, 11, 20, 22)
        assert names[20] != names[22] and all(layout in names[i] for i in indices)
    elif layout == "address":
        indices = (0, 1, 2, 3, 4, 5, 9, 17, 19)
        assert names[17].endswith("6nested") and names[19].endswith("5views")
    else:
        indices = (0, 1, 2, 3, 4, 8)
    helpers = {i: body(names[i]) for i in indices}
    assert {"memcmp", "_Unwind_Resume", "_rjem_sdallocx"} <= set(names)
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
    rela = subprocess.check_output(["readelf", "-rW", "artifacts/node/115/hl-node"], text=True)
    row, = [s.split() for s in rela.splitlines() if s.startswith(f"{MEMCMP:016x} ")]
    assert row[2] == "R_X86_64_GLOB_DAT" and row[4] == "memcmp@GLIBC_2.2.5"
    imp[hex(MEMCMP)] = row[4]
    assert verify.RELATIVE[FREE] == 0x635de30
    for slot, addr in [(PANIC, 0x1680cab), (EXPECT, 0x1680bd0), (LOCATION, 0x4402cd)]:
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
    for start, (layout, calls, unique) in CASES.items():
        first = extract(roots[0], layout)
        assert first == extract(roots[1], layout)
        code, fields, symbol, names, lsda, cie, fde, helpers = first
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
        length = {"address": 1493, "record": 1342}.get(layout, 1872)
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
            assert len(code) == {"address": 1493, "record": 1339}.get(layout, 1884)
            if layout == "address":
                excluded = {r['offset']+j for r in fields for j in range(4)}
                diff = [i for i, (x,y) in enumerate(zip(target, code)) if i not in excluded and x != y]
                assert len(diff) == 8
                print("address non-field differences", diff, flush=True)
            assert not compare(start, target, code, fields, [destination(target, start, f["offset"])
                               for f in fields if f["offset"] + 4 <= len(target)])
            print("rejected original insert", len(code), len(target), "LSDA", lsda.hex(), flush=True)
            continue
        assert len(code) == len(target)
        assert tf[12:17] == fde[12:17] and tf[16] == 4
        assert tf[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0')
        print('LSDA', hex(frame['lsda']), read(frame['lsda'], len(lsda)).hex(), lsda.hex(), flush=True)
        assert read(frame['lsda'], len(lsda)) == lsda
        if layout == "address":
            dests = [0x2377c50, 0x2481490, 0x24caea0, 0x23acc00, 0x24bf8d0, 0x2500360,
                     FREE, 0x2481490, MEMCMP, 0x26da620, MESSAGE, LOCATION, EXPECT,
                     MESSAGE, LOCATION, EXPECT, FREE, 0x2476150, PANIC, 0x243a880, RESUME, PANIC]
        elif layout == "record":
            assert target[0x4cd:0x4d1].hex() == "c6400c02"
            assert target[0x2e8:0x2ec].hex() == "486bc038"
            dests = [0x236bf60, 0x244ee30, 0x24c7780, 0x23a61c0, 0x24bc120, FREE,
                     0x244ee30, MEMCMP, 0x26d8e50, MESSAGE, LOCATION, EXPECT, RESUME, RESUME]
        else:
            a, b, c, d, e, g, h, k = unique
            dests = [a, b, 0x24cb1e0, c, d, e, FREE, FREE, b, MEMCMP, FREE, g,
                     MESSAGE, LOCATION, EXPECT, MESSAGE, LOCATION, EXPECT, FREE, FREE,
                     h, PANIC, k, RESUME, PANIC]
        mask = set()
        bindings = {}
        for f, n, addr in zip(fields, names, dests, strict=True):
            i = f['offset']
            assert code[i:i+4] == bytes(4) and destination(target, start, i) == addr
            assert bindings.setdefault(n, addr) == addr
            if addr in (MESSAGE, LOCATION):
                assert f['kind'] == 2
            elif addr in (MEMCMP, FREE, PANIC, EXPECT):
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
            if idx in (20, 22):
                assert extent == len(body) == 952
            if extent != len(body):
                continue
            excluded = {r['offset']+j for r in rel for j in range(4)}
            diff = [i for i, (x,y) in enumerate(zip(captured, body)) if i not in excluded and x != y]
            print('  non-field differences', len(diff), 'fields', len(rel), flush=True)
            if idx in (20, 22):
                assert not diff
            if diff:
                continue
            for f, ref in zip(rel, refs, strict=True):
                off = f['offset']
                print('  ', hex(off), f['kind'], hex(destination(captured, addr, off)), ref, flush=True)
            if idx in (20, 22):
                assert len(body) == 952
                vec = {0x2dd7600: 0x2ddb3a0, 0x2428410: 0x242a5b0,
                       0x2dd80f0: 0x2ddb800, 0x2428930: 0x242a760}[addr]
                expected = [FREE if ref == '_rjem_sdallocx' else PANIC if 'panic_in_cleanup' in ref
                            else RESUME if ref == '_Unwind_Resume' else 0x230af10 if 'Node168' in ref
                            else vec if 'Elem' + layout[-3:] in ref else None for ref in refs]
                assert compare(addr, captured, body, rel, expected)
                print('  drop qualified', flush=True)
        if layout == 'Swap208':
            canonical, twin = dests, code
        elif layout == "Swap200":
            assert code == twin and not compare(start, target, code, fields, canonical)
            assert [i for i, (x, y) in enumerate(zip(canonical, dests)) if x != y] == [0, 1, 3, 4, 5, 8, 11, 20, 22]
            print('distinct destinations, rejected canonical bindings, no second registration', flush=True)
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
