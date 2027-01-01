"""RE-001 #3929. Place rebuilt fee rows in the ftr caller tree."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = HERE.parent / 'RE-004-fees-pretty-rows'
rows = runpy.run_path(str(BASE/'census.py'))
target, pretty = rows['target'], rows['pretty']
import vaults_registry_i3925 as registry

CASES = [(0x3c1f380, 'referrer', 1073), (0x3c1ca20, 'user', 1193)]
EDGES = [(0x3c2e340, 0x3c2e51e, 0x3c1cf50),
         (0x3c1cf50, 0x3c1d085, 0x464f440), (0x464f440, 0x464f76d, 0x3c1ca20),
         (0x3c1cf50, 0x3c1d0b3, 0x46506b0), (0x46506b0, 0x46507b8, 0x460eca0),
         (0x460eca0, 0x460f08d, 0x3c1f380)]
BINDINGS = {
    'key c': 0x7b9af8, 'key n': 0x7b9b11, 'key s': 0x7b9b41,
    'key b': 0x7b9b3b, 'key n_per_bucket': 0x7b9de2,
    'key r': 0x7b9b44, 'key F': 0x7bb502, 'key m': 0x7b9b4f,
    'key l': 0x7b9af7, 'key T': 0x7bb503,
    'entry c': 0x4663600, 'entry n': 0x4648c20, 'entry s': 0x465b4a0,
    'entry b': 0x4648c20, 'entry n_per_bucket': 0x4648c20,
    'entry r': 0x46474b0, 'entry F': 0x4644db0, 'entry m': 0x4664ec0,
    'entry l': 0x4666800, 'entry T': 0x4655f10,
    'PartialEq 5Timed': 0x3d246e0, 'PartialEq Ayj3_': 0x3d241f0,
    'PartialEq Ayj6_': 0x3d24540, 'drop_in_place 5Timed': 0x452c110,
    'drop_in_place Ayj3_': 0x4536880, 'drop_in_place Ayj6_': 0x452c310,
    'reserve': 0x43bd910, 'ser.rs 2022:9': 0x64787e0, 'ser.rs 2032:9': 0x64787c8,
}


def callers(img, fs, read):
    for parent, site, child in EDGES:
        assert fs.range_of(parent)['start'] == parent
        assert target.callers(img, fs, child) == [parent]
        assert (site, child) in rows['calls'](img, fs, parent)
    for pc, va, key in [(0x3c2e4c8, 0x7b9f33, b'ftr'), (0x3c1d076, 0x7b9caf, b'user_states'),
                        (0x3c1d0a4, 0x7b9cba, b'referrer_states')]:
        assert read(pc, 7) == b'\x48\x8d\x35'+struct.pack('<i', va-pc-7)
        assert read(pc+10, 5) == b'\xba'+struct.pack('<I', len(key))
        assert read(va, len(key)) == key
    assert read(0x3c2e4e6, 7) == bytes.fromhex('488dbbd8070000')
    assert read(0x3c1d06f, 7) == bytes.fromhex('488d8bb0000000')
    assert read(0x3c1d09d, 7) == bytes.fromhex('488d8bf8000000')


def rebind(fields, i, tools, fs):
    read, _, dyn, _ = tools
    # Derive field roles from actual symbols, literals and map types in each object.
    # The original binder also checks the unchanged GOT and PLT destinations.
    bound = rows['bind'](fields, i, tools, fs)
    for f in bound:
        if f['kind'] == 9 or f['symbol'] == '_Unwind_Resume':
            continue
        va = BINDINGS[f['label']]
        f['symbol_va'] = va
        if f['kind'] == 4:
            frame = fs.range_of(va)
            assert frame['start'] == va
            f['target_callee_size'] = frame['end']-va
        elif 'line_col_hex' in f:
            assert dyn[va] == (8, 0, 0x449ad3)
            assert read(va, 16) == struct.pack('<QQ', 0, 59)
            assert read(va+16, 8).hex() == f['line_col_hex']
            assert read(0x449ad3, 59).endswith(pretty.SER_RS)
        else:
            key = bytes.fromhex(f['data_hex'])
            assert read(va, len(key)) == key
    return bound


def unwind(frame, obj, cie, lsda, tools):
    read, _, dyn, _ = tools
    fde = frame['fde']
    linked = read(fde, 4+int.from_bytes(read(fde, 4), 'little'))
    cv = fde+4-struct.unpack_from('<I', linked, 4)[0]
    lv = fde+17+struct.unpack_from('<i', linked, 17)[0]
    assert fde+8+struct.unpack_from('<i', linked, 8)[0] == frame['start']
    assert obj[12:17] == linked[12:17] == struct.pack('<IB', frame['end']-frame['start'], 4)
    assert obj[21:len(linked)] == linked[21:]
    assert obj[len(linked):] == bytes({0x3c1f380: 0, 0x3c1ca20: 4}[frame['start']])
    lc = read(cv, len(cie))
    assert cie[:19] == lc[:19] and cie[23:] == lc[23:]
    assert cv+19+struct.unpack_from('<i', lc, 19)[0] == 0x64efa28
    assert dyn[0x64efa28] == (8, 0, 0x5cad7b0)
    assert read(lv, len(lsda)) == lsda
    return dict(fde=linked.hex(), object_fde=obj.hex(), cie_va=cv, cie=lc.hex(),
                object_cie=cie.hex(), lsda_va=lv, lsda=lsda.hex())


def placed(va, body, refs):
    out = bytearray(body)
    for f in refs:
        struct.pack_into('<i', out, f['offset'], f['symbol_va']-va-f['offset']-4)
    return out


def check():
    image = Path(target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    rows['references'](image, tools, fs)
    callers(img, fs, tools[0])
    ledger = HERE.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    records, blob = [], b''
    for i, (va, ty, size) in enumerate(CASES):
        frame = fs.range_of(va)
        line, = [s.split('\t') for s in ledger.read_text().splitlines() if s.startswith(hex(va)+'\t')]
        assert not line[-1] and frame['start'] == va and frame['end'] == va+size == int(line[1], 16)
        a = rows['extract']('a', ty)
        assert a == rows['extract']('b', ty)
        sym, body, fields, obj, cie, lsda = a
        assert len(body) == size
        raw = img.read(va, size)
        rels = rebind(fields, i, tools, fs)
        direct = rows['calls'](img, fs, va)
        assert direct == [(va+f['offset']-1, f['symbol_va']) for f in rels if f['kind'] == 4]
        masks = [{k: f[k] for k in ('offset', 'width', 'kind', 'addend', 'label')} for f in rels]
        result = pretty.compare(body, raw, masks)
        expected = placed(va, body, rels)
        assert result['relocation_qualified'] and expected == raw
        assert placed(va, body, rows['bind'](fields, i, tools, fs)) != raw
        assert placed(va+1, body, rels) != raw and expected != raw[:-1]
        for j in range(size):
            bad = bytearray(raw)
            bad[j] ^= 1
            assert bad != expected
        # Same instructions and operand positions, incorrect data at one key.
        wrong = [dict(f) for f in fields]
        key = next(f for f in wrong if f['data_hex'] == (b'F' if i else b'n_per_bucket').hex())
        bad_key = b'f' if i else b'n_per_buckeT'
        key['data_hex'] = bad_key.hex()
        try:
            rebind(wrong, i, tools, fs)
        except KeyError as exc:
            assert exc.args == (bad_key,)
        else:
            raise AssertionError('wrong key accepted')
        frames = unwind(frame, obj, cie, lsda, tools)
        record = dict(start=va, end=va+size, frame=frame, symbol=sym, source_offset=len(blob),
                      source_body_sha256=pretty.sha(body), target_body_sha256=pretty.sha(raw),
                      relocations=rels, direct=direct, unwind=frames, result=result)
        support = rows['supporting']('a', ty, [record], fs, tools)
        assert support == rows['supporting']('b', ty, [record], fs, tools)
        record['support'] = support
        records.append(record)
        blob += body
        print(hex(va), ty, result['raw_equal_bytes'], '/', size, 'raw,',
              result['non_relocation_bytes'], 'outside', len(rels), 'fields, placement equal,',
              len(obj), len(bytes.fromhex(frames['fde'])), 'FDE lengths, LSDA',
              hex(frames['lsda_va']), len(lsda), 'support', [hex(s['start']) for s in support])
    return dict(target_sha256=target.SHA256, caller_edges=EDGES, records=records), blob


def register(doc, files):
    path = str(HERE/'comparison.json')
    windows = []
    existing = registry.load()['windows']
    for i, r in enumerate(doc['records']):
        va, name, size = CASES[i]
        key = f'node115-residual-compact-fees-{va:x}'
        for w in existing:
            if w['target'] == 'node115' and va < w['end'] and va+size > w['start']:
                assert w['id'] == key
        windows.append(dict(id=key, component='fees', target='node115', start=va, end=va+size,
                            label=f'FeeTrackerCompact ftr {name}_states pretty JSON row ({va:#x})',
                            source_kind='Rust 1.95.0 ThinLTO RE-004 fee row Serialize rebuild',
                            boundary_basis='Complete #115 FDE and equal post-LTO STT_FUNC extent',
                            source=dict(path=str(HERE/'bodies.bin'), encoding='binary', length=size,
                                        offset=r['source_offset'], body_sha256=r['source_body_sha256']),
                            target_body_sha256=r['target_body_sha256'], evidence=path,
                            relocations=dict(path=path, pointer=['records', i, 'relocations'])))
    for p, data in files.items():
        p.write_bytes(data)
    registry.upsert_windows(windows, shard='research/byte-windows/fp-fees.json',
                            evidence={str(p): pretty.sha(b) for p, b in files.items()})


if __name__ == '__main__':
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, blob = check()
    files = {HERE/'comparison.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode(), HERE/'bodies.bin': blob}
    if sys.argv[1:]:
        register(doc, files)
    else:
        for p, data in files.items():
            assert p.read_bytes() == data
