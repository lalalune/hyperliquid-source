"""RE-004 #3913. Follow the fee scale splitter through its Rayon worker jobs."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / 'RE-004-fees-scale-search'
base = runpy.run_path(str(PREV/'census.py'))
target, pretty, refs, span, progress, edges = (
    base[k] for k in ('target', 'pretty', 'refs', 'span', 'progress', 'edges'))
WINDOW_PREFIX = 'node115-fees-scale-jobs-'

# Reviewed target hypotheses in ELF RELA order. Negative values are offsets from FS.
BINDINGS = {
    0x3b87660: (1465, 0x2f5014, [
        0x432be90, 0x3717ec0, 0x5bbd780, 0x64e4e70, 0x3ebfdb0, 0x432bd30, 0x432c0c0, 0x64e6ca0, 0x35c4eb0,
        0x64e6ca8, 0x79c43f, 0x6465548, 0x64df730, 0x64e6cb0, 0x6486948, 0x64df848, 0x6474538, 0x64df848,
        0x6486960, 0x64df870, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6cb8, 0x64df4a0, 0x3cee850,
        0x64df4c0, 0x64df4a0, 0x63f0a50, 0x63f0a50,
    ]),
    0x3b85a40: (1313, 0x2f4d78, [
        0x432be90, 0x371f0f0, 0x3ebec70, 0x432bd30, 0x432c0c0, 0x64e6ca0, 0x64df508, 0x35c4920, 0x64e6ca8,
        0x79c43f, 0x6465548, 0x64df730, 0x64e6cb0, 0x6486948, 0x64df848, 0x6474538, 0x64df848, 0x6486960,
        0x64df870, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6cb8, 0x64df4a0, 0x3d134f0, 0x64df4c0,
        0x64df4a0, 0x63f0a50, 0x63f0a50,
    ]),
    0x3b88a60: (1328, 0x2f5194, [
        0x432be90, 0x371fb10, 0x3ebfdb0, 0x432bd30, 0x432c0c0, 0x64e6ca0, 0x64df508, 0x35c6260, 0x64e6ca8,
        0x79c43f, 0x6465548, 0x64df730, 0x64e6cb0, 0x6486948, 0x64df848, 0x6474538, 0x64df848, 0x6486960,
        0x64df870, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6cb8, 0x64df4a0, 0x3cedba0, 0x64df4c0,
        0x64df4a0, 0x63f0a50, 0x63f0a50,
    ]),
    0x35c96c0: (1463, 0x2b81d0, [
        0x432be90, 0x3717ec0, 0x5bbd780, 0x64e4e70, 0x3ebfdb0, 0x432bd30, 0x432c0c0, 0x64e6ca0, 0x35c4eb0,
        0x64e6ca8, 0x79c43f, 0x6465548, 0x64df730, 0x64e6cb0, 0x6486948, 0x64df848, 0x6465578, 0x64df848,
        0x6486960, 0x64df870, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6cb8, 0x64df4a0, 0x36ce220,
        0x64df4c0, 0x64df4a0, 0x63f0a50, 0x63f0a50,
    ]),
    0x35c79b0: (1332, 0x2b7f28, [
        0x432be90, 0x371f0f0, 0x3ebec70, 0x432bd30, 0x432c0c0, 0x64e6ca0, 0x64df508, 0x35c4920, 0x64e6ca8,
        0x79c43f, 0x6465548, 0x64df730, 0x64e6cb0, 0x6486948, 0x64df848, 0x6465578, 0x64df848, 0x6486960,
        0x64df870, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6cb8, 0x64df4a0, 0x36e0c60, 0x64df4c0,
        0x64df4a0, 0x63f0a50, 0x63f0a50,
    ]),
    0x35cac10: (1331, 0x2b835c, [
        0x432be90, 0x371fb10, 0x3ebfdb0, 0x432bd30, 0x432c0c0, 0x64e6ca0, 0x64df508, 0x35c6260, 0x64e6ca8,
        0x79c43f, 0x6465548, 0x64df730, 0x64e6cb0, 0x6486948, 0x64df848, 0x6465578, 0x64df848, 0x6486960,
        0x64df870, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6cb8, 0x64df4a0, 0x36cdc50, 0x64df4c0,
        0x64df4a0, 0x63f0a50, 0x63f0a50,
    ]),
    0x3717ec0: (586, 0x2c11a0, [
        0x3876290, 0x64df4a0, 0x5bc0de0, 0x64e0be0, 0x646a318, 0x64df830, 0x64df4a0, 0x64e0be0, 0x64df4c0,
        0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6fb8, 0x64df4c0,
    ]),
    0x371f0f0: (642, 0x2c1f20, [
        0x3ebec70, 0x64df4a0, 0x5bc0de0, 0x64e0be0, 0x646a318, 0x64df830, 0x6468de8, 0x64df848, 0x64df4a0,
        0x64e0be0, 0x64df4c0, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6fb8, 0x64df4c0,
    ]),
    0x371fb10: (670, 0x2c204c, [
        0x3ebfdb0, 0x64df4a0, 0x5bc0de0, 0x64e0be0, 0x646a318, 0x64df830, 0x6468de8, 0x64df848, 0x64df4a0,
        0x64e0be0, 0x64df4c0, 0x64dfe88, 0x64dfe90, -0x460, -0x460, 0x64e6fb8, 0x64df4c0,
    ]),
    0x371c310: (605, 0x2c1980, [
        -0x488, 0x35cac10, 0x36d6d40, 0x3716780, 0x79c467, 0x6465590, 0x64df730, 0x646a318, 0x64df830,
        0x64e6fb8, 0x64df4c0, 0x64dfe88, 0x64dfe90, -0x460, -0x460,
    ]),
    0x3717010: (732, 0x2c0fe0, [
        -0x488, 0x35cac10, 0x36d6d40, 0x5bc0de0, 0x64e0be0, 0x79c467, 0x64655a8, 0x64df730, 0x646a318,
        0x64df830, 0x64e0be0, 0x64df4c0, 0x64e6fb8, 0x64df4c0, 0x64dfe88, 0x64dfe90, -0x460, -0x460,
    ]),
    0x35c4eb0: (347, 0x2b7964, [
        0x3876290, 0x64df4a0, 0x6465560, 0x64df830, 0x64df4a0, 0x63f0a50, 0x36d3150, 0x63f0a50, 0x64df4c0,
    ]),
    0x35c4920: (379, 0x2b78a0, [
        0x3ebec70, 0x64df4a0, 0x6465560, 0x64df830, 0x6468de8, 0x64df848, 0x64df4a0, 0x63f0a50, 0x36d3150,
        0x63f0a50, 0x64df4c0,
    ]),
    0x35c6260: (397, 0x2b7c88, [
        0x3ebfdb0, 0x64df4a0, 0x6465560, 0x64df830, 0x6468de8, 0x64df848, 0x64df4a0, 0x63f0a50, 0x36d3150,
        0x63f0a50, 0x64df4c0,
    ]),
    0x3f143a0: (474, 0x3115fc, [
        0x64df508, 0x371c310, 0x5bbfe20, 0x64e6cc0, 0x64e6ca0, 0x64e6ca8, 0x79c43f, 0x6465548, 0x64df730,
        0x647dc58, 0x64e09a8, 0x64bd860, 0x64df848, 0x3f349c0, 0x63f0a50, 0x64df4c0,
    ]),
}

SIZES = {a: n for a, (n, _, _) in BINDINGS.items()}
ROLES = {
    0x3b87660: 'maximum endpoint local join',
    0x3b85a40: 'outer scale local join',
    0x3b88a60: 'inner quantity local join',
    0x35c96c0: 'maximum endpoint injected join',
    0x35c79b0: 'outer scale injected join',
    0x35cac10: 'inner quantity injected join',
    0x3717ec0: 'maximum endpoint queued singleton',
    0x371f0f0: 'outer scale queued right child',
    0x371fb10: 'inner quantity queued right child',
    0x371c310: 'inner quantity lock latch callback',
    0x3717010: 'inner quantity cross-registry callback',
    0x35c4eb0: 'maximum endpoint inline singleton',
    0x35c4920: 'outer scale inline right child',
    0x35c6260: 'inner quantity inline right child',
    0x3f143a0: 'LocalKey::with for quantity lock latch',
}


def build_delta(records, bodies_sha, census_sha):
    stem = HERE.relative_to(ROOT).as_posix()
    evidence, data = stem+'/census.json', stem+'/bodies.bin'
    windows = []
    for i, (va, r) in enumerate(zip(SIZES, records, strict=True)):
        assert r['start'] == va and r['end'] == va+SIZES[va] and r['result']['relocation_qualified']
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
            dependency='rust-std' if va == 0x3f143a0 else 'vendored-crates',
            label='Fee scale search '+ROLES[va], start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=SIZES[va],
                        body_sha256=r['source_body_sha256']),
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def frame_info(item, frame, tools):
    read = tools[0]
    u, s = item
    eh = u[2]['.eh_frame']
    pc, = [o for o, k, a, t in refs(u, eh) if k == 2 and not a and t[2] == s[2]]
    size, back = struct.unpack_from('<II', u[1][eh], pc-8)
    obj = u[1][eh][pc-8:pc-4+size]
    f = frame['fde']
    linked = read(f, 4+struct.unpack('<I', read(f, 4))[0])
    assert f+8+struct.unpack_from('<i', linked, 8)[0] == frame['start']
    assert struct.unpack_from('<I', linked, 12)[0] == s[4]
    cie = pc-4-back
    n = struct.unpack_from('<I', u[1][eh], cie)[0]+4
    hdr = u[1][eh][cie:cie+n]
    ls = u[2]['.gcc_except_table.'+s[0]]
    assert '.rela.gcc_except_table.'+s[0] not in u[2]
    assert (pc+9, 2, 0, ls) in [(o, k, a, t[2]) for o, k, a, t in refs(u, eh)]
    assert len(obj) == len(linked)
    assert obj[12:17] == linked[12:17] and obj[16] == 4 and obj[21:] == linked[21:]
    cv = f+4-struct.unpack_from('<I', linked, 4)[0]
    target_hdr = read(cv, n)
    assert hdr[:19] == target_hdr[:19] and hdr[23:] == target_hdr[23:]
    assert cv+19+struct.unpack_from('<i', target_hdr, 19)[0] == 0x64efa28
    assert tools[2][0x64efa28] == (8, 0, 0x5cad7b0)
    lv = f+17+struct.unpack_from('<i', linked, 17)[0]
    assert lv == BINDINGS[frame['start']][1] and u[1][ls] == read(lv, len(u[1][ls]))
    return dict(object_fde=obj.hex(), target_fde=linked.hex(), extra_nops=0,
                object_cie=hdr.hex(), target_cie=target_hdr.hex(), lsda_va=lv, lsda=u[1][ls].hex())


SLOTS = {
    0x64df4a0: ('_rjem_sdallocx', 104193584),
    0x64df4c0: ('panic_in_cleanup', 23596203),
    0x64df730: ('5panic', 23596640),
    0x64df830: ('unwrap_failed', 23596048),
    0x64df848: ('panic_const_sub_overflow', 23600704),
    0x64df870: ('panic_const_mul_overflow', 23600576),
    0x64dfe88: ('__rust_panic_cleanup', 96147952),
    0x64dfe90: ('GLOBAL_PANIC_COUNT', 105906320),
    0x64e09a8: ('panic_access_error', 97112512),
    0x64e0be0: ('drop_slow', 96216352),
    0x64e4e70: ('global_registry', 96190992),
    0x64e6ca0: ('resume_unwinding', 96201664),
    0x64e6ca8: ('wake_any_threads', 96210320),
    0x64e6cb0: ('wait_until_cold', 96189280),
    0x64e6cb8: ('join_recover_from_panic', 96209568),
    0x64e6cc0: ('wait_and_reset', 96209728),
    0x64e6fb8: ('AbortIfPanic', 96204384),
}


def objects(run):
    defs = {}
    for path in sorted((ROOT/'work/fees-scale-jobs'/run).glob('probe.*.rcgu.o')):
        if not path.name.startswith(('probe.probe.', 'probe.rayon_core-')):
            continue
        u = pretty.parse(path.read_bytes())
        for s in u[3]:
            if s[0] and s[1] in (1, 2) and s[2] and s[4]:
                defs[s[0]] = (u, s)
    return defs


def place(code, va, fields, move=None):
    out = bytearray(code)
    for f in fields:
        o, k = f['offset'], f['kind']
        value = f['symbol_va'] + (8 if move == o else 0)
        if k == 22:
            assert code[o-3:o] == bytes.fromhex('488b05')
            out[o-3:o] = bytes.fromhex('48c7c0')
        elif k == 23:
            value += f['addend']
        else:
            value += f['addend']-va-o
        struct.pack_into('<i', out, o, value)
    return bytes(out)


def data_record(item, dest, tools):
    read, dyn = tools[0], tools[2]
    u, s = item
    code = span(u, s)
    if dest in (0x79c43f, 0x79c467):
        assert code == read(dest, len(code))
        return dict(literal=code.decode())
    (pos, kind, add, path), = refs(u, s[2])
    assert (pos, kind) == (0, 1) and dyn[dest][:2] == (8, 0)
    zero, n, line, col = struct.unpack('<QQII', code)
    empty, size, row, column = struct.unpack('<QQII', read(dest, 24))
    src = span(u, path)[add:add+n]
    target_path = read(dyn[dest][2], size)
    suffix = b'/src/'+target_path.split(b'/src/')[-1]
    assert zero == empty == 0 and len(src) == n and src.endswith(suffix)
    expected = {0x6486948: (87, 30, 64, 33), 0x6486960: (427, 29, 407, 29)}
    assert (line, col) == (row, column) or (line, col, row, column) == expected[dest]
    return dict(suffix=suffix.decode(), source=[n, line, col], target=[size, row, column],
                path_va=dyn[dest][2], source_hash=pretty.sha(src), target_hash=pretty.sha(target_path))


def inspect(item, va, defs, tools, fs, data):
    read, dyn = tools[0], tools[2]
    n, _, bindings = BINDINGS[va]
    u, s = item
    code, raw = span(u, s), read(va, n)
    frame = fs.range_of(va)
    assert (s[1], s[3], s[4]) == (2, 0, n) and u[1][s[2]] == code
    assert (frame['start'], frame['end']) == (va, va+n)
    fields = []
    for (off, k, add, sym), d in zip(refs(u, s[2]), bindings, strict=True):
        name = sym[0] or u[0][sym[2]]['name']
        f = dict(offset=off, width=4, kind=k, addend=add, symbol=name, symbol_va=d)
        fields.append(f)
        assert code[off:off+4] == bytes(4)
        if k == 23:
            assert d == -0x460 and 'panic_count' in name and add in (0, 8)
            # Queued children save both return registers between the two
            # TLS stores. Check the full pair, including the intervening moves.
            queued = va in (0x3717ec0, 0x371f0f0, 0x371fb10)
            saves = bytes.fromhex('4989c74989d6') if queued else b''
            start = off-5-(8+len(saves) if add else 0)

            def pair(base, flag):
                return (bytes.fromhex('6448ff0c25')+struct.pack('<i', base)+saves+
                        bytes.fromhex('64c60425')+struct.pack('<i', flag)+bytes(1))

            end = start+len(pair(0, 0))
            assert code[start:end] == pair(0, 0) and raw[start:end] == pair(d, d+8)
            if not queued:
                f.update(tls_offset=d)
            continue
        assert add == -4
        if k == 22:
            assert d == -0x488 and 'WORKER_THREAD_STATE' in name
            f.update(relaxation='gottpoff-ie-le', tls_offset=d)
        elif k == 9:
            if d == 0x64df508:
                assert dyn[d] == (6, 7, 0) and tools[3](7) == name == 'memcpy'
            else:
                label, end = SLOTS[d]
                assert label in name and dyn[d] == (8, 0, end)
        elif k == 2 and d not in BINDINGS:
            value = data_record(defs[sym[0]] if sym[0] else (u, sym), d, tools)
            assert data.setdefault(hex(d), value) == value
        else:
            assert k in (2, 4)
            if k == 4:
                assert code[off-1] == 0xe8
            else:
                assert code[off-2] == 0x8d and '7execute' in name
            if d == 0x63f0a50:
                assert name == '_Unwind_Resume'
            else:
                assert fs.range_of(d)['start'] == d
    assert place(code, va, fields) == raw
    result = progress.compare(code, raw, fields)
    assert result['relocation_qualified']
    return dict(start=va, end=va+n, symbol=s[0], frame=frame, source_body_sha256=pretty.sha(code),
                target_body_sha256=pretty.sha(raw), target_hex=raw.hex(), relocations=fields,
                unwind=frame_info(item, frame, tools), result=result)


def compare(run, tools, fs):
    defs = objects(run)
    out, data, rows = bytearray(), {}, []
    for va, n in SIZES.items():
        candidates = [item for name, item in defs.items() if item[1][1] == 2 and item[1][4] == n
                      and '7Failure' in name and '10rayon_core' in name]
        if va == 0x3f143a0:
            candidates = [item for item in candidates if '12IterProducerj' in item[1][0]]
        assert len(candidates) == 1, (hex(va), len(candidates))
        item, = candidates
        r = inspect(item, va, defs, tools, fs, data)
        r['source_offset'] = len(out)
        rows.append(r)
        out.extend(span(*item))
    symbols = {r['start']: r['symbol'] for r in rows}
    for row in rows:
        for f in row['relocations']:
            dest = f['symbol_va']
            if dest in symbols:
                assert f['symbol'].removeprefix('.text.') == symbols[dest]
    return bytes(out), rows, data


def check_cleanup(rows, tools, fs):
    """Follow section-local and public cleanup references. No extra windows."""
    defs = objects('first')
    cleanups = {}
    for row in rows:
        u, s = defs[row['symbol']]
        for f, (_, _, _, r) in zip(row['relocations'], refs(u, s[2]), strict=True):
            if 'drop_in_place' not in f['symbol']:
                continue
            va = f['symbol_va']
            item = defs[r[0]] if r[0] else (u, r)
            code = span(*item)
            assert fs.range_of(va)['end'] == va+len(code)
            fields = []
            for o, k, a, name in edges(item):
                dest = {(9, '_rjem_sdallocx'): 0x64df4a0, (4, '_Unwind_Resume'): 0x63f0a50}[k, name]
                assert a == -4 and code[o:o+4] == bytes(4)
                fields.append(dict(offset=o, kind=k, symbol_va=dest, addend=a))
            raw = tools[0](va, len(code))
            assert place(code, va, fields) == raw
            entry = dict(source=code.hex(), target=raw.hex(), fields=fields)
            assert cleanups.setdefault(hex(va), entry) == entry
    assert len(cleanups) == 9 and len({x['source'] for x in cleanups.values()}) == 4
    return cleanups


def shapes(code, fields, text, base_va):
    spans, start = [], 0
    for f in fields:
        off = f['offset']
        spans.append((start, off-(3 if f['kind'] == 22 else 0)))
        start = off+4
    spans.append((start, len(code)))
    left, right = max(spans, key=lambda x: x[1]-x[0])
    pos = 0
    while True:
        i = text.find(code[left:right], pos)
        if i == -1:
            return
        pos = i+1
        p = i-left
        if 0 <= p <= len(text)-len(code) and all(text[p+l:p+r] == code[l:r] for l, r in spans):
            yield base_va+p


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    from elftools.elf.elffile import ELFFile
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    with (ROOT/target.BINARY).open('rb') as src:
        elf = ELFFile(src)
        text = elf.get_section_by_name('.text')
        addr, buf = text['sh_addr'], text.data()
        tls, = [s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS']
        assert tls['p_memsz'] == 0x1180
    bodies, rows, data = compare('first', tools, fs)
    assert (bodies, rows, data) == compare('second', tools, fs)
    assert all(v['source'][1:] == v['target'][1:] for v in data.values() if 'source' in v)
    newer, _, other = compare('newer', tools, fs)
    assert bodies == newer
    drift = {d: [v['source'], other[d]['source'], v['target']] for d, v in data.items()
             if 'source' in v and other[d]['source'][1:] != v['target'][1:]}
    assert set(drift) == {'0x6486948', '0x6486960'}
    print('deque 0.8.5 vs 0.8.8 vs target', drift)
    controls = objects('control')
    for a, size in [(0x3b87660, 1415), (0x35c96c0, 1413), (0x35c79b0, 1260),
                    (0x3717ec0, 694), (0x35c4eb0, 449)]:
        symbol, = [r['symbol'] for r in rows if r['start'] == a]
        assert controls[symbol][1][4] == size != SIZES[a]
        print('import 40', hex(a), size, 'vs', SIZES[a])
    cleanups = check_cleanup(rows, tools, fs)
    read = tools[0]
    assert read(0x3b901e3, 3) == b'\x48\x8d\x35'
    assert 0x3b901ea+struct.unpack('<i', read(0x3b901e6, 4))[0] == 0x3717010
    counts = 0
    for r in rows:
        a, n, fields = r['start'], r['end']-r['start'], r['relocations']
        code = bodies[r['source_offset']:r['source_offset']+n]
        raw = bytes.fromhex(r['target_hex'])
        hits = list(shapes(code, fields, buf, addr))
        assert hits == [a], (hex(a), list(map(hex, hits)))
        r.update(shape_hits=hits, direct_callers=sorted(target.callers(img, fs, a)))
        assert all(place(code, a, fields, f['offset']) != raw for f in fields)
        rebuilt = place(code, a, fields)
        assert rebuilt == raw and rebuilt != raw[:-1] and rebuilt != raw+b'\0'
        for i in range(n):
            for bit in range(8):
                change = bytearray(raw)
                change[i] ^= 1 << bit
                assert rebuilt != change
        counts += len(fields)
        print(hex(a), hex(a+n), hex(r['frame']['fde']), r['result']['raw_equal_bytes'], '/', n,
              len(fields), 'LSDA', len(r['unwind']['lsda'])//2, 'E8', *map(hex, r['direct_callers']))
    print(sum(r['result']['raw_equal_bytes'] for r in rows), '/', len(bodies), 'raw')
    print('rejected', len(bodies)*8, 'bit changes,', counts, 'destination shifts,', 2*len(rows), 'length changes')
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((PREV/'probe.rs').read_bytes()),
               records=rows, data=data, location_control=drift, excluded_cleanup=cleanups)
    for name, payload in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/name
        if sys.argv[1:] == ['--write']:
            path.write_bytes(payload)
        assert path.read_bytes() == payload


if __name__ == '__main__':
    main()
