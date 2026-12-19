"""RE-004 #3913. Compare FeeTrial StrRead specializations in node #115."""
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/'work/fees-trial-json'
base = runpy.run_path(str(HERE.parent/'RE-004-fees-user-insertion/census.py'))
target, pretty, refs, span, calls, progress = (
    base[k] for k in ('target', 'pretty', 'refs', 'span', 'calls', 'byte_progress'))
unwind = base['common']['unwind']
WINDOW_PREFIX = 'node115-fees-trial-json-'
PLAIN, IO = 0x1e72a10, 0x4011720
SIZES = {PLAIN: 2285, IO: 2347}
PARENTS = {PLAIN: (0x22a6710, 0x1e93670), IO: (0x4518790, 0x401e9c0)}
SLOTS = {0x64df4a0: ('_rjem_sdallocx', 104193584), 0x64df520: ('panic_const_add_overflow', 23600544),
         0x64df848: ('panic_const_sub_overflow', 23600704), 0x64df4c0: ('panic_in_cleanup', 23596203),
         0x64e08f8: ('parse_str', 96824160)}
BINDINGS = {
    0x1e72a10: [
        0x1d75420, 0x1db9350, 0x1dbe700, 0x1e3f860, 0x1db9350, 0x64e08f8, 0x1d75560, 0x1e3d990, 0x1e3f860,
        0x1e3f860, 0x1dbe700, 0x1e3f860, 0x1d77b70, 0x1daeb80, 0x5d2392, 0x24a7c50, 0x4325c4, 0x2e31fb0,
        0x1dbe700, 0x1e3d990, 0x1d77cf0, 0x1daeb80, 0x64df4a0, 0x2cf8390, 0x1d75420, 0x64203d8, 0x6420058,
        0x2cf1300, 0x6424a70, 0x1d76fd0, 0x5d2392, 0x5d1ffd, 0x5d1fff, 0x24a7c50, 0x43351a, 0x64229e8,
        0x64df520, 0x6424458, 0x64df848, 0x6424440, 0x64df848, 0x6424440, 0x64df520, 0x6424458, 0x64df520,
        0x64df4a0, 0x63f0a50, 0x1d93240, 0x1d93240, 0x1d93240, 0x1d93240, 0x63f0a50, 0x64df4c0,
    ],
    0x4011720: [
        0x3ef1a90, 0x3f479f0, 0x3f4cb30, 0x3fd50f0, 0x3f479f0, 0x64e08f8, 0x3ef1b00, 0x3fd1d50, 0x3fd50f0,
        0x3fd50f0, 0x3f4cb30, 0x3fd50f0, 0x3ef34a0, 0x3f38b20, 0x7c1efa, 0x46dd7f0, 0x4325c4, 0x46f32c0,
        0x3f4cb30, 0x3fd1d50, 0x3ef3560, 0x64df4a0, 0x3ef1a90, 0x3f38b20, 0x64df4a0, 0x4671240, 0x647b6f0,
        0x647b348, 0x45a8f80, 0x647fe00, 0x3ef2ab0, 0x7c1efa, 0x7c1b65, 0x7c1b67, 0x46dd7f0, 0x43351a,
        0x647dd08, 0x64df520, 0x647f5e8, 0x64df848, 0x647f5d0, 0x64df848, 0x647f5d0, 0x64df520, 0x647f5e8,
        0x64df520, 0x64df4a0, 0x63f0a50, 0x3f1ba40, 0x3f1ba40, 0x3f1ba40, 0x3f1ba40, 0x63f0a50, 0x64df4c0,
    ],
}


def build_delta(records, bodies_sha, census_sha):
    stem = HERE.relative_to(ROOT).as_posix()
    evidence, data = stem+'/census.json', stem+'/bodies.bin'
    windows = []
    for i, (va, r) in enumerate(zip(SIZES, records, strict=True)):
        assert r['start'] == va and r['end'] == va+SIZES[va] and r['result']['relocation_qualified']
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
            dependency='vendored-crates',
            label='serde_json FeeTrial reader'+(' with inline error cleanup' if va == IO else ''),
            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=SIZES[va],
                        body_sha256=r['source_body_sha256']),
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run, va):
    form = 'io' if va == IO else 'plain'
    defs = {}
    for path in sorted((WORK/(run+'-'+form)).glob('fee.fee.*.rcgu.o')):
        u = pretty.parse(path.read_bytes())
        for s in u[3]:
            if s[0] and s[1] in (1, 2) and s[2] and s[4]:
                defs[s[0]] = (u, s)
    return defs


def select(defs, *parts):
    item, = [v for k, v in defs.items() if all(part in k for part in parts)]
    return item


def frame_info(item, frame, tools):
    u, s = item
    eh = u[2]['.eh_frame']
    pc, = [o for o, k, a, t in refs(u, eh) if k == 2 and not a and t[2] == s[2]]
    size, back = struct.unpack_from('<II', u[1][eh], pc-8)
    cie = pc-4-back
    ls = u[2]['.gcc_except_table.'+s[0]]
    assert '.rela.gcc_except_table.'+s[0] not in u[2]
    assert (pc+9, 2, 0, ls) in [(o, k, a, t[2]) for o, k, a, t in refs(u, eh)]
    return unwind(frame, u[1][eh][pc-8:pc-4+size], u[1][eh][cie:cie+32], u[1][ls], tools)


def auxiliary(item, va, tools, fs):
    """Place one already-known edge. Infer second-level destinations only."""
    u, s = item
    code = span(u, s)
    assert s[1] == 2 and fs.range_of(va)['end'] == va+len(code)
    raw = tools[0](va, len(code))
    placed = bytearray(code)
    fields = []
    for o, k, add, ref in refs(u, s[2]):
        assert k in (2, 4, 9) and code[o:o+4] == bytes(4)
        dest = va+o-add+struct.unpack_from('<i', raw, o)[0]
        fields.append([o, k, add, ref[0] or u[0][ref[2]]['name'], dest])
        struct.pack_into('<i', placed, o, dest+add-va-o)
    assert placed == raw, hex(va)
    return dict(start=va, symbol=s[0], source=code.hex(), target=raw.hex(), fields=fields,
                raw_equal=sum(x == y for x, y in zip(code, raw, strict=True)))


def check_data(item, va, defs, tools, fs, helpers):
    u, s = item
    read, dyn = tools[0], tools[2]
    code = span(u, s)
    if len(code) == 24:
        assert code[:8] == read(va, 8) and code[16:] == read(va+16, 8)
    else:
        assert code == read(va, len(code)), (hex(va), code.hex())
    if len(code) not in (16, 24, 32):
        assert code in (b'b', b'n', b'e', b'\x0fmissing field `\xc0\x01`\0', b'\x11duplicate field `\xc0\x01`\0')
        return dict(literal=code.hex())
    (o, k, add, ref), = refs(u, s[2])
    assert k == 1 and dyn[va+o][:2] == (8, 0)
    dest = dyn[va+o][2]
    if len(code) == 32:
        assert (o, add) == (24, 0) and 'Expected' in ref[0]
        if dest == 0x5c4f180:
            assert '8FeeTrial' not in ref[0] and fs.range_of(dest)['end'] == dest+23
        else:
            assert '8FeeTrial' in ref[0] and dest in (0x292dc50, 0x3c4d2b0)
            fmt = defs[ref[0]]
            h = auxiliary(fmt, dest, tools, fs)
            (off, kind, a, _, string), = h['fields']
            assert (off, kind, a) == (14, 2, -4)
            (_, _, _, lit), = refs(fmt[0], fmt[1][2])
            assert span(fmt[0], lit) == read(string, 15) == b'struct FeeTrial'
            helpers[hex(dest)] = h
        return dict(vtable=code.hex(), method=dest, symbol=ref[0])
    assert o == 0
    path = span(u, ref)[add:]
    if len(code) == 16:
        assert struct.unpack('<QQ', code) == (0, 31)
        assert path[:31] == read(dest, 31) == b'struct FeeTrial with 3 elements'
        return dict(description=dest, text=path[:31].decode())
    _, size, line, col = struct.unpack('<QQII', code)
    suffix = {(570, 9): b'/src/read.rs', (1849, 17): b'/src/de.rs', (1838, 17): b'/src/de.rs'}[line, col]
    length, row, column = struct.unpack('<QII', read(va+8, 16))
    assert path[:size].endswith(b'serde_json-1.0.152'+suffix)
    assert read(dest, length).endswith(b'serde_json'+suffix) and (line, col) == (row, column)
    return dict(path=dest, suffix=suffix.decode(), line=line, column=col, source_len=size, target_len=length)


def compare(run, tools, fs, img):
    records, output = [], bytearray()
    read, _, dyn, _ = tools
    for va, n in SIZES.items():
        defs = objects(run, va)
        item = select(defs, '7StrRead', '18deserialize_struct', '8FeeTrial')
        u, s = item
        code = span(u, s)
        frame = fs.range_of(va)
        assert (frame['start'], frame['end']) == (va, va+n)
        assert (s[1], s[3], s[4]) == (2, 0, n) and code == u[1][s[2]]
        raw = read(va, n)
        wrapper, parent = PARENTS[va]
        assert sorted(target.callers(img, fs, va)) == [wrapper]
        helpers = {}
        for a, tokens in [(wrapper, ('8FeeTrial', '6Option', '7StrRead')),
                          (parent, ('12UserFeeState', '18deserialize_struct'))]:
            helper, = [v for key, v in defs.items() if all(p in key for p in tokens)
                       and v[1][4] == fs.range_of(a)['end']-a]
            helpers[hex(a)] = auxiliary(helper, a, tools, fs)
        wrapper_refs = helpers[hex(wrapper)]['fields']
        assert wrapper_refs[2][:3] == [284, 4, -4] and wrapper_refs[2][-1] == va
        assert any(f[-1] == wrapper and f[1] == 4 for f in helpers[hex(parent)]['fields'])
        assert read(wrapper_refs[0][-1], 8) == b'FeeTrial'
        keys = wrapper_refs[1][-1]
        for i, key in enumerate(b'bne'):
            loc = keys+16*i
            assert dyn[loc][:2] == (8, 0) and read(dyn[loc][2], 1) == bytes([key])
            assert read(loc+8, 8) == struct.pack('<Q', 1)
        fields, data = [], {}
        for (o, k, add, ref), dest in zip(refs(u, s[2]), BINDINGS[va], strict=True):
            assert k in (2, 4, 9) and add == -4 and code[o:o+4] == bytes(4)
            name = ref[0] or u[0][ref[2]]['name']
            fields.append(dict(offset=o, kind=k, addend=add, width=4, symbol=name, symbol_va=dest))
            if k == 9:
                label, end = SLOTS[dest]
                assert label in name and dyn[dest] == (8, 0, end)
            elif k == 4 or '7Display3fmt' in name:
                if k == 4:
                    assert code[o-1] == 0xe8
                if dest == 0x63f0a50:
                    assert name == '_Unwind_Resume'
                    continue
                result = auxiliary(defs[name.removeprefix('.text.')], dest, tools, fs)
                assert helpers.setdefault(hex(dest), result) == result
            else:
                entry = check_data(defs[name] if name in defs else (u, ref), dest, defs, tools, fs, helpers)
                assert data.setdefault(hex(dest), entry) == entry
        assert calls(img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in fields if f['kind'] == 4]
        result = progress.compare(code, raw, fields)
        assert result['relocation_qualified']
        records.append(dict(start=va, end=va+n, symbol=s[0], frame=frame, source_offset=len(output),
                            source_body_sha256=pretty.sha(code), target_body_sha256=pretty.sha(raw),
                            target_hex=raw.hex(), relocations=fields, unwind=frame_info(item, frame, tools),
                            result=result, data=data, wrapper=wrapper, keys=keys, excluded_helpers=helpers))
        output.extend(code)
    return bytes(output), records


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    bodies, rows = compare('a', tools, fs, img)
    assert (bodies, rows) == compare('b', tools, fs, img)
    with (ROOT/target.BINARY).open('rb') as src:
        text = ELFFile(src).get_section_by_name('.text')
        addr, buf = text['sh_addr'], text.data()
    for r in rows:
        a, n = r['start'], r['end']-r['start']
        code = bodies[r['source_offset']:r['source_offset']+n]
        raw = bytes.fromhex(r['target_hex'])
        fields = r['relocations']
        control = select(objects('derived', a), '7StrRead', '18deserialize_struct', '8FeeTrial')
        short = span(*control)
        assert len(short) == (2207 if a == PLAIN else 2269)
        r.update(derived_length=len(short), derived_sha256=pretty.sha(short))
        mask = {i for f in fields for i in range(f['offset'], f['offset']+4)}
        pos, hits = 0, []
        while True:
            hit = buf.find(code[:min(mask)], pos)
            if hit < 0:
                break
            pos = hit+1
            if hit+n <= len(buf) and all(j in mask or x == y for j, (x, y) in enumerate(zip(code, buf[hit:hit+n]))):
                hits.append(addr+hit)
        assert hits == [a]
        r.update(shape_hits=hits)

        def placed(moved=None):
            linked = bytearray(code)
            for f in fields:
                o = f['offset']
                delta = f['symbol_va'] + (8 if o == moved else 0) + f['addend']-a-o
                struct.pack_into('<i', linked, o, delta)
            return linked

        exact = placed()
        assert exact == raw and exact != raw[:-1] and exact != raw+b'\0'
        assert all(placed(f['offset']) != raw for f in fields)
        for i in range(n*8):
            bad = bytearray(raw)
            bad[i//8] ^= 1 << (i%8)
            assert bad != exact
        print(hex(a), hex(a+n), 'FDE', hex(r['frame']['fde']), 'LSDA', hex(r['unwind']['lsda_va']),
              'raw', r['result']['raw_equal_bytes'], '/', n, 'fields', len(fields),
              'derived', len(short), 'one shape, caller', hex(r['wrapper']))
        hs = r['excluded_helpers'].values()
        print('auxiliary', len(hs), sum(h['raw_equal'] for h in hs), '/', sum(len(h['source'])//2 for h in hs))
    print('rejected', len(bodies)*8, 'bit changes,', sum(len(r['relocations']) for r in rows),
          'destination shifts, 4 extent controls')
    doc = dict(target_sha256=target.SHA256, model_sha256=pretty.sha((WORK/'model.rs').read_bytes()), records=rows)
    for name, payload in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/name
        if sys.argv[1:] == ['--write']:
            path.write_bytes(payload)
        assert path.read_bytes() == payload


if __name__ == '__main__':
    main()
