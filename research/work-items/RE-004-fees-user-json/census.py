"""RE-004 #3913. JSON pair and fee UserState with iterator and I/O cleanup."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT/'research/work-items'
sys.path.insert(0, str(ITEMS/'RE-004-fees-day-pretty'))
from census import calls, pretty, target
import byte_progress

support = runpy.run_path(str(ITEMS/'RE-004-fees-optional-state/support.py'))
common = runpy.run_path(str(ITEMS/'RE-004-fees-user-row/census.py'))
refs, span = support['refs'], support['span']

WINDOW_PREFIX = 'node115-fees-user-json-'
PAIR, STATE = 0x3f79910, 0x4087d80
LENGTHS = {PAIR: 1104, STATE: 7009}
TABLE, BASES = 0x7c0b20, [0, 180]
LITERALS = {0x43351a: b'\x11duplicate field `\xc0\x01`\x00', 0x7c1a51: b'm', 0x7c1b69: b'l',
            0x7c1d84: b'r', 0x7c26e5: b'T', 0x7c2825: b'F'}
LOCATIONS = {0x647dd08: (0x4365e0, 60, b'/src/read.rs')}
for location in (0x647de00, 0x647f5d0, 0x647f5e8):
    LOCATIONS[location] = (0x443bc0, 58, b'/src/de.rs')
EXPECTED = {0x6480e80: (0x3c4d170, 0x456830, b'struct UserState'),
            0x647c370: (0x38db600, 0x7a0390, b'a tuple of size 2')}
SLOTS = {0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab,
         0x64df848: 0x1681e40, 0x64e08f8: 0x5c56b60}
# Destination hypotheses in ELF RELA order, independently replayed against both builds.
BINDINGS = {
    PAIR: [
        0x3f4cb30, 0x3ef1a90, 0x3f4cb30, 0x3fd1e90, 0x3ef3560, 0x64df508, 0x64df508, 0x3f4cb30,
        0x4087d80, 0x64df508, 0x64df4a0, 0x3f3bf00, 0x647c370, 0x45a8f80, 0x3f38b20, 0x64df4a0,
        0x4671240, 0x647c370, 0x647c370, 0x3ef2ab0, 0x647dd08, 0x64df520, 0x647de00, 0x64df848,
        0x647de00, 0x64df520, 0x64df4a0, 0x63f0a50, 0x3f244f0, 0x3f244f0, 0x63f0a50, 0x64df4c0,
    ],
    STATE: [
        0x3ef1a90, 0x3f479f0, 0x64e08f8, 0x7c0b20, 0x7c0b20, 0x3ef1b00, 0x4516dc0, 0x3c85940,
        0x4518ce0, 0x4515be0, 0x3c84b60, 0x3f4cb30, 0x4516dc0, 0x3f4cb30, 0x3ef1a90, 0x64df4a0,
        0x4515be0, 0x3f4cb30, 0x3ef3560, 0x64df508, 0x3f38b20, 0x3905690, 0x3906900, 0x64df4a0,
        0x3ef34a0, 0x64df508, 0x64df4a0, 0x3f3bf00, 0x64df508, 0x3f38b20, 0x64df4a0, 0x64df508,
        0x3c84b60, 0x3f4cb30, 0x4518ce0, 0x3f4cb30, 0x64df4a0, 0x392d0b0, 0x3c85940, 0x3ef1a90,
        0x3ef1a90, 0x3ef1a90, 0x3ef1a90, 0x3ef1a90, 0x3ef1a90, 0x6480e80, 0x3ef2ab0, 0x4671240,
        0x7c1a51, 0x46dd7f0, 0x43351a, 0x46f32c0, 0x7c2825, 0x46dd7f0, 0x43351a, 0x46f32c0,
        0x7c26e5, 0x46dd7f0, 0x43351a, 0x46f32c0, 0x7c1b69, 0x46dd7f0, 0x43351a, 0x46f32c0,
        0x7c1d84, 0x46dd7f0, 0x43351a, 0x46f32c0, 0x3ef1a90, 0x3ef1a90, 0x3ef1a90, 0x3ef1a90,
        0x3ef1a90, 0x647dd08, 0x64df520, 0x647f5e8, 0x64df848, 0x647f5d0, 0x64df848, 0x647f5d0,
        0x64df520, 0x647f5e8, 0x64df520, 0x647dd08, 0x64df520, 0x3f450c0, 0x64df4c0, 0x64df4a0,
        0x63f0a50, 0x3f1c1c0, 0x3f1c1c0, 0x3f1c1c0, 0x3f1c1c0, 0x64df4c0, 0x3f1d860, 0x3f450c0,
        0x63f0a50, 0x64df4c0,
    ],
}


# Direct callees with equal complete extents and matching bytes outside
# ELF fields. These are cross-checks only, with no additional windows.
HELPERS = {
    0x3ef1a90: [0x5c56920, 0x64e0b08, 0x64c24e0, 0x64df520, 0x3f3c090, 0x63f0a50, 0x64df4c0],
    0x3f4cb30: [0x3ef1a90, 0x647dd08, 0x64df520],
    0x3fd1e90: [0x3ef1a90, 0x64e08f8, 0x3fbc280, 0x647afe0, 0x3ef2ab0, 0x4671240, 0x647dd08,
                0x64df520],
    0x3ef3560: [0x3ef1a90, 0x3ef1a90, 0x3ef1a90, 0x647dd08, 0x64df520],
    0x3f3bf00: [0x64df4a0, 0x3905690, 0x64df4a0, 0x3906900, 0x3f1d860, 0x63f0a50, 0x64df4c0],
    0x45a8f80: [0x64df6c8, 0x452a050, 0x44a7ff, 0x46f32c0],
    0x3f38b20: [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50],
    0x4671240: [0x3ef3450, 0x64df4a0, 0x64df4a0, 0x63f0a50],
    0x3ef2ab0: [0x7beb94, 0x64e08f8, 0x64e0900, 0x3ef3450, 0x3ef2440, 0x64e1350, 0x3ef2440,
                0x3ef1a90, 0x4671240],
    0x3f244f0: [0x64df4a0, 0x3f3bf00, 0x3f38b20, 0x64df4a0, 0x64df4a0, 0x63f0a50],
    0x3f479f0: [0x3ef1a90, 0x647dd08, 0x64df520],
    0x3ef1b00: [0x7beb10, 0x64e1328, 0x3ef25d0, 0x43bd910, 0x64e1328, 0x647dd08, 0x64df520,
                0x3ef3450, 0x3ef1a90, 0x7c1938, 0x647b140, 0x64df730, 0x7c1938, 0x647b158, 0x64df730],
    0x4516dc0: [0x3fd1e90, 0x3ef3450, 0x648f428, 0x64df520],
    0x4518ce0: [0x3fd1d50, 0x3ef3450, 0x648f428, 0x64df520],
    0x4515be0: [0x7bb50e, 0x6476820, 0x401e9c0, 0x3ef3450, 0x648f428, 0x64df520],
    0x3ef34a0: [0x3ef1a90, 0x3ef1a90, 0x3ef1a90, 0x647dd08, 0x64df520],
    0x392d0b0: [0x3905690],
    0x46f32c0: [0x64df6e8, 0x64df480, 0x64df508, 0x64e14f0, 0x64df498],
    0x3f450c0: [0x64df4a0, 0x3905690],
    0x3f1c1c0: [0x64df4a0, 0x3f3bf00, 0x3f38b20, 0x64df4a0, 0x64df4a0, 0x63f0a50],
    0x3f1d860: [0x64df4a0, 0x3906900],
}
BINDINGS.update(HELPERS)
SLOTS.update({0x64e0b08: 0x5c54800, 0x64df6c8: 0x1689420, 0x64df6e8: 0x141e3a0, 0x64df480: 0x6355830,
              0x64df498: 0x141e264, 0x64df730: 0x1680e60, 0x64e0900: 0x5c54bd0,
              0x64e1328: 0x5c56dd0, 0x64e1350: 0x5c50d80, 0x64e14f0: 0x5c53f00})
LOCATIONS[0x64c24e0] = LOCATIONS[0x648f428] = LOCATIONS[0x647dd08]
for location in (0x647b140, 0x647b158):
    LOCATIONS[location] = LOCATIONS[0x647de00]
LITERALS.update({0x7bb50e: b'UserFeeState', 0x7c1938: b'internal error: entered unreachable code'})
KEYS = [0x7b9b44, 0x7b9b3b, 0x7b9b60, 0x7b9b41]


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base+'/census.json', base+'/bodies.bin'
    windows = []
    for index, (va, r) in enumerate(zip(LENGTHS, records, strict=True)):
        assert r['start'] == va and r['end'] == va+LENGTHS[va] and r['result']['relocation_qualified']
        w = dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                 label=('JSON fee UserState pair via 0x4704a00' if va == PAIR else
                        'JSON fee UserState with inline tree teardown via 0x3f79910'),
                 start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                 source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTHS[va],
                             body_sha256=r['source_body_sha256']),
                 evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
        w['dependency'] = 'vendored-crates'
        windows.append(w)
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    folder = ROOT/'work/fees-user-json'/run
    units = [pretty.parse(p.read_bytes()) for p in sorted(folder.glob('fee.libmodel.*.rcgu.o'))]
    units.extend(pretty.parse(p.read_bytes()) for p in sorted(folder.glob('fee.serde_json.*.rcgu.o')))
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    keys = [k for k in defs if 'FeeUserState' in k]
    pair, = [k for k in keys if 'next_element_seed' in k and 'serde_json' in k]
    state, = [k for k in keys if 'deserialize_struct' in k and 'serde_json' in k]
    return defs, {PAIR: pair, STATE: state}


def length_formatter(definition, read, fs):
    u, s = definition
    va = 0x2eabed0
    obj = span(u, s)
    assert len(obj) == 156 and fs.range_of(va)['end'] == va+156
    placed = bytearray(obj)
    bindings = [0x64df6c8, 0x431b69, 0x64df6f0, 0x64df6c8, 0x430ab4, 0x64df6f0]
    fields = []
    for dest, (off, kind, add, ref) in zip(bindings, refs(u, s[2]), strict=True):
        assert add == -4 and obj[off:off+4] == bytes(4)
        if dest in (0x431b69, 0x430ab4):
            assert kind == 2 and span(u, ref) == read(dest, 24 if dest == 0x431b69 else 9)
        else:
            assert kind == 9 and ('Display3fmt' if dest == 0x64df6c8 else 'fmt5write') in ref[0]
        fields.append([off, kind, add, dest])
        struct.pack_into('<i', placed, off, dest+add-va-off)
    assert placed == read(va, 156)
    return dict(start=va, source_hex=obj.hex(), target_hex=placed.hex(), fields=fields)


def compare(run, tools, fs):
    read, got, dyn, dynname = tools
    defs, names = objects(run)
    rows, bodies = [], bytearray()
    symbols = {}
    helpers = []
    for va in BINDINGS:
        n = fs.range_of(va)['end']-va
        if va in LENGTHS:
            assert n == LENGTHS[va]
        name = names[va]
        u, s = defs[name]
        code = span(u, s)
        raw = read(va, n)
        assert code == u[1][s[2]] and (s[1], s[3], s[4]) == (2, 0, n)
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+n
        cfi = support['frame_check'](u, s[2], name, frame, tools, common['unwind'])
        ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, va))
        starts = {op.address for op in ops}
        assert sum(op.size for op in ops) == n
        fields, branches, linked = [], [], bytearray(code)
        for addr, (o, k, a, ref) in zip(BINDINGS[va], refs(u, s[2]), strict=True):
            assert code[o:o+4] == bytes(4)
            key = ref[0] or u[0][ref[2]]['name']
            symbol = key if not key.startswith('.LCPI') else name+':'+key
            assert symbols.setdefault(symbol, addr) == addr, (hex(va), key, hex(addr))
            assert a == -4 or (addr == TABLE and a+4 in BASES)
            field = dict(offset=o, kind=k, addend=a, width=4, symbol=key, symbol_va=addr)
            if k == 4:
                assert code[o-1] in (0xe8, 0xe9)
                if addr == 0x63f0a50:
                    assert key == '_Unwind_Resume'
                else:
                    callee = fs.range_of(addr)
                    assert callee['start'] == addr
                    field['target_size'] = callee['end']-addr
                    resolved = key.removeprefix('.text.')
                    if addr in HELPERS and va in LENGTHS:
                        # The same drop glue can be internalized in both CGUs.
                        if addr in names:
                            assert span(*defs[names[addr]]) == span(*defs[resolved])
                        else:
                            names[addr] = resolved
                    if addr in LENGTHS:
                        assert resolved == names[addr]
                    if resolved in defs and va in LENGTHS:
                        v, t = defs[resolved]
                        other = span(v, t)
                        field['object_size'] = len(other)
                        if len(other) == field['target_size']:
                            masks = [dict(offset=p, width=4, kind=ty, addend=extra)
                                     for p, ty, extra, _ in refs(v, t[2])]
                            field['candidate'] = pretty.compare(other, read(addr, len(other)), masks)
            elif k == 9:
                assert got['address'] <= addr < got['address']+got['size']
                if addr == 0x64df508:
                    assert dyn[addr] == (6, 7, 0) and dynname(7) == key == 'memcpy'
                else:
                    assert dyn[addr] == (8, 0, SLOTS[addr])
                    field['relative_target'] = SLOTS[addr]
            else:
                assert k == 2
                v, t = (u, ref) if ref[2] else defs[ref[0]]
                buf = span(v, t)
                if addr in (0x7beb10, 0x7beb94):
                    assert buf == bytes(132)
                    for j, typ, extra, entry in refs(v, t[2]):
                        assert (j, typ, entry[2]) == (4*len(branches), 2, s[2])
                        branch = va+extra-j
                        assert branch in starts and read(addr+j, 4) == struct.pack('<i', branch-addr)
                        branches.append(branch)
                    assert len(branches) == 33
                elif addr == 0x6476820:
                    assert buf == struct.pack('<QQ', 0, 1)*4 == read(addr, 64)
                    for i, ((off, typ, extra, ptr), dest) in enumerate(zip(refs(v, t[2]), KEYS, strict=True)):
                        assert (off, typ, extra) == (16*i, 1, 0)
                        assert dyn[addr+off] == (8, 0, dest)
                        assert span(v, ptr) == read(dest, 1) == b'rbts'[i:i+1]
                    field['keys'] = KEYS
                elif addr == 0x647afe0:
                    (off, typ, extra, method), = refs(v, t[2])
                    assert (off, typ, extra) == (24, 1, 0)
                    assert buf == read(addr, 32) and dyn[addr+24] == (8, 0, 0x3f14650)
                    obj, fmt = defs[method[0]]
                    body = span(obj, fmt)
                    assert 'HexBytes' in method[0] and len(body) == 51
                    assert fs.range_of(0x3f14650)['end'] == 0x3f14683
                    linked_fmt = bytearray(body)
                    slots = [(12, 9, 0x64e0920), (31, 2, 0x43e1d1), (42, 9, 0x64df6f0)]
                    for (pos, kind, dest), (q, ty, a2, sym) in zip(slots, refs(obj, fmt[2]), strict=True):
                        assert (q, ty, a2) == (pos, kind, -4) and body[q:q+4] == bytes(4)
                        if kind == 2:
                            assert span(obj, sym) == read(dest, 67)
                        elif pos == 12:
                            assert 'ExpectedLen' in sym[0] and dyn[dest] == (8, 0, 0x2eabed0)
                            length_method = sym[0]
                        else:
                            assert 'fmt5write' in sym[0] and dyn[dest] == (8, 0, 0x1680500)
                        struct.pack_into('<i', linked_fmt, pos, dest+a2-0x3f14650-pos)
                    assert linked_fmt == read(0x3f14650, 51)
                    field['length_formatter'] = length_formatter(defs[length_method], read, fs)
                    field.update(method=method[0], target_method=0x3f14650, method_fields=slots,
                                 object_hex=body.hex(), linked_hex=linked_fmt.hex())
                elif addr in (0x44a7ff, 0x452a050):
                    assert not list(refs(v, t[2])) and buf == read(addr, len(buf))
                    field['data'] = buf.hex()
                elif addr == TABLE:
                    assert va == STATE and name in key and buf == bytes(360)
                    if not branches:
                        for j, typ, extra, entry in refs(v, t[2]):
                            assert (j, typ, entry[2]) == (4*len(branches), 2, s[2])
                            delta = va+extra-TABLE-j
                            assert read(TABLE+j, 4) == struct.pack('<i', delta)
                            branch = TABLE+max(b for b in BASES if b <= j)+delta
                            assert branch in starts
                            branches.append(branch)
                        assert len(branches) == 90
                elif addr == 0x46dd7f0:
                    assert 'Display3fmt' in key
                    (p, typ, extra, method), = refs(v, t[2])
                    assert (p, typ, extra) == (15, 9, -4) and 'Formatter3pad' in method[0]
                    assert dyn[0x64df720] == (8, 0, 0x167fa70)
                    assert buf[:p]+struct.pack('<i', 0x64df720+extra-addr-p) == read(addr, 19)
                elif addr in LITERALS:
                    assert buf == read(addr, len(buf)) == LITERALS[addr], (hex(addr), buf)
                elif addr in EXPECTED:
                    fn, literal, message = EXPECTED[addr]
                    assert buf == read(addr, 32)
                    (p, typ, extra, method), = refs(v, t[2])
                    assert (p, typ, extra) == (24, 1, 0) and dyn[addr+p] == (8, 0, fn)
                    obj, fmt = (v, method) if method[2] else defs[method[0]]
                    body = span(obj, fmt)
                    (q, ty, a2, string), = refs(obj, fmt[2])
                    assert (q, ty, a2, len(body)) == (14, 2, -4, 25)
                    assert span(obj, string) == read(literal, len(message)) == message
                    assert body[:q]+struct.pack('<i', literal+a2-fn-q)+body[q+4:] == read(fn, 25)
                    field.update(expected=fn, literal=literal)
                else:
                    (p, typ, extra, ptr), = refs(v, t[2])
                    assert (p, typ, extra) == (0, 1, 0)
                    text = span(v, ptr)
                    path, length, suffix = LOCATIONS[addr]
                    _, size, line, col = struct.unpack('<QQII', buf)
                    assert text[:size].endswith(suffix) and read(path, length).endswith(suffix)
                    assert dyn[addr] == (8, 0, path)
                    src, dst = line, line
                    assert line == src and read(addr, 24) == struct.pack('<QQII', 0, length, dst, col)
                    field.update(line=line, target_line=dst, column=col)
            fields.append(field)
            struct.pack_into('<i', linked, o, addr+a-va-o)
        stats = pretty.compare(code, raw, fields)
        assert linked == raw and stats['relocation_qualified']
        if va in HELPERS:
            helpers.append(dict(start=va, end=va+n, symbol=name, frame=frame, unwind=cfi, branches=branches,
                                source_hex=code.hex(), target_hex=raw.hex(), result=stats, fields=fields))
            continue
        rows.append(dict(start=va, end=va+n, symbol=name, frame=frame, unwind=cfi, branches=branches,
                         source_offset=len(bodies), source_body_sha256=pretty.sha(code),
                         target_body_sha256=pretty.sha(raw), target_hex=raw.hex(), result=stats, relocations=fields))
        bodies.extend(code)
    return bytes(bodies), rows, helpers


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    bodies, rows, helpers = compare('a', tools, fs)
    assert (bodies, rows, helpers) == compare('b', tools, fs)
    for r in rows:
        print(hex(r['start']), hex(r['end']), r['result']['raw_equal_bytes'], len(r['relocations']),
              'FDE', hex(r['frame']['fde']), 'LSDA', hex(r['unwind']['lsda_va']), len(r['unwind']['lsda'])//2)

    read, got, dyn, dynname = tools
    print('diagnostic helpers', len(helpers), sum(r['result']['raw_equal_bytes'] for r in helpers),
          sum(r['end']-r['start'] for r in helpers), 'fields', sum(len(r['fields']) for r in helpers))
    parents = {PAIR: [0x4704a00], STATE: [PAIR]}
    control, previous = objects('no_io')
    for va, size in [(PAIR, 1063), (STATE, 6965)]:
        assert len(span(*control[previous[va]])) == size != LENGTHS[va]
    print('without auxiliary I/O reader', 1063, 6965)
    for r in rows:
        va = r['start']
        n = LENGTHS[va]
        assert target.callers(img, fs, va) == parents[va]
        sites = [(p, site) for p in parents[va] for site, dst in calls(img, fs, p) if dst == va]
        print('callers', hex(va), [hex(site) for p, site in sites])
        r['sites'] = sites
        raw = bytes.fromhex(r['target_hex'])
        r['control_hex'] = span(*control[previous[va]]).hex()
        offset = r['source_offset']
        body = bodies[offset:offset+n]
        assert calls(img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in r['relocations']
                                      if f['kind'] == 4 and body[f['offset']-1] == 0xe8]
        masks = {i for f in r['relocations'] for i in range(f['offset'], f['offset']+4)}
        hits = []
        assert min(masks) >= 16
        for start, end in zip(fs.starts, fs.starts[1:]):
            if end-start < n or read(start, 16) != body[:16]:
                continue
            if all(i in masks or a == b for i, (a, b) in enumerate(zip(body, read(start, n)))):
                if fs.range_of(start)['end'] == start+n:
                    hits.append(start)
        assert hits == [va]
        r.update(shapes=hits, excluded_calls={m: calls(img, fs, m) for m in hits if m != va})
        print('indexed shapes', list(map(hex, hits)))
        linked = bytearray(body)
        for f in r['relocations']:
            o = f['offset']
            struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-va-o)
        assert linked == raw
        for f in r['relocations']:
            changed = linked.copy()
            o = f['offset']
            struct.pack_into('<i', changed, o, f['symbol_va']+f['addend']-va-o+1)
            assert changed != raw
        for bit in range(8*n):
            changed = linked.copy()
            changed[bit//8] ^= 1 << (bit%8)
            assert changed != raw
        assert read(va-1, n) != raw and read(va+1, n) != raw
        print('rejected', 8*n, 'single-bit changes', len(r['relocations']), 'moved bindings and two shifted extents')
    bad = [TABLE+x for x in BASES+[356]] + list(LITERALS) + [0x46dd7f0, 0x456830, 0x7a0390]
    bad += [r['unwind']['lsda_va'] for r in rows] + [r['frame']['fde']+21 for r in rows]
    moved = [*LOCATIONS, *SLOTS, 0x64df720, 0x64df508, 0x6480e98, 0x647c388]
    bad += [0x7beb10, 0x7beb94, 0x44a7ff, 0x452a050] + KEYS
    bad += [0x3f14650, 0x43e1d1, 0x2eabed0, 0x431b69, 0x430ab4]
    moved += [0x64e0920, 0x64df6f0, 0x647aff8] + [0x6476820+16*i for i in range(4)]
    for at in bad+moved:
        def changed(addr, size):
            data = bytearray(read(addr, size))
            if addr <= at < addr+size:
                data[at-addr] ^= 1
            return bytes(data)
        changed_dyn = dyn.copy()
        if at in moved:
            k, idx, add = dyn[at]
            changed_dyn[at] = k, idx, add+1
        try:
            compare('a', (changed, got, changed_dyn, dynname), fs)
        except AssertionError:
            continue
        raise ValueError(hex(at))
    print('rejected', len(bad), 'data or unwind and', len(moved), 'dynamic changes')
    model = (ROOT/'work/fees-user-json/a/model.rs').read_bytes()
    assert model == (ROOT/'work/fees-user-json/b/model.rs').read_bytes()
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha(model), records=rows, helpers=helpers)
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()
