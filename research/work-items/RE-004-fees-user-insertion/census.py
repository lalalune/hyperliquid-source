"""RE-004 #3913. FeeTracker's second user collection family."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT/'research/work-items'
sys.path.insert(0, str(ITEMS/'RE-004-fees-day-pretty'))
from census import calls, pretty, target
import byte_progress

support = runpy.run_path(str(ITEMS/'RE-004-fees-optional-state/support.py'))
common = runpy.run_path(str(ITEMS/'RE-004-fees-user-row/census.py'))
refs, span = support['refs'], support['span']

old = runpy.run_path(str(ITEMS/'RE-004-fees-user-collection/census.py'))
WINDOW_PREFIX = 'node115-fees-user-insertion-'
VISITOR, JSON, INSERT, BIN = 0x470bc90, 0x4704a00, 0x3ec9b40, 0x46fb490
LENGTHS = {VISITOR: 1405, JSON: 957, INSERT: 1183}
TLS = -0x450
EMPTY = 0x648f9c8
SLOTS = {k: v for k, v in old['SLOTS'].items() if k != 0x64e08f8}
LOCATIONS = {x: (0x4336b3, 62, b'/src/map/core.rs') for x in [0x647a850, 0x647a880, 0x647a8c8]}
for x in [0x647a820, 0x647a910, 0x647aaa8, 0x647a958, 0x647a940, 0x647aa90, 0x647aa60,
          0x647aa00, 0x647aa78, 0x647a838]:
    LOCATIONS[x] = (0x43b901, 69, b'hashbrown-0.15.2/src/raw/mod.rs')

# Observed binding hypotheses in RELA order. None denotes a KEYS TLS access.
BINDINGS = {
    VISITOR: [
        None, 0x3ee6130, 0x64df480, EMPTY, EMPTY, 0x64df508, 0x31375b0, 0x4717440, INSERT,
        0x46ec970, 0x64df480, 0x3046410, 0x64df4a0, 0x3d95c80, 0x64df4a0, None, 0x3f11000,
        0x64df498, 0x647a820, 0x647a910, 0x64df520, 0x64df498, 0x3ed7fa0, 0x64df4c0, 0x46e99c0,
        0x64df4c0, 0x3d95c80, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x46eef00, 0x63f0a50, 0x64df4c0,
    ],
    JSON: [
        None, EMPTY, EMPTY, 0x64df508, 0x3f79910, 0x4717440, INSERT, 0x46ec970, 0x64df480,
        0x46f3350, 0x64df4a0, 0x3d95c80, 0x64df4a0, None, 0x3f11000, 0x647a820, 0x647a910,
        0x64df520, 0x64df498, 0x46e99c0, 0x64df4c0, 0x3d95c80, 0x64df4a0, 0x63f0a50,
        0x64df4c0, 0x46eef00, 0x63f0a50, 0x64df4c0,
    ],
    INSERT: [
        0x647aaa8, 0x647a958, 0x64df508, 0x43bd880, 0x43bd700, 0x64df508, 0x64e63d8,
        0x64df508, 0x64e63e0, 0x647a850, 0x64df620, 0x647a940, 0x647a8c8, 0x64df620,
        0x647aa90, 0x64df520, 0x647aa60, 0x64df848, 0x647aa00, 0x647aa78, 0x647a838,
        0x64df520, 0x647a880, 0x64df848, 0x3ddd0e0, 0x64df4c0, 0x3ddd0e0, 0x64df4c0,
        0x3ddd0e0, 0x63f0a50, 0x64df4c0,
    ],
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base+'/census.json', base+'/bodies.bin'
    windows = []
    for index, (va, r) in enumerate(zip(LENGTHS, records, strict=True)):
        assert r['start'] == va and r['end'] == va+LENGTHS[va] and r['result']['relocation_qualified']
        w = dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                 label={VISITOR: 'FeeTracker MessagePack rows with direct UserState drop',
                        JSON: 'FeeTracker JSON rows with direct UserState drop',
                        INSERT: 'IndexMapCore insert_full for 256-byte fee user buckets via 0x470bc90'}[va],
                 start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                 source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTHS[va],
                             body_sha256=r['source_body_sha256']),
                 evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
        if va == INSERT:
            w['dependency'] = 'vendored-crates'
        windows.append(w)
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    folder = ROOT/'work/fees-user-insertion'/run
    units = [pretty.parse(p.read_bytes()) for p in sorted(folder.glob('fee.libmodel.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    keys = [k for k in defs if 'FeeUserState' in k]
    visitor, = [k for k in keys if 'Pairs' in k and 'visit_seq' in k and 'SeqAccess' in k and 'rmp_serde' in k]
    text, = [k for k in keys if 'Pairs' in k and 'visit_seq' in k and 'serde_json' in k]
    sequence, = [k for k in keys if 'Pairs' in k and 'visit_seq' in k and 'SeqDeserializer' in k]
    insert, = [k for k in keys if 'IndexMapCore' in k and 'insert_full' in k]
    return defs, {VISITOR: visitor, JSON: text, INSERT: insert, BIN: sequence}


def relax(linked, raw, off, displacement):
    # R_X86_64_GOTTPOFF, register-preserving IE to LE. The addend of
    # -4 belongs to the original RIP-relative field, not the TPOFF32.
    assert byte_progress.relaxation_bytes(linked, raw, off, 22, 'gottpoff-ie-le')
    rex, opcode, modrm = linked[off-3:off]
    reg = (modrm >> 3) & 7
    assert modrm & 0xc7 == 5
    if opcode == 0x8b:
        assert (rex, reg) in [(0x4c, 6), (0x48, 3)]
        replacement = (0x49 if rex == 0x4c else 0x48, 0xc7, 0xc0 | reg)
    else:
        assert opcode == 3 and rex == 0x48 and reg == 7
        replacement = (rex, 0x8d, 0x80 | (reg << 3) | reg)
    linked[off-3:off] = bytes(replacement)
    struct.pack_into('<i', linked, off, displacement)


def compare(run, tools, fs):
    read, got, dyn, dynname = tools
    defs, names = objects(run)
    rows, bodies, symbols = [], bytearray(), {}
    for va in LENGTHS:
        n = LENGTHS[va]
        name = names[va]
        u, s = defs[name]
        code = span(u, s)
        raw = read(va, n)
        assert code == u[1][s[2]] and (s[1], s[3], s[4]) == (2, 0, n)
        frame = fs.range_of(va)
        assert (frame['start'], frame['end']) == (va, va+n)
        cfi = support['frame_check'](u, s[2], name, frame, tools, common['unwind'])
        ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, va))
        assert sum(op.size for op in ops) == n
        fields, linked = [], bytearray(code)
        for addr, (o, k, a, ref) in zip(BINDINGS[va], refs(u, s[2]), strict=True):
            assert code[o:o+4] == bytes(4)
            key = ref[0] or u[0][ref[2]]['name']
            assert symbols.setdefault(key, addr) == addr
            if addr is None:
                assert k == 22 and a == -4 and 'RandomState3new4KEYS' in key
                relax(linked, raw, o, TLS)
                fields.append(dict(offset=o, width=4, kind=k, addend=a, symbol=key,
                                   relaxation='gottpoff-ie-le', tls_offset=TLS))
                continue
            assert a == -4 or (addr == EMPTY and a == 12)
            field = dict(offset=o, kind=k, addend=a, width=4, symbol=key, symbol_va=addr)
            if k == 4:
                assert code[o-1] == 0xe8
                if addr == 0x63f0a50:
                    assert key == '_Unwind_Resume'
                else:
                    callee = fs.range_of(addr)
                    assert callee['start'] == addr
                    field['target_size'] = callee['end']-addr
                    resolved = key.removeprefix('.text.')
                    if addr in LENGTHS:
                        assert resolved == names[addr]
                    if resolved in defs:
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
                if addr == EMPTY:
                    (p, typ, extra, ptr), = refs(v, t[2])
                    assert (p, typ, extra) == (0, 1, 0)
                    assert buf == read(addr, 32) == bytes(32)
                    assert dyn[addr] == (8, 0, 0x450150)
                    assert span(v, ptr)[:16] == read(0x450150, 16) == b'\xff'*16
                else:
                    (p, typ, extra, ptr), = refs(v, t[2])
                    assert (p, typ, extra) == (0, 1, 0)
                    text = span(v, ptr)
                    path, length, suffix = LOCATIONS[addr]
                    _, size, line, col = struct.unpack('<QQII', buf)
                    assert text[:size].endswith(suffix) and read(path, length).endswith(suffix)
                    assert dyn[addr] == (8, 0, path)
                    src, dst = {0x647a8c8: (347, 344), 0x647a880: (530, 527)}.get(addr, (line, line))
                    assert line == src and read(addr, 24) == struct.pack('<QQII', 0, length, dst, col)
                    field.update(line=line, target_line=dst, column=col)
            fields.append(field)
            struct.pack_into('<i', linked, o, addr+a-va-o)
        stats = byte_progress.compare(code, raw, fields)
        assert linked == raw and stats['relocation_qualified']
        rows.append(dict(start=va, end=va+n, symbol=name, frame=frame, unwind=cfi,
                         source_offset=len(bodies), source_body_sha256=pretty.sha(code),
                         target_body_sha256=pretty.sha(raw), target_hex=raw.hex(), result=stats, relocations=fields))
        bodies.extend(code)
    return bytes(bodies), rows


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    bodies, rows = compare('a', tools, fs)
    assert (bodies, rows) == compare('b', tools, fs)
    for r in rows:
        print(hex(r['start']), hex(r['end']), r['result']['raw_equal_bytes'], len(r['relocations']),
              'FDE', hex(r['frame']['fde']), 'LSDA', hex(r['unwind']['lsda_va']), len(r['unwind']['lsda'])//2)

    read, got, dyn, dynname = tools
    with (ROOT/target.BINARY).open('rb') as stream:
        tls, = [seg for seg in ELFFile(stream).iter_segments() if seg['p_type'] == 'PT_TLS']
        assert (tls['p_memsz'], tls['p_align']) == (0x1180, 16)
        assert -tls['p_memsz'] <= TLS < 0
    excluded = BIN
    parents = {VISITOR: [0x30809c0], JSON: [0x3fc6000], INSERT: [BIN, JSON, VISITOR]}
    defs, names = objects('a')
    control, previous = objects('control')
    # The old RMP family has the same extent and even the same first 16 bytes.
    for va, size in [(VISITOR, 1405), (JSON, 973)]:
        alt = span(*control[previous[va]])
        assert len(alt) == size and alt != span(*defs[names[va]])
        if va == VISITOR:
            v, t = control[previous[va]]
            fields = {i for p, k, _, _ in refs(v, t[2]) for i in range(p-(3 if k == 22 else 0), p+4)}
            assert sum(a != b and i not in fields for i, (a, b) in
                       enumerate(zip(alt, read(va, size), strict=True))) == 1083
    print('without value-drops', 1405, 973, 'RMP outside-field differences', 1083)
    u, s = defs[names[excluded]]
    other = span(u, s)
    assert len(other) == 1389 == fs.range_of(excluded)['end']-excluded
    mask = {i for p, k, _, _ in refs(u, s[2]) for i in range(p-(3 if k == 22 else 0), p+4)}
    negative = read(excluded, len(other))
    diffs = [i for i, (a, b) in enumerate(zip(other, negative)) if a != b and i not in mask]
    assert len(diffs) == 383
    print('byte sequence', hex(excluded), len(other), 'outside-field differences', len(diffs))
    for r in rows:
        va = r['start']
        n = LENGTHS[va]
        assert target.callers(img, fs, va) == parents[va]
        sites = [(p, site) for p in parents[va] for site, dst in calls(img, fs, p) if dst == va]
        print('callers', hex(va), [hex(site) for p, site in sites])
        r['sites'] = sites
        raw = bytes.fromhex(r['target_hex'])
        if va in (VISITOR, JSON):
            assert b'cate key' in raw and b'duplicat' in raw
            r['control_hex'] = span(*control[previous[va]]).hex()
        if va == VISITOR:
            assert raw[29:33] == struct.pack('<I', 1048576//248)
        offset = r['source_offset']
        body = bodies[offset:offset+n]
        assert calls(img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in r['relocations']
                                      if f['kind'] == 4 and body[f['offset']-1] == 0xe8]
        masks = {i for f in r['relocations'] for i in
                 range(f['offset']-(3 if f['kind'] == 22 else 0), f['offset']+4)}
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
            if f['kind'] == 22:
                relax(linked, raw, o, TLS)
            else:
                struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-va-o)
        assert linked == raw
        for f in r['relocations']:
            changed = linked.copy()
            o = f['offset']
            if f['kind'] == 22:
                changed[o-3:o+4] = body[o-3:o+4]
                relax(changed, raw, o, TLS+1)
                corrupt = bytearray(body)
                corrupt[o-2] ^= 0x40
                assert not byte_progress.relaxation_bytes(corrupt, raw, o, 22, 'gottpoff-ie-le')
            else:
                struct.pack_into('<i', changed, o, f['symbol_va']+f['addend']-va-o+1)
            assert changed != raw
        for bit in range(8*n):
            changed = linked.copy()
            changed[bit//8] ^= 1 << (bit%8)
            assert changed != raw
        assert read(va-1, n) != raw and read(va+1, n) != raw
        print('rejected', 8*n, 'single-bit changes', len(r['relocations']), 'moved bindings and two shifted extents')
    bad = [0x450150] + [r['unwind']['lsda_va'] for r in rows] + [r['frame']['fde']+21 for r in rows]
    moved = [*LOCATIONS, *SLOTS, EMPTY, 0x64df508]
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
    model = (ROOT/'work/fees-user-collection/model.rs').read_bytes()
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha(model), records=rows,
               excluded=dict(start=excluded, source_hex=other.hex(), target_hex=negative.hex(), differences=diffs))
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()
