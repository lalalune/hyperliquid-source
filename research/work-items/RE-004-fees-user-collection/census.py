"""RE-004 #3913. FeeTracker's ordered sequence of (User, UserState) rows."""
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
WINDOW_PREFIX = 'node115-fees-user-collection-'
VISITOR, DROP = 0x2b4c770, 0x2abf0b0
JSON = 0x2b5a2f0
PAIR, INSERT, STATE = 0x1de5450, 0x26f4ab0, 0x1ef6e90
LENGTHS = {VISITOR: 1405, JSON: 973, DROP: 177, PAIR: 1117, INSERT: 1133, STATE: 5416}
TABLE, BASES = 0x5d1140, [0, 180]
LITERALS = {0x43351a: b'\x11duplicate field `\xc0\x01`\x00', 0x5d1ee9: b'm', 0x5d2001: b'l', 0x5d221c: b'r',
            0x5d2b09: b'T', 0x5d2c92: b'F'}
LOCATIONS = {0x64229e8: (0x4365e0, 60, b'/src/read.rs')}
for location in (0x6422b68, 0x6424440, 0x6424458):
    LOCATIONS[location] = (0x443bc0, 58, b'/src/de.rs')
for location in (0x6437880, 0x64378b0, 0x64378e0):
    LOCATIONS[location] = (0x4336b3, 62, b'/src/map/core.rs')
for location in (0x64378c8, 0x64379d8, 0x64379f0, 0x6437a38, 0x6437a50, 0x6437a68, 0x6437a80, 0x6437a98):
    LOCATIONS[location] = (0x43b901, 69, b'hashbrown-0.15.2/src/raw/mod.rs')
EXPECTED = {0x6425a90: (0x292d390, 0x456830, b'struct UserState'),
            0x6420c38: (0x26a13d0, 0x5f3f54, b'a tuple of size 2')}
# Observed target destinations in ELF relocation order for the three library routines.
BINDINGS = {
    0x1ef6e90: [
        0x1d75420, 0x1db9350, 0x64e08f8, 0x5d1140, 0x5d1140, 0x1d75560, 0x2d82690, 0x64df4a0,
        0x2d8c8d0, 0x64df4a0, 0x2474d20, 0x2470760, 0x22a3f10, 0x22ab8a0, 0x22a74f0, 0x1dbe700,
        0x22ab8a0, 0x1dbe700, 0x64df508, 0x1d77cf0, 0x64df508, 0x1daeb80, 0x1d75420, 0x22a74f0,
        0x1dbe700, 0x2d82690, 0x1d75420, 0x1d75420, 0x64df4a0, 0x2470760, 0x64df4a0, 0x2474d20,
        0x64df508, 0x1d77b70, 0x64df508, 0x1daeb80, 0x64df4a0, 0x1daead0, 0x64df508, 0x64df508,
        0x1dbe700, 0x22a3f10, 0x1dbe700, 0x2474d20, 0x64df4a0, 0x2d8c8d0, 0x1d75420, 0x1d75420,
        0x1d75420, 0x1d75420, 0x6425a90, 0x1d76fd0, 0x2cf8390, 0x5d2b09, 0x24a7c50, 0x43351a,
        0x2e31fb0, 0x5d1ee9, 0x24a7c50, 0x43351a, 0x2e31fb0, 0x1d75420, 0x1d75420, 0x5d2c92,
        0x24a7c50, 0x43351a, 0x2e31fb0, 0x5d2001, 0x24a7c50, 0x43351a, 0x2e31fb0, 0x5d221c,
        0x24a7c50, 0x43351a, 0x2e31fb0, 0x1d75420, 0x1d75420, 0x1d75420, 0x64229e8, 0x64df520,
        0x64229e8, 0x64df520, 0x6424458, 0x64df848, 0x6424440, 0x64df848, 0x6424440, 0x64df520,
        0x6424458, 0x64df520, 0x1db7bc0, 0x64df4c0, 0x64df4a0, 0x63f0a50, 0x1d937f0, 0x1d937f0,
        0x1d937f0, 0x1d937f0, 0x64df4c0, 0x1d94b60, 0x1db7bc0, 0x63f0a50, 0x64df4c0,
    ],
    0x1de5450: [
        0x1dbe700, 0x1d75420, 0x1dbe700, 0x1e3e180, 0x64df508, 0x1d77cf0, 0x64df508, 0x64df508,
        0x1dbe700, 0x1ef6e90, 0x64df508, 0x1daeb80, 0x64df4a0, 0x1daead0, 0x2cf8390, 0x6420c38,
        0x2cf1300, 0x6420c38, 0x6420c38, 0x1d76fd0, 0x64229e8, 0x64df520, 0x6422b68, 0x64df848,
        0x6422b68, 0x64df520, 0x64df4a0, 0x63f0a50, 0x1d9b1a0, 0x1d9b1a0, 0x63f0a50, 0x64df4c0,
    ],
    0x26f4ab0: [
        0x6437a98, 0x64df508, 0x231dfc0, 0x231de40, 0x64df508, 0x64e63d8, 0x64df508, 0x64df508,
        0x64e63e0, 0x6437880, 0x64df620, 0x64379f0, 0x64379d8, 0x64378e0, 0x64df620, 0x6437a80,
        0x64df520, 0x6437a38, 0x64df848, 0x6437a50, 0x6437a68, 0x64378c8, 0x64df520, 0x64378b0,
        0x64df848, 0x26b06d0, 0x64df4c0, 0x26b06d0, 0x64df4c0, 0x26b06d0, 0x63f0a50, 0x64df4c0,
    ],
}
TLS = -0x450
SLOTS = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
         0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab, 0x64df848: 0x1681e40,
         0x64e08f8: 0x5c56b60, 0x64df620: 0x1680cbf, 0x64e63d8: 0x43bd390, 0x64e63e0: 0x3ed89a0}
# Key on compiler symbol and caller, independent of target instruction offsets.
DIRECT = {
    'next_element_seed': 0x1de5450, '16with_capacity_in': 0x2a34bd0, 'internal_init_fn': 0x26a0430, 'TupleVisitor': 0x1b6e480,
    '4hashB': 0x2b6e540, '11insert_full': 0x26f4ab0, '6OptionNt': DROP,
    '6custom': 0x18be070, '3Vec': 0x2a98110, '12FeeUserStateEBI_.llvm': 0x23136f0, '8indexmap6Bucket': 0x23136f0, '16drop_inner_table': 0x2a34910,
    '_Unwind_Resume': 0x63f0a50, '8IndexMap': 0x2ac87c0, '4Usery': 0x2474d20,
    '5L1Map': 0x2a95ff0, '14UserTokenState': 0x2470760,
}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base+'/census.json', base+'/bodies.bin'
    windows = []
    for index, (va, r) in enumerate(zip(LENGTHS, records, strict=True)):
        assert r['start'] == va and r['end'] == va+LENGTHS[va] and r['result']['relocation_qualified']
        w = dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                 label=('FeeTracker user_states MessagePack pair visitor' if va == VISITOR else
                        'FeeTracker user_states JSON pair visitor' if va == JSON else
                        'JSON next_element_seed for (User, UserState)' if va == PAIR else
                        'IndexMapCore insert_full for (User, UserState)' if va == INSERT else
                        'JSON deserialize_struct for fee UserState' if va == STATE else
                        'core drop_in_place of replaced optional fee UserState'),
                 start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                 source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTHS[va],
                             body_sha256=r['source_body_sha256']),
                 evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
        if va == DROP:
            w['dependency'] = 'rust-core'
        if va in BINDINGS:
            w['dependency'] = 'vendored-crates'
        windows.append(w)
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    folder = ROOT/'work/fees-user-collection'/run
    units = [pretty.parse(p.read_bytes()) for p in sorted(folder.glob('fee.libmodel.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    keys = [k for k in defs if 'FeeUserState' in k]
    visitor, = [k for k in keys if 'Pairs' in k and 'visit_seq' in k and 'SeqAccess' in k and 'rmp_serde' in k]
    text, = [k for k in keys if 'Pairs' in k and 'visit_seq' in k and 'serde_json' in k]
    sequence, = [k for k in keys if 'Pairs' in k and 'visit_seq' in k and 'SeqDeserializer' in k]
    option, = [k for k in keys if 'drop_in_place' in k and '6OptionNt' in k]
    names = {VISITOR: visitor, JSON: text, DROP: option, 0x2b537f0: sequence}
    if run != 'only':
        names[PAIR], = [k for k in keys if 'next_element_seed' in k and 'serde_json' in k]
        names[STATE], = [k for k in keys if 'deserialize_struct' in k and 'serde_json' in k]
        names[INSERT], = [k for k in keys if 'IndexMapCore' in k and 'insert_full' in k]
    return defs, names


def relax(linked, raw, off, displacement):
    # R_X86_64_GOTTPOFF, register-preserving IE to LE. The addend of
    # -4 belongs to the original RIP-relative field, not the TPOFF32.
    assert byte_progress.relaxation_bytes(linked, raw, off, 22, 'gottpoff-ie-le')
    rex, opcode, modrm = linked[off-3:off]
    reg = (modrm >> 3) & 7
    assert modrm & 0xc7 == 5
    if opcode == 0x8b:
        assert (rex, reg) in [(0x4c, 7), (0x48, 3)]
        replacement = (0x49 if rex == 0x4c else 0x48, 0xc7, 0xc0 | reg)
    else:
        assert opcode == 3 and rex == 0x48 and reg == 7
        replacement = (rex, 0x8d, 0x80 | (reg << 3) | reg)
    linked[off-3:off] = bytes(replacement)
    struct.pack_into('<i', linked, off, displacement)


def compare(run, tools, fs):
    read, got, dyn, dynname = tools
    defs, names = objects(run)
    rows, bodies, helpers = [], bytearray(), {}
    for va in (VISITOR, JSON, DROP):
        n = LENGTHS[va]
        name = names[va]
        u, s = defs[name]
        code = span(u, s)
        raw = read(va, n)
        assert code == u[1][s[2]] and (s[1], s[3], s[4]) == (2, 0, n)
        frame = fs.range_of(va)
        assert (frame['start'], frame['end']) == (va, va+n)
        cfi = support['frame_check'](u, s[2], name, frame, tools, common['unwind'])
        linked, fields = bytearray(code), []
        for off, k, add, ref in refs(u, s[2]):
            key = ref[0] or u[0][ref[2]]['name']
            f = dict(offset=off, kind=k, addend=add, width=4, symbol=key)
            assert code[off:off+4] == bytes(4)
            if k == 22:
                assert 'RandomState3new4KEYS' in key and add == -4
                relax(linked, raw, off, TLS)
                f.update(tls_offset=TLS, relaxation='gottpoff-ie-le')
                fields.append(f)
                continue
            if k == 4:
                assert code[off-1] in (0xe8, 0xe9)
                matches = [token for token in DIRECT if token in key]
                assert matches, key
                addr = DIRECT[matches[0]]
                if '6custom' in key and va == JSON:
                    addr = 0x2e324f0
                if addr != 0x63f0a50:
                    frame2 = fs.range_of(addr)
                    assert frame2['start'] == addr
                    resolved = key.removeprefix('.text.')
                    if addr in (DROP, INSERT, PAIR):
                        assert resolved == names[addr]
                    if resolved in defs and addr != DROP:
                        v, t = defs[resolved]
                        other = span(v, t)
                        target_body = read(addr, frame2['end']-addr)
                        masks = [dict(offset=o, kind=ty, addend=a, width=4)
                                 for o, ty, a, sym in refs(v, t[2])]
                        h = dict(symbol=resolved, frame=frame2, source_hex=other.hex(),
                                 target_hex=target_body.hex(), fields=masks)
                        if len(other) == len(target_body) and all(m['kind'] in (2, 4, 9) for m in masks):
                            h['result'] = byte_progress.compare(other, target_body, masks)
                        assert helpers.setdefault(addr, h) == h
            elif k == 9:
                if key == 'memcpy':
                    addr = 0x64df508
                    assert dyn[addr] == (6, 7, 0) and dynname(7) == key
                else:
                    slots = {'_rjem_malloc': 0x64df480, '_rjem_sdallocx': 0x64df4a0,
                             'handle_error': 0x64df498, 'panic_const_add_overflow': 0x64df520,
                             'panic_in_cleanup': 0x64df4c0}
                    addr, = [value for label, value in slots.items() if label in key]
                    assert dyn[addr] == (8, 0, SLOTS[addr])
                    f['relative_target'] = SLOTS[addr]
                assert got['address'] <= addr < got['address']+got['size']
            else:
                assert k == 2
                v, t = (u, ref) if ref[2] else defs[key]
                buf = span(v, t)
                (p, ty, a, ptr), = refs(v, t[2])
                assert (p, ty, a) == (0, 1, 0)
                data = span(v, ptr)
                if len(buf) == 32:
                    addr = 0x644a810
                    assert add in (-4, 12) and buf == read(addr, 32) == bytes(32)
                    assert dyn[addr] == (8, 0, 0x450150) and data[:16] == read(0x450150, 16) == b'\xff'*16
                else:
                    _, length, line, col = struct.unpack('<QQII', buf)
                    addr = {2489: 0x64459b0, 169: 0x6445938}[line]
                    suffix = b'hashbrown-0.15.2/src/raw/mod.rs'
                    assert data[:length].endswith(suffix) and read(0x43b901, 69).endswith(suffix)
                    assert dyn[addr] == (8, 0, 0x43b901)
                    assert read(addr, 24) == struct.pack('<QQII', 0, 69, line, col)
                    f.update(line=line, column=col)
            assert add == -4 or addr == 0x644a810
            struct.pack_into('<i', linked, off, addr+add-va-off)
            f['symbol_va'] = addr
            fields.append(f)
        result = byte_progress.compare(code, raw, fields)
        assert linked == raw and result['relocation_qualified'], [hex(i) for i,(a,b) in enumerate(zip(linked,raw)) if a!=b]
        rows.append(dict(start=va, end=va+n, frame=frame, symbol=name, source_offset=len(bodies),
                         source_body_sha256=pretty.sha(code), target_body_sha256=pretty.sha(raw),
                         target_hex=raw.hex(), result=result, relocations=fields, unwind=cfi))
        bodies.extend(code)
    symbols = {}
    for va in (PAIR, INSERT, STATE):
        n = LENGTHS[va]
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
            assert symbols.setdefault(key, addr) == addr
            assert a == -4 or (addr == TABLE and a+4 in BASES)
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
                if addr == TABLE:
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
                elif addr == 0x24a7c50:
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
                    # Three library panic locations have different source line numbers.
                    src, dst = {0x64229e8: (597, 570), 0x64378e0: (347, 344),
                                0x64378b0: (530, 527)}.get(addr, (line, line))
                    assert line == src and read(addr, 24) == struct.pack('<QQII', 0, length, dst, col)
                    field.update(line=line, target_line=dst, column=col)
            fields.append(field)
            struct.pack_into('<i', linked, o, addr+a-va-o)
        stats = pretty.compare(code, raw, fields)
        assert linked == raw and stats['relocation_qualified']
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
    common['references'](blob, tools, fs)
    bodies, rows, helpers = compare('a', tools, fs)
    assert (bodies, rows, helpers) == compare('b', tools, fs)
    for r in rows:
        print(hex(r['start']), hex(r['end']), r['result']['raw_equal_bytes'], len(r['relocations']),
              'FDE', hex(r['frame']['fde']), 'LSDA', hex(r['unwind']['lsda_va']), len(r['unwind']['lsda'])//2)


    read, got, dyn, dynname = tools
    with (ROOT/target.BINARY).open('rb') as stream:
        tls, = [seg for seg in ELFFile(stream).iter_segments() if seg['p_type'] == 'PT_TLS']
        assert (tls['p_memsz'], tls['p_align']) == (0x1180, 16)
        assert -tls['p_memsz'] <= TLS < 0
    excluded = 0x2b537f0
    parents = {VISITOR: [0x1a4fdc0], JSON: [0x1e36670], PAIR: [JSON], STATE: [PAIR],
               DROP: [VISITOR, excluded, JSON], INSERT: [VISITOR, excluded, JSON]}
    assert (0x1a50308, excluded) in calls(img, fs, 0x1a4fdc0)
    defs, names = objects('a')
    control, previous = objects('only')
    for va, size in [(VISITOR, 1389), (JSON, 893)]:
        assert len(span(*control[previous[va]])) == size != LENGTHS[va]
    u, s = defs[names[excluded]]
    other = span(u, s)
    assert len(other) == 1469 == fs.range_of(excluded)['end']-excluded
    mask = {i for p, k, _, _ in refs(u, s[2]) for i in range(p-(3 if k == 22 else 0), p+4)}
    negative = read(excluded, len(other))
    diffs = [i for i, (a, b) in enumerate(zip(other, negative)) if a != b and i not in mask]
    assert len(diffs) == 281
    print('without lookups 1389 893, byte sequence', hex(excluded), len(other), 'outside-field differences', len(diffs))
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
        assert va in hits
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
    bad = [TABLE+x for x in BASES+[356]] + list(LITERALS) + [0x450150, 0x24a7c50, 0x456830, 0x5f3f54]
    bad += [r['unwind']['lsda_va'] for r in rows] + [r['frame']['fde']+21 for r in rows]
    moved = [*LOCATIONS, *SLOTS, 0x644a810, 0x64459b0, 0x6445938, 0x64df720, 0x64df508, 0x6425aa8, 0x6420c50]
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
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha(model), records=rows, helpers=helpers,
               excluded=dict(start=excluded, source_hex=other.hex(), target_hex=negative.hex(), differences=diffs))
    for filename, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()
