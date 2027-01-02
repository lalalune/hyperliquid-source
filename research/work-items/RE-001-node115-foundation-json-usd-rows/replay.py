"""RE-001 node #115. Distinguish two JSON visitors through their key and drop paths."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

USER, DEST = 0x372f860, 0x3735bf0
CALLERS = {USER: (0x3c7e270, 0x3c7e4a2), DEST: (0x3ca9720, 0x3ca9952)}
FREE, RESUME, PANIC, DUP = 0x635de30, 0x63f0a50, 0x1680cab, 0x79dce8
ROW, VALUE, VECTOR = 0x3d89580, 0x36d2630, 0x36d6720
KEY, SEED, GROW = 0x3f48460, 0x3f49b80, 0x43bbdb0
MAKE, MEMCPY = 0x5c53f00, 0x64df508
SITES = {
    USER: [KEY, SEED, GROW, 0x3cb3740, ROW, FREE, DUP, 0x46f3240, VALUE,
           PANIC, ROW, FREE, RESUME, PANIC, VECTOR, RESUME, PANIC],
    KEY: [0x3f479f0, 0x5c56b60, 0x6488d40, 0x5c54bd0, 0x648c940, 0x1681da0],
    SEED: [0x3ef1a90, 0x4041a60, 0x647dd08, 0x1681da0],
    ROW: [FREE, 0x3911120, FREE, 0x39094e0, 0x3d82690, RESUME, PANIC],
    VALUE: [FREE, 0x3911120, FREE, 0x39094e0, 0x36ce010, RESUME, PANIC],
    VECTOR: [ROW, FREE, ROW, FREE, RESUME, PANIC],
    0x3d82690: [FREE, 0x39094e0],
    0x36ce010: [FREE, 0x39094e0],
    0x3f479f0: [0x3ef1a90, 0x647dd08, 0x1681da0],
    0x46f3240: [0x141e264, 0x6355830, MEMCPY, MAKE, 0x141e264],
    0x5c54bd0: [0x5c55110, 0x5c57950, 0x44f07a, 0x5c54e00],
    0x5c54e00: [0x141e3a0, 0x6355830, MEMCPY, MAKE, 0x141e264],
    MAKE: [0x945f99, 0x167ff90, 0x64c22d8, 0x64c2140, 0x64c2170, 0x64c2230,
           0x1681da0, 0x64c2188, 0x635a7a0, 0x141e264, FREE, 0x6355830,
           0x64c2218, 0x64c21d0, 0x64c21e8, 0x945f64, 0x64c2200,
           0x1680e60, 0x141e251, 0x16806c0, 0x64c2290, 0x64c22a8, 0x1680cbf, 0x64c21b8,
           0x64c2158, 0x64c22c0, 0x64c21a0, FREE, RESUME, 0x5c548e0, RESUME, PANIC],
}


# DestinationAndUsd has its own seed, builder and destruction paths.
# Both cleanup sites now take a value pointer. They reach two placements
# of the same compiled drop, with distinct nested map targets on unwind.
SIGNED = {
    DEST: [0x3f47b60, 0x3f49340, GROW, 0x3cb9610, 0x3d88200, FREE, DUP,
           0x46f3240, 0x36d3780, PANIC, 0x3d88200, FREE, RESUME, PANIC,
           0x36d7b60, RESUME, PANIC],
    0x3f47b60: [0x3f479f0, 0x5c56b60, 0x6488c00, 0x5c54bd0, 0x648c940, 0x1681da0],
    0x3f49340: [0x3ef1a90, 0x4035850, 0x647dd08, 0x1681da0],
    0x3d88200: [FREE, 0x3909890, FREE, 0x39114d0, 0x3d84070, RESUME, PANIC],
    0x36d3780: [FREE, 0x3909890, FREE, 0x39114d0, 0x36cf740, RESUME, PANIC],
    0x36d7b60: [0x3d88200, FREE, 0x3d88200, FREE, RESUME, PANIC],
    0x3d84070: [FREE, 0x39114d0],
    0x36cf740: [FREE, 0x39114d0],
    **{a: SITES[a] for a in (0x3f479f0, 0x46f3240, 0x5c54bd0, 0x5c54e00, MAKE)},
}


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for visitor, key, table, fmt, text, name, seed, reader, drop in [
        (USER, KEY, 0x6488d40, 0x44dc2d0, 0x7d0903, b'struct UserAndUsd',
         SEED, 0x4041a60, ROW),
        (DEST, 0x3f47b60, 0x6488c00, 0x44dc2b0, 0x7d0c8e, b'struct DestinationAndUsd',
         0x3f49340, 0x4035850, 0x3d88200),
    ]:
        caller, site = CALLERS[visitor]
        for a, pos, dest in [(caller, site, visitor), (visitor, visitor+0xd1, key),
                             (visitor, visitor+0xf5, seed), (seed, seed+0x97, reader),
                             (visitor, visitor+0x1ed, drop), (visitor, visitor+0x27c, drop)]:
            if not ((pos, 5, 'call', hex(dest)) in ins(a)):
                raise AssertionError()
        if not (t.rel[table+24] == fmt):
            raise AssertionError()
        for lea, opcode, where in [(key+0x9d, b'\x48\x8d\x15', table),
                                   (fmt+11, b'\x48\x8d\x35', text),
                                   (reader+0x5a4, b'\x48\x8d\x05', 0x7c4cc6),
                                   (reader+0x9d1, b'\x48\x8d\x05', 0x7c4cc9)]:
            if not (t.read(lea, 3) == opcode):
                raise AssertionError()
            if not (lea+7+struct.unpack('<i', t.read(lea+3, 4))[0] == where):
                raise AssertionError()
        if not (t.read(0x7c4cc6, 6) == b'vkshvs'):
            raise AssertionError()
        if not (t.read(fmt+18, 5) == b'\xba' + struct.pack('<I', len(name))):
            raise AssertionError()
        if not (t.read(text, len(name)) == name):
            raise AssertionError()
        print(hex(caller), hex(site), hex(visitor), hex(table), hex(fmt), name.decode())
    if not ((DEST+0x1d3, 4, 'add', 'rdi, 0x20') in ins(DEST)):
        raise AssertionError()
    if not ((ROW+12, 4, 'mov', 'rsi, qword ptr [rdi + 0x20]') in ins(ROW)):
        raise AssertionError()
    if not ((VALUE+12, 3, 'mov', 'rsi, qword ptr [rdi]') in ins(VALUE)):
        raise AssertionError()
    grow = [(m, op) for _, _, m, op in ins(GROW)]
    if not (('mov', 'r9d, 0x60') in grow and ('mov', 'r8d, 8') in grow):
        raise AssertionError()
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


def resolve(t, code, address, rel, expected):
    result = []
    for r, want in zip(rel, expected, strict=True):
        if not (r['type'] in (2, 4, 9) and r['addend'] == -4):
            raise AssertionError()
        x = r['offset']
        dest = address + x + 4 + struct.unpack_from('<i', code, x)[0]
        if want == MEMCPY:
            if not (r['type'] == 9 and dest == MEMCPY):
                raise AssertionError()
            result.append([hex(dest), 'memcpy'])
            continue
        value = t.rel.get(dest) if r['type'] == 9 else dest
        if not (value == want):
            raise AssertionError((hex(address), hex(x), hex(dest), value))
        if r['type'] != 2 and want != RESUME:
            if not (value in t.fde):
                raise AssertionError()
        result.append([hex(dest), hex(value)])
    return result


def reference(obj, sym):
    return sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')


def key_table(t, functions, definitions, key_fn, table, text, label):
    # Trace the key seed's PC32 field into another unit, then the absolute
    # pointer in the vtable and the formatter's own PC32 string field.
    (_, _, ref, add), = [r for r in key_fn[2] if r[:2] == (0xa0, 2)]
    obj, sym = definitions[ref.name]
    i, x, size = obj.referent(sym, add+4)
    if not (size == 32 and obj.bytes(i)[x:x+32] == t.read(table, 32)):
        raise AssertionError()
    kind, method, add = obj.relocs[i][x+24]
    if not ((kind, add) == (1, 0)):
        raise AssertionError()
    (owner, fn), = functions[method.name]
    addr = t.rel[table+24]
    expected = ('struct ' + label).encode()
    if not (label in fn[0] and 'Expected>::fmt' in census.demangle([fn[0]])[0]):
        raise AssertionError()
    if not (len(fn[1]) == t.fde[addr]-addr == 25):
        raise AssertionError()
    fields = census.rows_for(fn)
    code = t.read(addr, 25)
    stats = census.byte_progress.compare(fn[1], code, fields)
    if not (stats['relocation_qualified']):
        raise AssertionError()
    resolve(t, code, addr, fields, [text])
    (pos, kind, literal, add), = fn[2]
    if not ((pos, kind, add) == (14, 2, -4)):
        raise AssertionError()
    if owner.referent(literal, 0) is None:
        owner, literal = definitions[literal.name]
    i, x, size = owner.referent(literal, 0)
    if not (owner.bytes(i)[x:x+size] == expected == t.read(text, size)):
        raise AssertionError()
    print(label, 'formatter', hex(addr), stats['raw_equal_bytes'], 'of 25 raw')
    return dict(table=hex(table), formatter=hex(addr), literal=hex(text),
                compiled=digest(fn[1]), captured=digest(code), **stats)


def error_data(t, obj, fn, start):
    """Compare the error text and follow both kinds of Location path relocation."""
    locations = []
    literals = {
        0x945f99: b' at line ',
        0x945f64: b'assertion failed: self.is_char_boundary(new_len)',
        0x44f07a: b'\x0einvalid type: \xc0\x0b, expected \xc0\0',
    }
    for (_, kind, sym, add), dest in zip(fn[2], SITES[start], strict=True):
        if kind != 2 or dest == 0x5c57950:
            continue
        i, off, size = obj.referent(sym, add + 4)
        data = obj.bytes(i)[off:]
        if dest in literals:
            text = literals[dest]
            if not (data[:size or len(data)] == text == t.read(dest, len(text))):
                raise AssertionError()
            print('literal', hex(dest), text.hex())
            continue
        if not (len(data) == 24 and off == 0):
            raise AssertionError()
        (slot, (rel, path, disp)), = obj.relocs[i].items()
        if not (slot == 0 and rel == 1):
            raise AssertionError()
        j, pos, _ = obj.referent(path, disp)
        n, line, col = struct.unpack_from('<QII', data, 8)
        m, row, column = struct.unpack('<QII', t.read(dest + 8, 16))
        if not ((line, col) == (row, column)):
            raise AssertionError()
        source = obj.bytes(j)[pos:pos+n]
        captured = t.read(t.rel[dest], m)
        if not (len(source) == n):
            raise AssertionError()
        if captured.endswith(b'/serde_json/src/error.rs'):
            if not (source.endswith(b'/serde_json-1.0.154/src/error.rs') and m == 61):
                raise AssertionError()
            if not (source != captured):
                raise AssertionError()
        else:
            if not (captured.endswith(b'/core/src/str/pattern.rs') and captured == source):
                raise AssertionError()
        locations.append(dict(address=hex(dest), target_path=hex(t.rel[dest]),
                              line=row, column=column, same_path=source == captured))
    if start == MAKE:
        if not (len(locations) == 15 and sum(x['same_path'] for x in locations) == 5):
            raise AssertionError()
        print('make_error locations: 15/15 line and column, 5/15 path')
    return locations


def compare(t, target, directory, start):
    sites = SITES if start == USER else SIGNED
    control = DEST if start == USER else USER
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    functions, visitors, definitions = {}, {}, {}
    for path in sorted(deps.glob('niche_rows-*.rcgu.o')):
        if '.niche_rows.' not in path.name and '.serde_json-' not in path.name:
            continue
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                definitions[sym.name] = obj, sym
        for fn in obj.funcs:
            name = fn[0]
            functions.setdefault(name, []).append((obj, fn))
            if 'MapVisitor' in name and 'visit_map' in name and 'AndUsd' in name:
                a = USER if 'UserAndUsd' in name else DEST
                if not (a not in visitors):
                    raise AssertionError()
                visitors[a] = obj, fn

    # Follow the actual symbol including ThinLTO suffixes. Other units may
    # contain different local copies of drop glue with the same Rust name.
    obj, root = visitors[start]
    bodies = {start: (obj, root)}
    if not (target.imports[MEMCPY] == 'memcpy'):
        raise AssertionError()
    pending = [start]
    while pending:
        site = pending.pop()
        owner, parent = bodies[site]
        for (_, _, sym, _), dest in zip(parent[2], sites[site], strict=True):
            name = reference(owner, sym)
            if dest == MEMCPY:
                if not (name == 'memcpy'):
                    raise AssertionError()
            if dest not in sites:
                continue
            options = functions[name]
            item, = [entry for entry in options if entry[0] is owner] or options
            if dest not in bodies:
                pending.append(dest)
                bodies[dest] = item
            else:
                if not (bodies[dest] == item):
                    raise AssertionError()
    if not (bodies.keys() == sites.keys()):
        raise AssertionError()
    key_tables = {}
    for visitor, table, text, label in [
        (USER, 0x6488d40, 0x7d0903, 'UserAndUsd'),
        (DEST, 0x6488c00, 0x7d0c8e, 'DestinationAndUsd'),
    ]:
        obj, fn = visitors[visitor]
        (off, _, key, _), = fn[2][:1]
        if not (off == 0xd2):
            raise AssertionError()
        (_, key_fn), = functions[reference(obj, key)]
        key_tables[label] = key_table(t, functions, definitions, key_fn, table, text, label)
    windows, helpers = [], []
    for a, expected in sites.items():
        obj, fn = bodies[a]
        body, code = fn[1], target.body(a)
        if not (len(body) == len(code)):
            raise AssertionError()
        rel = census.rows_for(fn)
        for r in rel:
            r.pop('symbol')
        bindings = resolve(t, code, a, rel, expected)
        result = census.byte_progress.compare(body, code, rel)
        if not (result['relocation_qualified']):
            raise AssertionError((hex(a), result['non_relocation_difference_offsets'][:8]))
        names = census.demangle([reference(obj, s) for _, _, s, _ in fn[2]])
        names = ['anon.' if n.startswith('anon.') else n for n in names]
        symbol, = census.demangle([fn[0]])
        row = dict(start=a, end=t.fde[a], symbol=symbol, relocations=rel,
                   names=names, bindings=bindings, body_sha256=digest(body),
                   target_body_sha256=digest(code), **result)
        print(hex(a), hex(t.fde[a]), len(code), result['raw_equal_bytes'],
              result['equal_non_relocation_bytes'], len(rel))
        if a in (MAKE, 0x5c54bd0):
            row['locations'] = error_data(t, obj, fn, a)
        f = target.fdes[a]
        if f['lsda']:
            row.update(exception_table=unwind(t, f, obj, fn),
                       **{k: f[k] for k in ('cie', 'fde', 'lsda')})
            print('  LSDA', hex(f['lsda']), len(row['exception_table']) // 2)
        if a == start:
            _, bad, data = census.operand_check(t, obj, fn, a)
            if not (not bad and data == [b'duplicate key']):
                raise AssertionError()
            key, value = ('UserAndUsd', 'Hashes') if start == USER else ('DestinationAndUsd', 'Signed')
            if not (key in names[2] and value in names[3]):
                raise AssertionError()
            if not (bindings[2][0] == ('0x64e6608' if start == USER else '0x64e68b8')):
                raise AssertionError()
            caller, site = CALLERS[a]
            row.update(component='foundation', dependency=None, offset=0,
                       caller=hex(caller), site=hex(site))
            row['symbol'] = 'JSON rows [layout representatives] ' + symbol
            windows.append(row)
        else:
            helpers.append(row)
        for r in rel:
            changed = bytearray(code)
            changed[r['offset']] ^= 1
            if not (census.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, changed, a, rel, expected)
            except AssertionError:
                continue
            raise ValueError('accepted changed binding')
        changed = bytearray(code)
        changed[0] ^= 1
        for other in [t.read(a+1, len(code)), changed]:
            if not (not census.byte_progress.compare(body, other, rel)['relocation_qualified']):
                raise AssertionError()
        if a == start:
            if not (not census.byte_progress.compare(body, target.body(control), rel)['relocation_qualified']):
                raise AssertionError()

    for h in helpers:
        for i, dest in enumerate(sites[start]):
            if dest == h['start']:
                if not (windows[0]['names'][i] == h['symbol']):
                    raise AssertionError()
    if start == USER:
        for a, b in [(ROW, VALUE), (VALUE, ROW)]:
            fn = bodies[a][1]
            swapped = census.byte_progress.compare(fn[1], target.body(b), census.rows_for(fn))
            if not (not swapped['relocation_qualified']):
                raise AssertionError()
            print('rejected cleanup swap', hex(a), hex(b), len(swapped['non_relocation_difference_offsets']))
    else:
        a, b = 0x3d88200, 0x36d3780
        if not (bodies[a] == bodies[b]):
            raise AssertionError()
        rel = census.rows_for(bodies[a][1])
        if not (census.byte_progress.compare(target.body(a), target.body(b), rel)['relocation_qualified']):
            raise AssertionError()
        try:
            resolve(t, target.body(b), b, rel, sites[a])
        except AssertionError:
            print('rejected signed drop swap by unwind destination')
        else:
            raise ValueError('accepted different nested drop')
    fn = visitors[control][1]
    fields = census.rows_for(fn)
    for r in fields:
        r.pop('symbol')
    other = target.body(control)
    negative = census.byte_progress.compare(fn[1], other, fields)
    if not (len(fn[1]) == len(other) and negative['non_relocation_difference_offsets'][0] == 0x1d3):
        raise AssertionError()
    print(hex(control), 'wrong specialization', len(other), negative['non_relocation_difference_offsets'],
          fn[1][0x1d3:0x1e0].hex(), other[0x1d3:0x1e0].hex())
    if not (len(helpers) == 12 and len(windows) == 1):
        raise AssertionError()
    diagnostic = dict(start=control, compiled=digest(fn[1]), captured=digest(other),
                      relocations=fields, **negative)
    return root[1], windows[0], helpers, key_tables, diagnostic


def capture(t, target, base, signed):
    user, u, uh, tables, d_control = compare(t, target, base, USER)
    dest, d, dh, other_tables, u_control = compare(t, target, signed, DEST)
    if not (user != dest and len(user) == len(dest) == 715):
        raise AssertionError()
    if not (tables == other_tables):
        raise AssertionError()
    d['offset'] = len(user)
    helpers = {h['start']: h for h in uh}
    for h in dh:
        if not (helpers.setdefault(h['start'], h) == h):
            raise AssertionError()
    if not (len(helpers) == 19):
        raise AssertionError()
    doc = dict(target_sha256=census.SHA, windows_total=2, bytes_total=len(user+dest),
               raw_equal_bytes=u['raw_equal_bytes']+d['raw_equal_bytes'], windows=[u, d],
               unregistered_helpers=list(helpers.values()), key_tables=tables,
               controls=[d_control, u_control])
    return user+dest, json.dumps(doc, indent=2).encode() + b'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--signed', nargs=2, type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (len({p.resolve() for p in args.dirs + args.signed}) == 4):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in (SITES.keys() | SIGNED.keys()) and f['lsda']:
            if not (cies[f['cie']]['personality_slot'] == 0x64efa28):
                raise AssertionError()
    first, second = [capture(t, target, d, s) for d, s in zip(args.dirs, args.signed)]
    if not (first == second):
        raise AssertionError()
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds per specialization, fields, xrefs, growth, CFI, LSDA, opcode and binding controls')
