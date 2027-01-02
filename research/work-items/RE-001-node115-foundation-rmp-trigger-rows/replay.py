"""RE-001 #3906. Keep the two markets' trigger readers separate."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

# Visitor -> market, row type, map decoder, value reader, builder, vector cleanup.
ROWS = {
    0x3738b00: ('SpotMarket', 'UntriggeredOrder', 0x32bdee0, 0x2f3aaa0, 0x3cb4c30, 0x36d1500),
    0x3741560: ('SpotMarket', 'TriggerOrder', 0x313d8b0, 0x30480b0, 0x3cc3fa0, 0x36d1400),
    0x374a4c0: ('PerpMarket', 'UntriggeredOrder', 0x3336880, 0x2f3b480, 0x3cb5050, 0x36d14a0),
    0x374dbf0: ('PerpMarket', 'TriggerOrder', 0x324eeb0, 0x32e8ad0, 0x3cb3360, 0x36d1400),
}
PATHS = [
    [(0x2fd7260, 0x2fd864f), (0x2f72ba0, 0x2f72e28), (0x38aa820, 0x38aa8e6),
     (0x325b610, 0x325bcb3), (0x30d5440, 0x30d5575), (0x372a070, 0x372a204)],
    [(0x3072f70, 0x3073247), (0x2f4f410, 0x2f4f698), (0x38a45d0, 0x38a4696),
     (0x31f1170, 0x31f1813), (0x30d5c60, 0x30d5d95), (0x3734590, 0x3734724)],
]
COPY, FREE, RESUME = 0x64df508, 0x635de30, 0x63f0a50


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for a, (market, kind, caller, *_) in ROWS.items():
        perp = market == 'PerpMarket'
        state = 0x3157750 if perp else 0x31a8300
        stride = 208 if kind == 'TriggerOrder' else 224
        path = PATHS[perp] + [(state, state + (0x2f9 if stride == 208 else 0x3f8)),
                              (caller, caller+0x135), (a, None)]
        for (base, site), (dest, _) in zip(path, path[1:]):
            if not ((site, 5, 'call', hex(dest)) in ins(base)):
                raise AssertionError()
        print(hex(a), market, kind, 'calls via', [hex(site) for _, site in path[:-1]])
        grow = 0x43bc670 if stride == 208 else 0x43bc130
        if not ((grow+0x2c, 6, 'mov', 'r9d, '+hex(stride)) in ins(grow)):
            raise AssertionError()
        if not ((a+0x1a, 7, 'cmp', 'r15d, '+hex(1048576 // stride)) in ins(a)):
            raise AssertionError()
    for base, site, text in [(0x2fd7260, 0x2fda9c7, b'spot_books'),
                             (0x3072f70, 0x3073b3e, b'struct PerpDex with 4 elements'),
                             (0x2fd7260, 0x2fd8638, b'Books'), (0x3072f70, 0x3073240, b'Books'),
                             (0x30480b0, 0x3048726, b'struct TriggerOrder with 2 elements'),
                             (0x32e8ad0, 0x32e9146, b'struct TriggerOrder with 2 elements')]:
        if not (any(p == site and n == 7 and m == 'lea' and 'rip' in op for p, n, m, op in ins(base))):
            raise AssertionError()
        dest = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        value = t.rel.get(dest, dest)
        if not (t.read(value, len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(value), text.decode())
    for offset, op in [(0x13ca, 'cmp'), (0x1427, 'movaps'), (0x3759, 'cmp')]:
        if not (any(p == 0x2fd7260+offset and m == op and '[rsp + 0x220]' in args
                   for p, _, m, args in ins(0x2fd7260))):
            raise AssertionError()
    if not (target.imports[COPY] == 'memcpy' and target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


def destinations(a):
    _, kind, _, value, builder, drop = ROWS[a]
    union = kind == 'UntriggeredOrder'
    return [0x6355830, COPY, 0x7a1549, 0x2f4f140,
            *([0x4530a0, 0x646e2d0] if union else []), value, COPY,
            0x43bc130 if union else 0x43bc670, builder, FREE, FREE, 0x79dce8,
            0x30466c0, 0x141e264, 0x36e0c20, drop, RESUME,
            *([0x1680cab] if union else [drop, RESUME])]


def resolve(t, va, code, rel, model):
    out = []
    for r, want in zip(rel, destinations(model), strict=True):
        x = r['offset']
        if not (r['type'] in (2, 4, 9) and r['addend'] == -4):
            raise AssertionError()
        dest = va + x + 4 + struct.unpack_from('<i', code, x)[0]
        value = t.rel.get(dest) if r['type'] == 9 and dest != COPY else dest
        if not (value == want):
            raise AssertionError((hex(va), hex(x), value, want))
        if not (r['type'] == 2 or want in (COPY, RESUME) or want in t.fde):
            raise AssertionError()
        out.append([hex(dest), hex(value)])
    return out


def extract(directory):
    rows, defs, fn_by_name = {}, {}, {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('row_reads-*.rcgu.o')):
        if '.row_reads.' not in path.name and '.alt_state_decode-' not in path.name:
            continue
        obj = census.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        for fn in obj.funcs:
            symbol = fn[0]
            fn_by_name.setdefault(symbol, fn)
            if '4Rows' not in symbol or 'visit_map' not in symbol or '3Oid' not in symbol:
                continue
            va, = [a for a, (market, kind, *_) in ROWS.items() if market in symbol and kind in symbol]
            if not (va not in rows):
                raise AssertionError()
            rows[va] = obj, fn
    return rows, defs, fn_by_name


def check_data(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    idx, pos, _ = obj.referent(sym, 0)
    if dest != 0x646e2d0:
        text = {0x7a1549: b'Oid', 0x4530a0: b'UntriggeredOrder', 0x79dce8: b'duplicate key'}[dest]
        if not (obj.bytes(idx)[pos:pos+len(text)] == t.read(dest, len(text)) == text):
            raise AssertionError()
        return text.decode()
    for off, text in [(0, b's'), (16, b't')]:
        kind, entry, add = obj.relocs[idx][pos+off]
        section, start, _ = obj.referent(entry, add)
        if not (kind == 1 and obj.bytes(section)[start:start+1] == t.read(t.rel[dest+off], 1) == text):
            raise AssertionError()
        if not (obj.bytes(idx)[pos+off+8:pos+off+16] == t.read(dest+off+8, 8) == struct.pack('<Q', 1)):
            raise AssertionError()
    return 's,t'


def compare(t, target, frames, directory):
    rows, defs, functions = extract(directory)
    pool, windows = bytearray(), []
    for a, (market, kind, caller, *_) in ROWS.items():
        obj, fn = rows[a]
        body, code = fn[1], target.body(a)
        if not (len(body) == len(code)):
            raise AssertionError()
        rel = census.rows_for(fn)
        result = census.byte_progress.compare(body, code, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
        bindings = resolve(t, a, code, rel, a)
        if not (not census.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        names, helpers = [], {}
        for r, (_, typ, sym, _), dest in zip(rel, fn[2], destinations(a), strict=True):
            r.pop('symbol')
            if typ == 2:
                names.append(check_data(t, defs, obj, sym, dest))
                continue
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(name)
            if name in functions:
                helper = functions[name]
                actual = target.body(dest)
                info = dict(compiled=len(helper[1]), target=len(actual))
                if len(actual) == len(helper[1]):
                    result2 = census.byte_progress.compare(helper[1], actual, census.rows_for(helper))
                    info.update(qualified=result2['relocation_qualified'], raw=result2['raw_equal_bytes'])
                helpers[hex(dest)] = info
        names = census.demangle(names)
        if not (any(market in n and 'grow_one' in n for n in names)):
            raise AssertionError()
        if not (any(market in n and 'from_unique_rows' in n for n in names)):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a+len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='Optional size layout '+symbol, names=names,
                            caller=hex(caller), site=hex(caller+0x135), bindings=bindings,
                            relocations=rel, body_sha256=digest(body), target_body_sha256=digest(code),
                            helper_checks=helpers, exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'], helpers)
        other, = [b for b, (_, label, *_) in ROWS.items() if b != a and kind == label]
        if not (rows[other][1][1] == body):
            raise AssertionError()
        if not (not census.byte_progress.compare(body, t.read(a+1, len(body)), rel)['relocation_qualified']):
            raise AssertionError()
        negatives = [(other, target.body(other))]
        for r in rel:
            changed = bytearray(code)
            changed[r['offset']] ^= 1
            negatives.append((a, changed))
        for va, modified in negatives:
            if not (census.byte_progress.compare(body, modified, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, va, modified, rel, a)
            except AssertionError:
                continue
            raise AssertionError('undetected twin or operand swap')
    if not (len({w['symbol'] for w in windows}) == 4):
        raise AssertionError()
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs='+', type=Path)
    parser.add_argument('--plain', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.plain:
        directory, = args.dirs
        t = census.Target()
        print('node115', digest(t.raw))
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        rows = extract(directory)[0]
        for a, (_, kind, *_) in ROWS.items():
            fn = rows[a][1]
            code = t.read(a, t.fde[a]-a)
            if not (len(fn[1]) == len(code)):
                raise AssertionError()
            stride = 208 if kind == 'TriggerOrder' else 224
            for body, size in [(code, stride), (fn[1], stride-8)]:
                if not (any(m == 'imul' and op == 'rbx, r14, '+hex(size)
                           for _, _, m, op in md.disasm_lite(body, 0))):
                    raise AssertionError()
            result = census.byte_progress.compare(fn[1], code, census.rows_for(fn))
            if not (not result['relocation_qualified']):
                raise AssertionError()
            print(hex(a), 'plain', stride-8, 'expected', stride, 'differences',
                  result['non_relocation_difference_offsets'][:8])
        sys.exit(0)
    if not (len(args.dirs) == 2):
        raise AssertionError()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in ROWS:
            if not (cies[f['cie']]['personality_slot'] == 0x64efa28):
                raise AssertionError()
    first, second = [compare(t, target, frames, d) for d in args.dirs]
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
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode, twin and binding controls')
