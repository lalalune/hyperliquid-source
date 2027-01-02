"""RE-001. Compare four L1Map visitors and their stream and nested-map readers."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

RESUME = 0x63f0a50

# Key, value, wire, visitor method, caller, call site, stride and growth.
CASES = {
    0x373c250: ('ReferenceOracleKey', 'MedianStreamTracker', 'serde_json', 'visit_map',
                0x3c8b300, 0x3c8b532, 72, 0x43bc2f0),
    0x3753620: ('User', 'LatestValue', 'rmp_serde', 'visit_map',
                0x335f1b0, 0x335f2e5, 56, 0x43bbe90),
    0x3767ac0: ('ReferenceOracleKey', 'MedianStreamTracker', 'serde_json', 'visit_seq',
                0x3c8b300, 0x3c8b3f1, 72, 0x43bc2f0),
    0x37727e0: ('ReferenceOracleKey', 'MedianStreamTracker', 'rmp_serde', 'visit_seq',
                0x31e31c0, 0x31e33a3, 72, 0x43bc2f0),
}
TEXT = {0x45a0ec: 'User', 0x79dce8: 'duplicate key'}
EXPECTED = {
    0x3767ac0: [
        0x3f77440, 0x43bc2f0, 0x3da7270, 0x635de30, 0x3cb81c0, 0x79dce8, 0x46f3240,
        0x635de30, 0x63f0a50, 0x36d76f0, 0x1680cab, 0x36d8f30, 0x63f0a50, 0x1680cab,
    ],
    0x373c250: [
        0x3f479f0, 0x37bdc20, 0x3f4c380, 0x43bc2f0, 0x3da7270, 0x635de30, 0x3cb81c0,
        0x79dce8, 0x46f3240, 0x635de30, 0x63f0a50, 0x36d76f0, 0x1680cab, 0x36d8f30,
        0x63f0a50, 0x1680cab,
    ],
    0x3753620: [
        0x6355830, 0x45a0ec, 0x2f660a0, 0x33bf120, 0x43bbe90, 0x3cbfe80, 0x3da79d0,
        0x635de30, 0x79dce8, 0x30466c0, 0x141e264, 0x635de30, 0x63f0a50, 0x36d36a0,
        0x1680cab, 0x36d4b90, 0x63f0a50, 0x1680cab,
    ],
    0x37727e0: [
        0x6355830, 0x141e264, 0x3257a80, 0x43bc2f0, 0x3cb81c0, 0x3da7270, 0x635de30,
        0x79dce8, 0x30466c0, 0x635de30, 0x63f0a50, 0x36d76f0, 0x1680cab, 0x36d8f30,
        0x63f0a50, 0x1680cab,
    ],
}


def select(symbol):
    if '4Rows' in symbol and ('visit_map' in symbol or 'visit_seq' in symbol):
        name, = census.demangle([symbol])
        for a, (key, model, wire, method, *_) in CASES.items():
            if name.startswith('<row_reads::Rows<') and all(
                token in name for token in (key, model, wire + '::', method)
            ) and 'SeqDeserializer' not in name:
                return a
    return None


def check_constant(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest in TEXT:
        expected = TEXT[dest].encode()
        if not (obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))):
            raise AssertionError()
        return TEXT[dest]
    raise AssertionError(hex(dest))


def resolve(t, a, body, rel):
    bindings = []
    for r, expected in zip(rel, EXPECTED[a], strict=True):
        if not (r['type'] in (2, 4, 9) and r['addend'] == -4):
            raise AssertionError()
        pos = r['offset']
        dest = a + pos + 4 + struct.unpack_from('<i', body, pos)[0]
        value = t.rel.get(dest) if r['type'] == 9 else dest
        if not (value == expected):
            raise AssertionError((hex(a), hex(pos), hex(dest), value))
        if r['type'] != 2 and value != RESUME:
            if not (value in t.fde):
                raise AssertionError()
        bindings.append([hex(dest), hex(value)])
    return bindings


def nested(t, target, functions, name):
    # The decoder body alone is ambiguous. Follow both of its visitor calls.
    decoder, = functions[name]
    if not ('LatestValue<f64>' in census.demangle([name])[0]):
        raise AssertionError()
    results = {}
    for pos, va, method in [(0x136, 0x3753290, 'visit_map'), (0x1e4, 0x3767d40, 'visit_seq')]:
        sym, = [sym.name for off, kind, sym, add in decoder[2]
                if off == pos and kind == 4 and add == -4]
        child, = functions[sym]
        label, = census.demangle([sym])
        if not (all(word in label for word in ['CValidator', 'LatestValue<f64>', method])):
            raise AssertionError()
        actual, compiled = target.body(va), child[1]
        fields = census.rows_for(child)
        match = census.byte_progress.compare(compiled, actual, fields)
        if not (match['relocation_qualified']):
            raise AssertionError()
        print('nested', hex(va), method, len(actual), match['raw_equal_bytes'], len(fields))
        results[hex(va)] = dict(symbol=label, target_sha256=digest(actual),
                                compiled_sha256=digest(compiled), raw=match['raw_equal_bytes'],
                                fields=len(fields), length=len(actual))
    # A different eight-byte value yields the same decoder but different visitors.
    alt, = [f for group in functions.values() for f in group
            if len(f[1]) == len(decoder[1]) and 'LatestValue' in f[0] and '2Px' in f[0]
            and 'any_inner' in f[0]]
    if not (census.byte_progress.compare(alt[1], target.body(0x33bf120),
                                        census.rows_for(alt))['relocation_qualified']):
        raise AssertionError()
    for pos, va in [(0x136, 0x3753290), (0x1e4, 0x3767d40)]:
        sym, = [sym.name for off, _, sym, _ in alt[2] if off == pos]
        child, = functions[sym]
        if not (len(child[1]) != len(target.body(va))):
            raise AssertionError()
        print('Px decoder qualifies but child differs', hex(va), len(child[1]), len(target.body(va)))
    return results


def compare(t, target, frames, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    defs, rows, functions = {}, {}, {}
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            symbol = fn[0]
            functions.setdefault(symbol, []).append(fn)
            a = select(symbol)
            if a:
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    if not (rows.keys() == CASES.keys()):
        raise AssertionError()
    pool, windows = bytearray(), []
    for a, (key, model, wire, method, caller, site, *_) in CASES.items():
        obj, fn = rows[a]
        body, code = fn[1], target.body(a)
        if not (len(body) == len(code)):
            raise AssertionError()
        rel = census.rows_for(fn)
        bindings = resolve(t, a, code, rel)
        result = census.byte_progress.compare(body, code, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
        _, bad, data = census.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in data):
            raise AssertionError()
        constants, helpers, names = {}, {}, []
        for (_, kind, sym, _), want, r in zip(fn[2], EXPECTED[a], rel, strict=True):
            r.pop('symbol')
            if kind == 2:
                constants[hex(want)] = check_constant(t, defs, obj, sym, want)
                names.append('data')
                continue
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(name)
            if name in functions:
                helper = functions[name][0]
                candidate = helper[1]
                actual = target.body(want)
                info = dict(compiled=len(candidate), target=len(actual),
                            compiled_sha256=digest(candidate), target_sha256=digest(actual))
                if len(candidate) == len(actual):
                    metrics = census.byte_progress.compare(candidate, actual, census.rows_for(helper))
                    info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
                if want in (0x33bf120, 0x3257a80, 0x37bdc20, 0x3f4c380):
                    if not (info['qualified']):
                        raise AssertionError()
                if want == 0x33bf120:
                    info['children'] = nested(t, target, functions, name)
                helpers[hex(want)] = info
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        row, vector = [(i, name) for i, name in enumerate(names) if 'drop_in_place' in name]
        if not ('::<(' in row[1] and 'Vec<' in vector[1]):
            raise AssertionError()
        if not (all(key in n and model in n for _, n in (row, vector))):
            raise AssertionError()
        if not (EXPECTED[a][row[0]] != EXPECTED[a][vector[0]]):
            raise AssertionError()
        print('row/vector', *(hex(EXPECTED[a][i]) for i, _ in (row, vector)))
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='L1Map stream rows (model) ' + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants)
        for dest, info in helpers.items():
            print('helper', dest, info['compiled'], info['target'], info.get('qualified'), info.get('raw'))
        # A valid but incorrect function entry is a stronger substitution than a bit flip.
        wrong = bytearray(code)
        pos = rel[row[0]]['offset']
        struct.pack_into('<i', wrong, pos, EXPECTED[a][vector[0]] - a - pos - 4)
        if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            resolve(t, a, wrong, rel)
        except AssertionError:
            print('rejected vector destructor for pending row', hex(a+pos))
        else:
            raise AssertionError('accepted incorrect cleanup')
        for r in rel:
            changed = bytearray(code)
            changed[r['offset']] ^= 1
            if not (census.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, changed, rel)
            except AssertionError:
                continue
            raise AssertionError('accepted altered operand')
        if not (not census.byte_progress.compare(body, t.read(a+1, len(body)), rel)['relocation_qualified']):
            raise AssertionError()
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for a, (_, _, wire, _, caller, site, stride, grow) in CASES.items():
        if not ((site, 5, 'call', hex(a)) in ins(caller)):
            raise AssertionError()
        if not (any(m == 'mov' and op == 'r9d, ' + hex(stride) for _, _, m, op in ins(grow))):
            raise AssertionError()
        print(hex(site), 'calls', hex(a), 'stride', stride)
        if wire == 'rmp_serde':
            if not (any(m == 'cmp' and op.endswith(', ' + hex((1 << 20) // stride))
                       for _, _, m, op in ins(a))):
                raise AssertionError()
            branch, skip = (0x29, 0x218) if stride == 56 else (0x32, 0x5b)
            if not ((a+branch, 2 if stride == 72 else 6, 'je', hex(a+skip)) in ins(a)):
                raise AssertionError()
            print('row cap', (1 << 20) // stride, 'zero hint jumps to', hex(a+skip))
        else:
            if not (any(m == 'mov' and op.endswith(', dl') and '[rsp' in op
                       for _, _, m, op in ins(a)[:16])):
                raise AssertionError()
    for parent, site, child in [
        (0x3753620, 0x375373e, 0x33bf120), (0x33bf120, 0x33bf255, 0x3753290),
        (0x33bf120, 0x33bf303, 0x3767d40), (0x37727e0, 0x3772902, 0x3257a80),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError()
        print(hex(site), 'calls', hex(child))
    site = 0x3753290 + 0x126
    if not (any(p == site and m == 'lea' and 'rip' in op for p, _, m, op in ins(0x3753290))):
        raise AssertionError()
    addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
    if not (t.read(addr, 10) == b'CValidator'):
        raise AssertionError()
    print(hex(site), hex(addr), 'CValidator')
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


def control(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    visitors = [f for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')
                for f in census.Obj(p).funcs if select(f[0])]
    for a in CASES:
        fn, = [f for f in visitors if select(f[0]) == a]
        body, code = fn[1], target.body(a)
        print('half cap, single JSON caller', hex(a), digest(body), len(body), len(code))
        if len(body) == len(code):
            r = census.byte_progress.compare(body, code, census.rows_for(fn))
            if not (not r['relocation_qualified']):
                raise AssertionError()
            expected = [27, 28, 32, 33] if a == 0x3753620 else [29, 30, 34, 35]
            if not (r['non_relocation_difference_offsets'] == expected):
                raise AssertionError()
            print('raw', r['raw_equal_bytes'], 'first offsets', r['non_relocation_difference_offsets'][:8])
        else:
            if not (len(body) == {0x373c250: 662, 0x3767ac0: 624}[a]):
                raise AssertionError()



if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--control', type=Path, required=True)
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    control(target, args.control)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in CASES:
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
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls')
