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
        assert obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))
        return TEXT[dest]
    raise AssertionError(hex(dest))


def resolve(t, a, body, rel):
    bindings = []
    for r, expected in zip(rel, EXPECTED[a], strict=True):
        assert r['type'] in (2, 4, 9) and r['addend'] == -4
        pos = r['offset']
        dest = a + pos + 4 + struct.unpack_from('<i', body, pos)[0]
        value = t.rel.get(dest) if r['type'] == 9 else dest
        assert value == expected, (hex(a), hex(pos), hex(dest), value)
        if r['type'] != 2 and value != RESUME:
            assert value in t.fde
        bindings.append([hex(dest), hex(value)])
    return bindings


def nested(t, target, functions, name):
    # The decoder body alone is ambiguous. Follow both of its visitor calls.
    decoder, = functions[name]
    assert 'LatestValue<f64>' in census.demangle([name])[0]
    results = {}
    for pos, va, method in [(0x136, 0x3753290, 'visit_map'), (0x1e4, 0x3767d40, 'visit_seq')]:
        sym, = [sym.name for off, kind, sym, add in decoder[2]
                if off == pos and kind == 4 and add == -4]
        child, = functions[sym]
        label, = census.demangle([sym])
        assert all(word in label for word in ['CValidator', 'LatestValue<f64>', method])
        actual, compiled = target.body(va), child[1]
        fields = census.rows_for(child)
        match = census.byte_progress.compare(compiled, actual, fields)
        assert match['relocation_qualified']
        print('nested', hex(va), method, len(actual), match['raw_equal_bytes'], len(fields), flush=True)
        results[hex(va)] = dict(symbol=label, target_sha256=digest(actual),
                                compiled_sha256=digest(compiled), raw=match['raw_equal_bytes'],
                                fields=len(fields), length=len(actual))
    # A different eight-byte value yields the same decoder but different visitors.
    alt, = [f for group in functions.values() for f in group
            if len(f[1]) == len(decoder[1]) and 'LatestValue' in f[0] and '2Px' in f[0]
            and 'any_inner' in f[0]]
    assert census.byte_progress.compare(alt[1], target.body(0x33bf120),
                                        census.rows_for(alt))['relocation_qualified']
    for pos, va in [(0x136, 0x3753290), (0x1e4, 0x3767d40)]:
        sym, = [sym.name for off, _, sym, _ in alt[2] if off == pos]
        child, = functions[sym]
        assert len(child[1]) != len(target.body(va))
        print('Px decoder qualifies but child differs', hex(va), len(child[1]), len(target.body(va)), flush=True)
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
                assert a not in rows
                rows[a] = obj, fn
    assert rows.keys() == CASES.keys()
    pool, windows = bytearray(), []
    for a, (key, model, wire, method, caller, site, *_) in CASES.items():
        obj, fn = rows[a]
        body, code = fn[1], target.body(a)
        assert len(body) == len(code)
        rel = census.rows_for(fn)
        bindings = resolve(t, a, code, rel)
        result = census.byte_progress.compare(body, code, rel)
        assert result['relocation_qualified']
        _, bad, data = census.operand_check(t, obj, fn, a)
        assert not bad and b'duplicate key' in data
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
                    assert info['qualified']
                if want == 0x33bf120:
                    info['children'] = nested(t, target, functions, name)
                helpers[hex(want)] = info
        names = census.demangle(names)
        assert any('from_unique_rows' in n and model in n for n in names)
        assert any('grow_one' in n and model in n for n in names)
        row, vector = [(i, name) for i, name in enumerate(names) if 'drop_in_place' in name]
        assert '::<(' in row[1] and 'Vec<' in vector[1]
        assert all(key in n and model in n for _, n in (row, vector))
        assert EXPECTED[a][row[0]] != EXPECTED[a][vector[0]]
        print('row/vector', *(hex(EXPECTED[a][i]) for i, _ in (row, vector)), flush=True)
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        assert f['end'] == a + len(body)
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='L1Map stream rows (model) ' + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants, flush=True)
        for dest, info in helpers.items():
            print('helper', dest, info['compiled'], info['target'], info.get('qualified'), info.get('raw'), flush=True)
        # A valid but incorrect function entry is a stronger substitution than a bit flip.
        wrong = bytearray(code)
        pos = rel[row[0]]['offset']
        struct.pack_into('<i', wrong, pos, EXPECTED[a][vector[0]] - a - pos - 4)
        assert census.byte_progress.compare(body, wrong, rel)['relocation_qualified']
        try:
            resolve(t, a, wrong, rel)
        except AssertionError:
            print('rejected vector destructor for pending row', hex(a+pos), flush=True)
        else:
            raise AssertionError('accepted incorrect cleanup')
        for r in rel:
            changed = bytearray(code)
            changed[r['offset']] ^= 1
            assert census.byte_progress.compare(body, changed, rel)['relocation_qualified']
            try:
                resolve(t, a, changed, rel)
            except AssertionError:
                continue
            raise AssertionError('accepted altered operand')
        assert not census.byte_progress.compare(body, t.read(a+1, len(body)), rel)['relocation_qualified']
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for a, (_, _, wire, _, caller, site, stride, grow) in CASES.items():
        assert (site, 5, 'call', hex(a)) in ins(caller)
        assert any(m == 'mov' and op == 'r9d, ' + hex(stride) for _, _, m, op in ins(grow))
        print(hex(site), 'calls', hex(a), 'stride', stride, flush=True)
        if wire == 'rmp_serde':
            assert any(m == 'cmp' and op.endswith(', ' + hex((1 << 20) // stride))
                       for _, _, m, op in ins(a))
            branch, skip = (0x29, 0x218) if stride == 56 else (0x32, 0x5b)
            assert (a+branch, 2 if stride == 72 else 6, 'je', hex(a+skip)) in ins(a)
            print('row cap', (1 << 20) // stride, 'zero hint jumps to', hex(a+skip), flush=True)
        else:
            assert any(m == 'mov' and op.endswith(', dl') and '[rsp' in op
                       for _, _, m, op in ins(a)[:16])
    for parent, site, child in [
        (0x3753620, 0x375373e, 0x33bf120), (0x33bf120, 0x33bf255, 0x3753290),
        (0x33bf120, 0x33bf303, 0x3767d40), (0x37727e0, 0x3772902, 0x3257a80),
    ]:
        assert (site, 5, 'call', hex(child)) in ins(parent)
        print(hex(site), 'calls', hex(child), flush=True)
    site = 0x3753290 + 0x126
    assert any(p == site and m == 'lea' and 'rip' in op for p, _, m, op in ins(0x3753290))
    addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
    assert t.read(addr, 10) == b'CValidator'
    print(hex(site), hex(addr), 'CValidator', flush=True)
    assert target.plt_import(RESUME) == '_Unwind_Resume'


def control(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    visitors = [f for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')
                for f in census.Obj(p).funcs if select(f[0])]
    for a in CASES:
        fn, = [f for f in visitors if select(f[0]) == a]
        body, code = fn[1], target.body(a)
        print('half cap, single JSON caller', hex(a), digest(body), len(body), len(code), flush=True)
        if len(body) == len(code):
            r = census.byte_progress.compare(body, code, census.rows_for(fn))
            assert not r['relocation_qualified']
            expected = [27, 28, 32, 33] if a == 0x3753620 else [29, 30, 34, 35]
            assert r['non_relocation_difference_offsets'] == expected
            print('raw', r['raw_equal_bytes'], 'first offsets', r['non_relocation_difference_offsets'][:8], flush=True)
        else:
            assert len(body) == {0x373c250: 662, 0x3767ac0: 624}[a]



if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--control', type=Path, required=True)
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw), flush=True)
    edges(t, target)
    control(target, args.control)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in CASES:
            assert cies[f['cie']]['personality_slot'] == 0x64efa28
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    assert first == second
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data), flush=True)
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls', flush=True)
