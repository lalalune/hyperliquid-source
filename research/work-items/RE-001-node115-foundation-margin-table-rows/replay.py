"""RE-001. Compare the MessagePack and JSON margin table ID map visitors."""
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

CASES = {
    0x37426b0: ('MarginTableId', 'row_reads::MarginTable', 'rmp_serde', 'visit_map', 0x32bb470, 0x32bb5a5),
    0x375da20: ('MarginTableId', 'row_reads::MarginTable', 'serde_json', 'visit_map', 0x3caac10, 0x3caae42),
}
TEXT = {0x79dce8: 'duplicate key', 0x7d251f: 'MarginTableId'}
EXPECTED = {
    0x37426b0: [
        0x6355830, 0x141e264, 0x7d251f, 0x2f6e330, 0x3349dc0, 0x3896d80, 0x43bc2f0,
        0x3cb6450, 0x3da6b50, 0x635de30, 0x79dce8, 0x30466c0, 0x635de30,
        RESUME, 0x36de940, 0x1680cab, 0x36d22b0, RESUME, 0x1680cab,
    ],
    0x375da20: [
        0x3f479f0, 0x3f4c8f0, 0x3f4a540, 0x43bc2f0, 0x3da6b50, 0x635de30, 0x3cb6450,
        0x79dce8, 0x46f3240, 0x635de30, RESUME, 0x36de940, 0x1680cab, 0x36d22b0,
        RESUME, 0x1680cab,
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
                helpers[hex(want)] = info
        for dest in ((0x2f6e330, 0x30466c0) if wire == 'rmp_serde' else
                     (0x3f479f0, 0x3f4c8f0, 0x3f4a540, 0x46f3240)) + (0x43bc2f0, 0x3cb6450, 0x36d22b0):
            assert helpers[hex(dest)]['qualified']
        names = census.demangle(names)
        assert any('from_unique_rows' in n and model in n for n in names)
        assert any('grow_one' in n and model in n for n in names)
        row, vector = [(i, name) for i, name in enumerate(names) if 'drop_in_place' in name]
        assert row[1] == "core::ptr::drop_in_place::<row_reads::MarginTable>"
        assert "Vec<" in vector[1] and key in vector[1] and model in vector[1]
        assert EXPECTED[a][row[0]] == 0x36de940 and EXPECTED[a][vector[0]] == 0x36d22b0
        print('row/vector', *(hex(EXPECTED[a][i]) for i, _ in (row, vector)), flush=True)
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        assert f['end'] == a + len(body)
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='L1Map margin tables (model) ' + symbol,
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
    left, right = windows
    assert left['target_body_sha256'] != right['target_body_sha256']
    assert left['body_sha256'] != right['body_sha256']
    for dest in (0x3cb6450, 0x43bc2f0, 0x3da6b50, 0x36de940, 0x36d22b0):
        def label(w):
            return w['names'][EXPECTED[w['start']].index(dest)]
        assert label(left) == label(right)
        print('shared', hex(dest), label(left), flush=True)
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def check_keys(target, directory, control=False):
    funcs = {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        for f in census.Obj(path).funcs:
            funcs[f[0]] = f
    rows = {select(s): f for s, f in funcs.items() if select(s)}
    variant = 'u32' if control else 'NonZero<u32>'
    lengths = [len(rows[a][1]) for a in CASES]
    assert lengths == ([1173, 630] if control else [1143, 630])
    print(variant, 'map lengths', lengths, flush=True)
    fn = rows[0x375da20]
    for a, pos, child in [(0x375da20, 0xe2, 0x3f4c8f0), (0x3f4c8f0, 0x3f, 0x3ef32a0)]:
        code = target.body(a)
        assert census.byte_progress.compare(fn[1], code, census.rows_for(fn))['relocation_qualified']
        ref, = [s.name for off, k, s, add in fn[2] if off == pos and k == 4 and add == -4]
        assert code[pos - 1] == 0xe8 and a + pos + 4 + struct.unpack_from('<i', code, pos)[0] == child
        print(variant, hex(a + pos - 1), 'calls', hex(child), census.demangle([ref])[0], flush=True)
        fn = funcs[ref]
    number = target.body(0x3ef32a0)
    assert len(number) == 419 and len(fn[1]) == (390 if control else 419)
    print(variant, 'number parser', len(fn[1]), digest(fn[1]), 'target', len(number), digest(number), flush=True)
    if not control:
        result = census.byte_progress.compare(fn[1], number, census.rows_for(fn))
        assert result['relocation_qualified']
        print('number parser raw', result['raw_equal_bytes'], 'fields', len(fn[2]), flush=True)


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x30e94a0, 0x30e98f8, 0x32bb470), (0x30e94a0, 0x30eab8a, 0x32bb470),
        (0x4021c60, 0x4022382, 0x3caac10), (0x4021c60, 0x4022d9c, 0x3caac10),
        (0x3f4a540, 0x3f4a5d3, 0x40ff620),
    ] + [(parent, site, a) for a, (*_, parent, site) in CASES.items()]:
        assert (site, 5, 'call', hex(child)) in ins(parent), hex(site)
        print(hex(parent), hex(site), 'calls', hex(child), flush=True)
    for parent, offset, text in [
        (0x40ff620, 0x5ff, 'description'), (0x40ff620, 0x784, 'margin_tiers'),
        (0x40ff620, 0xc5a, 'collateral_token'),
    ]:
        site = parent + offset
        assert any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(parent))
        addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        assert t.read(addr, len(text)) == text.encode()
        print(hex(site), hex(addr), text, flush=True)
    for a, offset in [(0x37426b0, 0x1ad), (0x3f4a540, 0xc8)]:
        site = a + offset
        assert t.read(site, 2) == bytes.fromhex('ff15')
        slot = site + 6 + struct.unpack('<i', t.read(site+2, 4))[0]
        assert slot == 0x64e4ce8 and t.rel[slot] == 0x3896d80
        print('conversion', hex(site), hex(slot), hex(t.rel[slot]), flush=True)
    for a, offset, op, arg in [
        (0x37426b0, 0x1f, 'cmp', 'r13d, 0x38e3'),
        (0x37426b0, 0x33, 'je', '0x374270d'),
        (0x37426b0, 0x149, 'jne', '0x37429ee'),
        (0x37426b0, 0x16e, 'jne', '0x3742850'),
        (0x37426b0, 0x31d, 'je', '0x3742aaf'),
        (0x375da20, 0xd3, 'jne', '0x375dbbf'),
        (0x375da20, 0xeb, 'je', '0x375db7a'),
        (0x375da20, 0x105, 'je', '0x375db7a'),
        (0x375da20, 0x1d4, 'je', '0x375dc20'),
    ]:
        assert any(p == a+offset and i == op and operand == arg for p, _, i, operand in ins(a))
        print(hex(a+offset), op, arg, flush=True)
    # Both signed and unsigned branches implement the same wrapping range check.
    for off, branch in [(0x103, 'jae'), (0x125, 'jb')]:
        path = [(op, arg) for pc, _, op, arg in ins(0x3ef32a0)
                if 0x3ef32a0 + off <= pc <= 0x3ef32a0 + off + 20]
        assert path[:4] == [('movabs', 'rcx, 0xffffffff00000000'), ('lea', 'rdx, [rax + rcx]'),
                            ('inc', 'rcx'), ('cmp', 'rdx, rcx')], path
        assert path[4][0] == branch
    bias = 0xffffffff00000000
    for n in (-1, 0, 1, 0xffffffff, 0x100000000):
        accepted = (n + bias) % (1 << 64) >= bias + 1
        assert accepted == (1 <= n <= 0xffffffff)
        print('ID range', n, accepted, flush=True)
    assert target.plt_import(RESUME) == '_Unwind_Resume'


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
    for directory in args.dirs:
        check_keys(target, directory)
    check_keys(target, args.control, True)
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
