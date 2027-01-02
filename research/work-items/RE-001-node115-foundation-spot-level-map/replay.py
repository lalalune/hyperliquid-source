"""RE-001. Compare the MessagePack spot price level map visitor."""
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

MEMCPY = 0x64df508
CASES = {
    0x373fab0: ('Price', 'SpotMarket', 'rmp_serde', 'visit_map', 0x32be700, 0x32be835),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    0x373fab0: [
        0x6355830, 0x141e264, MEMCPY, 0x33ed210, 0x30cd250, 0x43bcc20,
        0x3cb3d30, 0x64622f0, 0x3da3510, 0x635de30, 0x79dce8, 0x30466c0,
        0x635de30, RESUME, 0x36d0ba0, 0x1680cab, 0x36d4140, RESUME, 0x1680cab,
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
    if dest == 0x64622f0:
        if not (size == 24 and obj.bytes(i)[off+8:off+24] == t.read(dest+8, 16)):
            raise AssertionError()
        if not (struct.unpack('<QQ', t.read(dest+8, 16)) == (27, 37)):
            raise AssertionError()
        kind, sym, add = obj.relocs[i][off]
        if not (kind == 1 and t.rel[dest] == 0x7930c4):
            raise AssertionError()
        j, p, _ = obj.referent(sym, add)
        msg = b'failed to fill whole buffer'
        if not (obj.bytes(j)[p:p+27] == t.read(t.rel[dest], 27) == msg):
            raise AssertionError()
        return msg.decode()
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
        value = t.rel.get(dest) if r['type'] == 9 and dest != MEMCPY else dest
        if not (value == expected):
            raise AssertionError((hex(a), hex(pos), hex(dest), value))
        if r['type'] != 2 and value not in (RESUME, MEMCPY):
            if not (value in t.fde):
                raise AssertionError()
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
            if want == MEMCPY:
                if not (name == target.imports[want] == 'memcpy'):
                    raise AssertionError()
            if name in functions:
                helper = functions[name][0]
                candidate = helper[1]
                if want == 0x33ed210:
                    check_sign(candidate, True)
                actual = target.body(want)
                info = dict(compiled=len(candidate), target=len(actual),
                            compiled_sha256=digest(candidate), target_sha256=digest(actual))
                if len(candidate) == len(actual):
                    metrics = census.byte_progress.compare(candidate, actual, census.rows_for(helper))
                    info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
                helpers[hex(want)] = info
        for addr in (0x3cb3d30, 0x3da3510, 0x30466c0, 0x36d0ba0, 0x36d4140):
            if not (helpers[hex(addr)]['qualified']):
                raise AssertionError()
        if not (helpers['0x33ed210']['compiled'] == 851):
            raise AssertionError()
        names = census.demangle(names)
        if not ('NonZero<i64>' in names[3] and 'any_num' in names[3]):
            raise AssertionError()
        if not ('Level' in names[4] and model in names[4]):
            raise AssertionError()
        if not ('grow_one' in names[5] and key in names[5]):
            raise AssertionError()
        if not ('from_unique_rows' in names[6] and model in names[6]):
            raise AssertionError()
        row, vector = (14, names[14]), (16, names[16])
        if not ('::<(' in row[1] and 'Vec<' in vector[1]):
            raise AssertionError()
        if not (all('drop_in_place' in n and key in n and model in n for _, n in (row, vector))):
            raise AssertionError()
        print('row/vector', *(hex(EXPECTED[a][i]) for i, _ in (row, vector)))
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='L1Map spot price levels (model) ' + symbol,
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
        pos = rel[row[0]]['offset']
        for idx in (vector[0], 8):
            wrong = bytearray(code)
            struct.pack_into('<i', wrong, pos, EXPECTED[a][idx] - a - pos - 4)
            if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected alternate drop', hex(EXPECTED[a][idx]), 'at', hex(a+pos))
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

    for parent, site, child in [
        (0x2fd7260, 0x2fd864f, 0x2f72ba0),
        (0x2f72ba0, 0x2f72e28, 0x38aa820),
        (0x38aa820, 0x38aa8e6, 0x325b610),
        (0x325b610, 0x325b8c7, 0x2f60ee0),
        (0x2f60ee0, 0x2f61182, 0x326f4a0),
        (0x326f4a0, 0x326f687, 0x32be700),
        (0x32be700, 0x32be835, 0x373fab0),
        (0x373fab0, 0x373fc4e, 0x30cd250),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for site, text in [(0x2fd8638, b'Books'), (0x2fda9c7, b'spot_books')]:
        if not (any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(0x2fd7260))):
            raise AssertionError()
        addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        value = t.rel.get(addr, addr)
        if not (t.read(value, len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(value), text.decode())
    for offset, op, arg in [
        (0x1f, 'cmp', 'r12d, 0x1e1e'), (0x32, 'je', '0x373fb09'),
        (0xef, 'je', '0x373fe71'), (0x187, 'cmp', 'bpl, 9'),
        (0x18b, 'jne', '0x373fe6c'), (0x1d8, 'je', '0x373fe9d'),
        (0x395, 'je', '0x373ff23'),
    ]:
        a = 0x373fab0
        if not (any(p == a+offset and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+offset))
        print(hex(a+offset), op, arg)
    # Distinguish sign extension of a nonzero input from unsigned-only decoding.
    a = 0x33ed210
    for site, op, arg in [
        (0x33ed2bf, 'test', 'edx, edx'), (0x33ed2c1, 'je', '0x33ed4fd'),
        (0x33ed2c7, 'bswap', 'edx'), (0x33ed2c9, 'movsxd', 'rax, edx'),
        (0x33ed2cc, 'mov', 'qword ptr [rdi + 8], rax'), (0x33ed2d0, 'jmp', '0x33ed4c6'),
        (0x33ed465, 'test', 'rdx, rdx'), (0x33ed468, 'je', '0x33ed4fd'),
        (0x33ed46e, 'bswap', 'rdx'), (0x33ed471, 'jmp', '0x33ed4c2'),
        (0x33ed4ae, 'bswap', 'rdx'), (0x33ed4bd, 'test', 'rdx, rdx'),
        (0x33ed4c0, 'jle', '0x33ed508'), (0x33ed4c6, 'mov', 'byte ptr [rdi], 9'),
    ]:
        if not (any(p == site and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(site))
        print(hex(site), op, arg)
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


def check_sign(body, signed):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = {p: (i, arg) for p, _, i, arg in md.disasm_lite(body, 0)}
    if signed:
        if not (ops[0x294] == ('test', 'edx, edx') and ops[0x296][0] == 'je'):
            raise AssertionError()
        if not (ops[0x298] == ('bswap', 'edx') and ops[0x29a] == ('movsxd', 'rax, edx')):
            raise AssertionError()
        print('signed +0x294 test, je, bswap, movsxd')
    else:
        if not (ops[0xa0] == ('bswap', 'edx') and ops[0xaa] == ('test', 'edx, edx')):
            raise AssertionError()
        if not (ops[0xac][0] == 'jle' and ops[0xb2] == ('mov', 'eax, edx')):
            raise AssertionError()
        print('unsigned +0xa0 bswap, +0xaa test, jle, zero extend')


def unsigned_control(target, directory, signed):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    fn, = [f for path in deps.glob('row_reads-*.row_reads.*.rcgu.o')
           for f in census.Obj(path).funcs if select(f[0])]
    if not (fn[1] == signed):
        raise AssertionError()
    name = fn[2][3][2].name
    label, = census.demangle([name])
    if not ('NonZero<u64>' in label):
        raise AssertionError()
    num, = [f for path in deps.glob('row_reads-*.alt_state_decode-*.rcgu.o')
            for f in census.Obj(path).funcs if f[0] == name]
    if not (len(num[1]) == 862 and len(target.body(0x33ed210)) == 865):
        raise AssertionError()
    check_sign(num[1], False)
    print('same map, unsigned reader', len(num[1]), digest(num[1]), label)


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
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in CASES:
            if not (cies[f['cie']]['personality_slot'] == 0x64efa28):
                raise AssertionError()
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    unsigned_control(target, args.control, first[0])
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls')
