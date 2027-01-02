"""RE-001. Compare the MessagePack perpetual book user map visitor."""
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
    0x3734590: ('User', 'CurrentState', 'rmp_serde', 'visit_map', 0x30d5c60, 0x30d5d95),
}
TEXT = {0x79dce8: 'duplicate key', 0x45a0ec: 'User'}
EXPECTED = {
    0x3734590: [
        0x6355830, 0x141e264, 0x45a0ec, 0x2f660a0, 0x3157750, 0x3877390,
        0x43bc360, 0x3cb2d50, 0x3d828b0, 0x635de30, 0x79dce8, 0x30466c0,
        0x36ce420, 0x1680cab, 0x3d828b0, 0x635de30, RESUME, 0x1680cab,
        0x36d07b0, RESUME, 0x1680cab,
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
                helpers[hex(want)] = info
        for addr in (0x2f660a0, 0x3d828b0, 0x30466c0, 0x36d07b0):
            if not (helpers[hex(addr)]['qualified']):
                raise AssertionError()
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        row, vector = (12, names[12]), (18, names[18])
        if not ('::<(' in row[1] and 'Vec<' in vector[1]):
            raise AssertionError()
        if not (all('drop_in_place' in n and key in n and model in n for _, n in (row, vector))):
            raise AssertionError()
        if not (names[8] == names[14] and 'drop_in_place' in names[8]):
            raise AssertionError()
        if not (names[8] == names[12] and model in names[8]):
            raise AssertionError()
        if not ('WireState' in names[4] and 'convert' in names[5]):
            raise AssertionError()
        print('row/vector', *(hex(EXPECTED[a][i]) for i, _ in (row, vector)))
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='L1Map perpetual book user state (model) ' + symbol,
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


def control(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    fn, = [f for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o'))
           for f in census.Obj(path).funcs if select(f[0])]
    a, = CASES
    code = target.body(a)
    if not (len(fn[1]) == len(code)):
        raise AssertionError()
    result = census.byte_progress.compare(fn[1], code, census.rows_for(fn))
    if not (not result['relocation_qualified']):
        raise AssertionError()
    print('retained value drop', len(code), digest(fn[1]), result['raw_equal_bytes'],
          'raw equal, first differences', result['non_relocation_difference_offsets'][:8])


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x3072f70, 0x3073247, 0x2f4f410),
        (0x2f4f410, 0x2f4f698, 0x38a45d0),
        (0x38a45d0, 0x38a4696, 0x31f1170),
        (0x31f1170, 0x31f1813, 0x30d5c60),
        (0x31f1170, 0x31f3550, 0x30d5c60),
        (0x30d5c60, 0x30d5d95, 0x3734590),
        (0x3734590, 0x3734724, 0x3157750),
        (0x3157750, 0x3157b48, 0x3336880),
        (0x3336880, 0x33369b5, 0x374a4c0),
        (0x3157750, 0x3157a49, 0x324eeb0),
        (0x324eeb0, 0x324efe5, 0x374dbf0),
        (0x3734590, 0x3734770, 0x3877390),
        (0x3877390, 0x387740d, 0x38ef150),
        (0x3877390, 0x3877454, 0x3bcc2e0),
        (0x36d07b0, 0x36d07dd, 0x3d828b0),
        (0x36d07b0, 0x36d082d, 0x3d828b0),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for site, text in [(0x3073240, b'Books'), (0x3073b3e, b'struct PerpDex with 4 elements')]:
        if not (any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(0x3072f70))):
            raise AssertionError()
        addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        value = t.rel.get(addr, addr)
        if not (t.read(value, len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(value), text.decode())
    for a, offset, op, arg in [
        (0x3734590, 0x1a, 'cmp', 'r15d, 0x2492'),
        (0x3734590, 0x33, 'je', '0x37345e5'),
        (0x3734590, 0x35, "imul", 'rbx, r14, 0x70'),
        (0x3734590, 0x164, 'jne', '0x3734995'),
        (0x3734590, 0x1a1, 'jne', '0x3734760'),
        (0x3734590, 0x3dd, 'je', '0x3734a97'),
        (0x3877390, 0x28, 'mov', 'rax, qword ptr [rsi + 0x40]'),
        (0x3877390, 0x33, 'jne', '0x38773f1'),
        (0x36ce420, 8, 'add', 'rdi, 0x58'),
    ]:
        if not (any(p == a+offset and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+offset))
        print(hex(a+offset), op, arg)
    for a in (0x36ce420, 0x3d828b0):
        ops = ins(a)
        if not ((a + 8, 4, 'add', 'rdi, 0x58') in ops):
            raise AssertionError()
        if not ((a + 12, 5, 'call', '0x392f8e0') in ops):
            raise AssertionError()
        if not (any(i == 'jmp' and op == '0x39337c0' for _, _, i, op in ops)):
            raise AssertionError()
        if not (any(i == 'call' and op == '0x458bc60' for _, _, i, op in ops)):
            raise AssertionError()
        print('tuple cleanup', hex(a), 'set +0x58, tree 0x39337c0, ring 0x458bc60')
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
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
