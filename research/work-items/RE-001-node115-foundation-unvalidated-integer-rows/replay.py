"""RE-001. Compare the MessagePack integer vote map visitors."""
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
NARROW, WIDE = 0x3751d30, 0x3759c90
CASES = {
    NARROW: ('String', 'u32', 'rmp_serde', 'visit_map', 0x3305dd0, 0x3305f05),
    WIDE: ('String', 'u64', 'rmp_serde', 'visit_map', 0x317dab0, 0x317dbe5),
}
TEXT = {0x79dce8: 'duplicate key', 0x7db279: 'Unvalidated'}
EXPECTED = {
    a: [0x6355830, 0x7db279, 0x2f65080, reader, 0x43bbe20, collect,
        0x635de30, 0x635de30, 0x635de30, 0x79dce8, 0x30466c0,
        0x141e264, 0x635de30, drop, RESUME, drop, RESUME]
    for a, reader, collect, drop in [
        (NARROW, 0x2f61fe0, 0x3cc3dd0, 0x36d81d0),
        (WIDE, 0x2f538d0, 0x3cb9090, 0x36d4ec0),
    ]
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
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        if not (all('deserialize_newtype_struct' in names[i] for i in (2, 3))):
            raise AssertionError()
        if not (key in names[2] and model in names[3]):
            raise AssertionError()
        if not ('drop_in_place' in names[13] and names[13] == names[15]):
            raise AssertionError()
        if not (key in names[13] and model in names[13] and 'Vec<' in names[13]):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='MessagePack L1Map unvalidated integer rows (model) ' + symbol,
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
        other = WIDE if a == NARROW else NARROW
        for idx in (3, 5, 13):
            wrong = bytearray(code)
            pos = rel[idx]['offset']
            struct.pack_into('<i', wrong, pos, EXPECTED[other][idx] - a - pos - 4)
            if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected sibling target', hex(EXPECTED[other][idx]), 'at', hex(a+pos))
            else:
                raise AssertionError('accepted incorrect width')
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
        json_fn, = [f for fs in functions.values() for f in fs
                    if '4Rows' in f[0] and 'visit_map' in f[0] and 'serde_json' in f[0]
                    and 'Unvalidated' in f[0] and model in census.demangle([f[0]])[0]]
        json_target = target.body(0x374d8a0 if a == NARROW else 0x37502a0)
        if not (len(json_fn[1]) != len(json_target)):
            raise AssertionError()
        print('excluded JSON', model, digest(json_fn[1]), len(json_fn[1]), len(json_target))
    if not (windows[0]['names'][2] == windows[1]['names'][2]):
        raise AssertionError()
    if not (windows[0]['names'][3] != windows[1]['names'][3]):
        raise AssertionError()
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x2f57e20, 0x2f57e57, 0x3305dd0),
        (0x2f552e0, 0x2f55317, 0x317dab0),
        (0x3305dd0, 0x3305f05, NARROW),
        (0x317dab0, 0x317dbe5, WIDE),
        (0x4730610, 0x47312fe, 0x3c72620),
        (0x4730610, 0x4731213, 0x3c71850),
        (0x3c72620, 0x3c72852, 0x374d8a0),
        (0x3c71850, 0x3c71a82, 0x37502a0),
        (0x374d8a0, 0x374d9ed, 0x3ef32a0),
        (0x37502a0, 0x37503da, 0x3ef2dc0),
        (0x374d8a0, 0x374db08, EXPECTED[NARROW][5]),
        (0x37502a0, 0x37504e7, EXPECTED[WIDE][5]),
        (0x374d8a0, 0x374dbc9, EXPECTED[NARROW][13]),
        (0x37502a0, 0x3750588, EXPECTED[WIDE][13]),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (NARROW, 0x1a, 'cmp', 'r12d, 0x8000'),
        (WIDE, 0x17, 'cmp', 'r12d, 0x8000'),
        (NARROW, 0x33, 'je', '0x3751e89'),
        (WIDE, 0x30, 'je', '0x3759de6'),
        (NARROW, 0xe2, 'jne', '0x3751f12'),
        (WIDE, 0xe2, 'jne', '0x3759e6a'),
        (NARROW, 0x128, 'jne', '0x3751f3a'),
        (WIDE, 0x128, 'jne', '0x3759e91'),
        (NARROW, 0x1c0, 'je', '0x375200c'),
        (WIDE, 0x1b8, 'je', '0x3759f58'),
        (NARROW, 0x134, 'mov', 'r14d, dword ptr [rsp + 0x24]'),
        (0x374d8a0, 0x168, 'mov', 'r12d, dword ptr [rsp + 0x24]'),
        (0x37502a0, 0x6a, 'mov', 'qword ptr [rax + rcx + 0x18], rbp'),
        (0x43bbe20, 0x2c, 'mov', 'r9d, 0x20'),
    ]:
        if not (any(p == a+off and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+off))
        print(hex(a+off), op, arg)
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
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
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls')
