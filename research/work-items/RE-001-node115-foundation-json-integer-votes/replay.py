"""RE-001. Compare the JSON integer vote map visitors."""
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
NARROW, WIDE = 0x374d8a0, 0x37502a0
CASES = {
    NARROW: ('VoteKey', 'u32', 'serde_json', 'visit_map', 0x3c72620, 0x3c72852),
    WIDE: ('VoteKey', 'u64', 'serde_json', 'visit_map', 0x3c71850, 0x3c71a82),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    a: [0x3f479f0, 0x421a9d0, reader, 0x43bbe20, 0x3ef1a90,
        0x635de30, 0x635de30, 0x635de30, collect, 0x79dce8, 0x46f3240,
        0x3ef1a90, 0x647dd08, 0x1681da0, 0x635de30, drop, RESUME, drop, RESUME]
    for a, reader, collect, drop in [
        (NARROW, 0x3ef32a0, 0x3cc3dd0, 0x36d81d0),
        (WIDE, 0x3ef2dc0, 0x3cb9090, 0x36d4ec0),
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
    if dest == 0x647dd08:
        # Location data is distinct in the two builds of serde_json.
        if not (size == 24):
            raise AssertionError()
        kind, source, addend = obj.relocs[i][off]
        if not ((kind, addend) == (1, 0)):
            raise AssertionError()
        length, line, col = struct.unpack_from('<QII', obj.bytes(i), off + 8)
        start = source['st_value']
        name = obj.bytes(source['st_shndx'])[start:start+length]
        if not (name.endswith(b'serde_json-1.0.154/src/read.rs') and (line, col) == (597, 9)):
            raise AssertionError((name[-40:], line, col))
        if not (struct.unpack('<QII', t.read(dest+8, 16)) == (60, 570, 9)):
            raise AssertionError()
        if not (t.read(t.rel[dest], 60).endswith(b'serde_json/src/read.rs')):
            raise AssertionError()
        return 'Location serde_json/src/read.rs target 570:9 vs probe 597:9'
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
        if not ('has_next_key' in names[0] and 'MapKey' in names[1] and key in names[1]):
            raise AssertionError()
        if not ('deserialize' in names[2] and model in names[2]):
            raise AssertionError()
        if not ('drop_in_place' in names[15] and names[15] == names[17]):
            raise AssertionError()
        if not (key in names[15] and model in names[15] and 'Vec<' in names[15]):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map unvalidated integer rows (model) ' + symbol,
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
        for idx in (2, 8, 15):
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
        wrong = bytearray(body)
        wrong[0] ^= 1
        if not (not census.byte_progress.compare(wrong, code, rel)['relocation_qualified']):
            raise AssertionError()
    if not (windows[0]['names'][1] == windows[1]['names'][1]):
        raise AssertionError()
    if not (windows[0]['names'][2] != windows[1]['names'][2]):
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
        (0x3305dd0, 0x3305f05, 0x3751d30),
        (0x317dab0, 0x317dbe5, 0x3759c90),
        (0x4730610, 0x47312fe, 0x3c72620),
        (0x4730610, 0x4731213, 0x3c71850),
        (0x3c72620, 0x3c72852, 0x374d8a0),
        (0x3c71850, 0x3c71a82, 0x37502a0),
        (0x374d8a0, 0x374d9ed, 0x3ef32a0),
        (0x37502a0, 0x37503da, 0x3ef2dc0),
        (0x3751d30, 0x3751d30 + 0x19f, EXPECTED[NARROW][8]),
        (0x3759c90, 0x3759c90 + 0x197, EXPECTED[WIDE][8]),
        (0x3751d30, 0x3751d30 + 0x324, EXPECTED[NARROW][15]),
        (0x3759c90, 0x3759c90 + 0x30e, EXPECTED[WIDE][15]),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (NARROW, 0xaf, 'jne', '0x374daea'),
        (WIDE, 0x9e, 'jne', '0x37504c9'),
        (NARROW, 0xd4, 'je', '0x374da6d'),
        (WIDE, 0xc3, 'je', '0x375044b'),
        (NARROW, 0x157, 'je', '0x374db35'),
        (WIDE, 0x144, 'jne', '0x375041f'),
        (NARROW, 0x27c, 'je', '0x374db52'),
        (WIDE, 0x25b, 'je', '0x3750519'),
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
