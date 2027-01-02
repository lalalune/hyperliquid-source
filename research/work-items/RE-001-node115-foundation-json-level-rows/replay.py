"""RE-001. Distinguish the two JSON price-level visitors through book callers."""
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
    0x374fdf0: ('Px', 'SpotMarket', 'serde_json', 'visit_map', 0x3cacee0, 0x3cad112),
    0x3752a60: ('Px', 'PerpMarket', 'serde_json', 'visit_map', 0x3c83d70, 0x3c83fa2),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    0x374fdf0: [
        MEMCPY, 0x3f479f0, 0x3f4c830, 0x3f4a640, 0x43bcc20, 0x3da3510,
        0x635de30, 0x3cb3d30, 0x79dce8, 0x46f3240, 0x635de30, RESUME,
        0x36d0ba0, 0x1680cab, 0x36d4140, RESUME, 0x1680cab,
    ],
    0x3752a60: [
        MEMCPY, 0x3f479f0, 0x3f4c830, 0x3f49640, 0x43bcc20, 0x3da3510,
        0x635de30, 0x3cb8970, 0x79dce8, 0x46f3240, 0x635de30, RESUME,
        0x36d0ba0, 0x1680cab, 0x36d3010, RESUME, 0x1680cab,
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
                actual = target.body(want)
                info = dict(compiled=len(candidate), target=len(actual),
                            compiled_sha256=digest(candidate), target_sha256=digest(actual))
                if len(candidate) == len(actual):
                    metrics = census.byte_progress.compare(candidate, actual, census.rows_for(helper))
                    info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
                if want in (EXPECTED[a][3], EXPECTED[a][7], EXPECTED[a][14]):
                    if not (info['qualified']):
                        raise AssertionError()
                if want in (EXPECTED[a][3], EXPECTED[a][7]):
                    routes = {
                        0x3f4a640: {0x92: 0x40c1080},
                        0x3f49640: {0x92: 0x3fd6200},
                        0x3cb3d30: {0xd1: 0x3891150, 0x184: 0x3cfaec0, 0x199: 0x3cfef90},
                        0x3cb8970: {0xd1: 0x3886eb0, 0x184: 0x3cf7c30, 0x199: 0x3cfcbe0},
                    }
                    info['calls'] = {}
                    for pos, dest in routes[want].items():
                        ref, = [s.name for off, k, s, add in helper[2]
                                if off == pos and k == 4 and add == -4]
                        label, = census.demangle([ref])
                        if not (model in label and actual[pos - 1] == 0xe8):
                            raise AssertionError()
                        if not (want + pos + 4 + struct.unpack_from('<i', actual, pos)[0] == dest):
                            raise AssertionError()
                        if not (dest in t.fde):
                            raise AssertionError()
                        info['calls'][hex(want+pos-1)] = [hex(dest), label]
                        print('helper call', hex(want+pos-1), hex(dest), model)
                helpers[hex(want)] = info
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        row, vector = [(i, name) for i, name in enumerate(names) if 'drop_in_place' in name]
        for idx in (3, 7, 14):
            if not (helpers[hex(EXPECTED[a][idx])]['qualified']):
                raise AssertionError()
            if not (model in names[idx]):
                raise AssertionError()
        if not ('::<(' in row[1] and 'Vec<' in vector[1]):
            raise AssertionError()
        if not ('PerpMarket' in row[1] and model in vector[1]):
            raise AssertionError()
        if not (all(key in n and 'Level' in n for _, n in (row, vector))):
            raise AssertionError()
        if not (EXPECTED[a][row[0]] != EXPECTED[a][vector[0]]):
            raise AssertionError()
        print('row/vector', *(hex(EXPECTED[a][i]) for i, _ in (row, vector)))
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map price levels (model) ' + symbol,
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
    left, right = windows
    if not (left['target_body_sha256'] != right['target_body_sha256']):
        raise AssertionError()
    if not (left['body_sha256'] == right['body_sha256']):
        raise AssertionError()
    if not (left['symbol'] != right['symbol']):
        raise AssertionError()
    if not (rows[left['start']][1][0] != rows[right['start']][1][0]):
        raise AssertionError()
    if not (left['relocations'] == right['relocations']):
        raise AssertionError()
    for idx, (x, y) in enumerate(zip(*EXPECTED.values(), strict=True)):
        if x == y:
            continue
        if not (idx in (3, 7, 14)):
            raise AssertionError()
        if not (left['names'][idx] != right['names'][idx]):
            raise AssertionError()
        for w, wrong in [(left, y), (right, x)]:
            a = w['start']
            pos = w['relocations'][idx]['offset']
            altered = bytearray(target.body(a))
            struct.pack_into('<i', altered, pos, wrong - a - pos - 4)
            if not (census.byte_progress.compare(rows[a][1][1], altered,
                                                w['relocations'])['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, altered, w['relocations'])
            except AssertionError:
                print('rejected other market destination', hex(a + pos), hex(wrong))
            else:
                raise AssertionError('market substitution accepted')
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x3efb050, 0x3efd6b1, 0x3f862c0),
        (0x3f862c0, 0x3f86382, 0x389de90),
        (0x389de90, 0x389df59, 0x4095ef0),
        (0x4095ef0, 0x409663c, 0x3fd5c20),
        (0x3fd5c20, 0x3fd5d14, 0x3fd9d20),
        (0x3fd9d20, 0x3fd9fca, 0x3cacee0),
        (0x3cacee0, 0x3cad112, 0x374fdf0),
        (0x374fdf0, 0x374febd, 0x3f4a640),
        (0x3f4a640, 0x3f4a6d1, 0x40c1080),
        (0x4042ae0, 0x4043157, 0x3f81d30),
        (0x3f81d30, 0x3f81df2, 0x389b9f0),
        (0x389b9f0, 0x389bab9, 0x41177d0),
        (0x41177d0, 0x4117f1c, 0x3fd57a0),
        (0x3fd57a0, 0x3fd5894, 0x411b270),
        (0x411b270, 0x411b51a, 0x3c83d70),
        (0x3c83d70, 0x3c83fa2, 0x3752a60),
        (0x3752a60, 0x3752b2d, 0x3f49640),
        (0x3f49640, 0x3f496d1, 0x3fd6200),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for parent, offset, text in [
        (0x3efb050, 0x3c06, 'spot_books'), (0x4042ae0, 0xa63, 'books'),
        (0x4042ae0, 0x1b02, 'perp_to_annotation'),
        (0x4095ef0, 0xbe4, 'halfs'), (0x41177d0, 0xbe4, 'halfs'),
        (0x40c1080, 0x1421, 'q'), (0x3fd6200, 0x1421, 'q'),
        (0x40c1080, 0x1579, 'z'), (0x3fd6200, 0x1579, 'z'),
    ]:
        site = parent + offset
        if not (any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(parent))):
            raise AssertionError()
        addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        if not (t.read(addr, len(text)) == text.encode()):
            raise AssertionError()
        print(hex(site), hex(addr), text)
    for a in CASES:
        if not ((a+0x70, 5, 'mov', 'edx, 0x88') in ins(a)):
            raise AssertionError()
        if not ((a+0xbe, 3, 'test', 'rbp, rbp') in ins(a)):
            raise AssertionError()
        if not ((a+0xc1, 6, 'je', hex(a+0x19d)) in ins(a)):
            raise AssertionError()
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
