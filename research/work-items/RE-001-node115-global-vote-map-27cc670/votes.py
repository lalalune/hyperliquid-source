"""RE-001. Compare the lower JSON vote visitor against fresh row_reads builds.

Adapted from RE-001-node115-foundation-json-global-vote-rows/replay.py (MIT).
"""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

RESUME, MEMCPY = 0x63f0a50, 0x64df508
START = 0x27cc670
CASES = {
    START: ('VoteGlobalAction', 'ValueState', 'serde_json', 'visit_map', 0x2d97000, 0x2d97235),
}
TEXT = {0x5f7454: 'duplicate key'}
EXPECTED = {
    START: [
        MEMCPY, 0x1db9350, 0x2943460, 0x1dbbd70, 0x43bd0f0, 0x2d9b800,
        0x27811a0, 0x230d620, 0x2301c00, 0x635de30, 0x5f7454, 0x2e322d0,
        0x277b940, 0x1680cab, 0x27811a0, 0x1680cab, 0x277cc80, 0x1680cab,
        0x2301c00, 0x1680cab, 0x2305270, RESUME, 0x635de30, RESUME, 0x1680cab,
    ],
}


def tags(t, obj, section):
    table = 0x643f1a8
    data = obj.bytes(section)
    if not (data == t.read(table, 114 * 16)):
        raise AssertionError()
    entries = obj.relocs[section]
    if not (sorted(entries) == list(range(0, len(data), 16))):
        raise AssertionError()
    names = []
    for off in sorted(entries):
        kind, sym, add = entries[off]
        if not ((kind, add) == (1, 0)):
            raise AssertionError()
        size = struct.unpack_from('<Q', data, off + 8)[0]
        if not (1 <= size <= 3):
            raise AssertionError()
        start = sym['st_value']
        name = obj.bytes(sym['st_shndx'])[start:start+size]
        if not (name == t.read(t.rel[table + off], size)):
            raise AssertionError()
        names.append(name.decode('ascii'))
    if not (len(set(names)) == 114):
        raise AssertionError()
    # Equal-length slots can be exchanged without changing the raw table.
    if not (names[0].encode() != t.read(t.rel[table + 16], 1)):
        raise AssertionError()
    print('114 relocated tags in order', *names)
    return names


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
    defs, rows, functions, tables = {}, {}, {}, []
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for section, records in obj.relocs.items():
            if len(records) == 114 and len(obj.bytes(section)) == 114 * 16:
                tables.append(tags(t, obj, section))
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
    tag_list, = tables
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
        for slot, addr in [(4, 0x64e6850), (9, 0x64df4a0), (13, 0x64df4c0)]:
            if not (bindings[slot][0] == hex(addr)):
                raise AssertionError()
        for offset in [0, 0x50, 0xb1, 0x1ce, 0x225, 968]:
            altered = bytearray(code)
            altered[offset] ^= 1
            if not (not census.byte_progress.compare(body, altered, rel)['relocation_qualified']):
                raise AssertionError()
        if not (not census.byte_progress.compare(body, t.read(a-1, len(body)), rel)['relocation_qualified']):
            raise AssertionError()
        print('rejected six code mutations and earlier start')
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
                helpers[hex(want)] = info
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        if not (names[6] == names[14] and names[8] == names[18]):
            raise AssertionError()
        if not (all('drop_in_place' in names[i] for i in (6, 7, 8, 12, 16, 20))):
            raise AssertionError()
        if not (all(key in names[i] for i in (6, 7, 12, 16, 20))):
            raise AssertionError()
        if not (all(model in names[i] for i in (8, 12, 16, 20))):
            raise AssertionError()
        if not ('Vec<' in names[16] and model not in names[6] and key not in names[8]):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map global vote rows (model) ' + symbol,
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
        pos = rel[6]['offset']
        for idx in (7, 8, 12):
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
               variant_table=hex(0x643f1a8), variant_names=tag_list,
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x1f38bd0, 0x1f38f13, 0x2d97000),
        (0x1f38bd0, 0x1f391fd, 0x2d97000),
        (0x2d97000, 0x2d97235, START),
        (START, 0x27cc712, 0x2943460),
        (0x2943460, 0x2943548, 0x1df0720),
        (0x1df0720, 0x1df07cf, 0x287e450),
        (START, 0x27cc759, 0x1dbbd70),
        (0x1dbbd70, 0x1dbbe07, 0x1eaa1c0),
        (0x1eaa1c0, 0x1eaa474, 0x2d881c0),
        (0x1eaa1c0, 0x1eaa4d7, 0x2d7c2b0),
        (0x2d881c0, 0x2d883f5, 0x27b2760),
        (0x2d7c2b0, 0x2d7c4e5, 0x2799140),
        (0x27b2760, 0x27b28ca, 0x1e3e7c0),
        (0x2799140, 0x27992ba, 0x1e3e7c0),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))

    def lea(base, site):
        if not (any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(base))):
            raise AssertionError()
        return site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]

    if not (lea(0x287e450, 0x287e86b) == 0x643f1a8):
        raise AssertionError()
    for base, site, text in [
        (0x1f38bd0, 0x1f394a8, b'struct UniqueKeyState with 2 elements'),
        (0x1f38bd0, 0x1f39525, b'vts'),
        (0x1eaa1c0, 0x1eaa756, b'vks'),
        (0x1eaa1c0, 0x1eaab67, b'hvs'),
        (0x1eaa1c0, 0x1eaabf3, b'struct ValueState with 2 elements'),
    ]:
        addr = lea(base, site)
        value = t.rel.get(addr, addr)
        if not (t.read(value, len(text)) == text):
            raise AssertionError(hex(site))
        print(hex(site), hex(value), text.decode())
    for a, site, op, arg in [
        (START, 0x27cc6c0, 'imul', 'rdi, rbx, 0x130'),
        (START, 0x27cc721, 'cmp', 'rbx, 0x86'),
        (START, 0x27cc7e2, 'cmp', 'rbx, 0x87'),
        (START, 0x27cc805, 'cmp', 'rbx, 0x86'),
        (START, 0x27cc83e, 'jne', '0x27cc6c0'),
        (START, 0x27cc895, 'je', '0x27cc95c'),
        (0x2943460, 0x294355d, 'cmp', 'eax, 0x72'),
        (0x43bd0f0, 0x43bd11c, 'mov', 'r9d, 0x130'),
        (0x43bc590, 0x43bc5bc, 'mov', 'r9d, 0x20'),
        (0x43bc600, 0x43bc62c, 'mov', 'r9d, 0x14'),
        (0x2301c00, 0x2301c21, 'shl', 'rsi, 5'),
        (0x2301c00, 0x2301cb9, 'shl', 'rax, 2'),
        (0x2301c00, 0x2301cbd, 'lea', 'rsi, [rax + rax*4]'),
    ]:
        if not (any(p == site and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(site))
        print(hex(site), op, arg)
    for site, slot, pointee in [(0x27b2900, 0x64e68d8, 0x43bc600),
                                (0x279930f, 0x64e6620, 0x43bc590)]:
        if not (t.read(site, 6) == b'\xff\x15' + struct.pack('<i', slot-site-6)):
            raise AssertionError()
        if not (t.rel[slot] == pointee):
            raise AssertionError()
        print(hex(site), hex(slot), hex(pointee))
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
    # Equal source does not imply interchangeable target bodies.
    upper = 0x3739a70
    lower = json.loads(first[1])['windows'][0]
    rel = lower['relocations']
    if not (census.byte_progress.compare(first[0], target.body(upper), rel)['relocation_qualified']):
        raise AssertionError()
    if not (target.body(upper) != target.body(START)):
        raise AssertionError()
    try:
        resolve(t, START, target.body(upper), rel)
    except AssertionError:
        print('rejected exchanged upper body', hex(upper))
    else:
        raise AssertionError('upper accepted')

    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls')
