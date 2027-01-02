"""RE-001. Resolve two Hint key paths and a three-arm StakingLink reader on #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild, unwind

ALLOC, FREE, ERR = 0x6355830, 0x635de30, 0x141e264
DUP, CUSTOM, RESUME = 0x79dce8, 0x30466c0, 0x63f0a50
HINT = [0x45a0d8, 0x648b458, 0x2f35320, 0x43bbe20]
CALLERS = {
    0x37341d0: (0x3201a60, 0x3201b95, 'UnvalidatedKeyword'),
    0x3738310: (0x32c00d0, 0x32c0205, 'StakingLink'),
    0x373b610: (0x3344890, 0x33449c5, 'String'),
}


def tail(builder, drop):
    return [builder, FREE, FREE, FREE, DUP, CUSTOM, ERR, FREE, drop, RESUME, drop, RESUME]


EXPECTED = {
    0x37341d0: [ALLOC, 0x7d2c34, 0x2f625f0, *HINT, *tail(0x3cc3040, 0x36d2230)],
    0x3738310: [ALLOC, 0x45a0ec, 0x2f660a0, 0x7db4b0, 0x6491e68, 0x2f3c870,
                0x43bc7c0, 0x3cc50f0, FREE, DUP, CUSTOM, ERR, FREE, RESUME],
    0x373b610: [ALLOC, 0x3220210, *HINT, *tail(0x3cbdc00, 0x36d00e0)],
}
TEXT = {0x45a0d8: 'Hint', 0x7d2c34: 'UnvalidatedKeyword', 0x7db4b0: 'StakingLink',
        0x45a0ec: 'User', DUP: 'duplicate key'}
TABLE = {0x648b458: 'dateTime date string shortString hlPerp uInt uDecimal'.split(),
         0x6491e68: 'Requested TradingUser StakingUser'.split()}


def check_constant(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, size = obj.referent(sym, 0)
    if dest in TEXT:
        expected = TEXT[dest].encode()
        if not (obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))):
            raise AssertionError()
        return TEXT[dest]
    variants = TABLE[dest]
    if not (size == len(variants) * 16 and off == 0):
        raise AssertionError()
    if not (set(obj.relocs[i]) == set(range(0, size, 16))):
        raise AssertionError()
    for j, variant in enumerate(variants):
        pos = j * 16
        kind, item, add = obj.relocs[i][pos]
        if not (kind == 1):
            raise AssertionError()
        idx, start, _ = obj.referent(item, add)
        length = struct.unpack_from('<Q', obj.bytes(i), pos + 8)[0]
        if not (t.read(dest + pos + 8, 8) == struct.pack('<Q', length)):
            raise AssertionError()
        if not (obj.bytes(idx)[start:start+length] == variant.encode() == t.read(t.rel[dest+pos], length)):
            raise AssertionError()
    return variants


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
            if '4Rows' in symbol and 'visit_map' in symbol:
                a, = [a for a, (_, _, model) in CALLERS.items() if model in symbol]
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    pool, windows = bytearray(), []
    for a, (caller, site, model) in CALLERS.items():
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
                info = dict(compiled=len(candidate), target=len(actual))
                if len(candidate) == len(actual):
                    metrics = census.byte_progress.compare(candidate, actual, census.rows_for(helper))
                    info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
                helpers[hex(want)] = info
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='MessagePack L1Map rows ' + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants)
        print('direct helper checks', helpers)
        table = next(x for x in constants if int(x, 16) in TABLE)
        base = int(table, 16)
        index = EXPECTED[a].index(base)
        entry = fn[2][index][2]
        original = t.rel[base]
        try:
            t.rel[base] = t.rel[base+16]
            check_constant(t, defs, obj, entry, base)
        except AssertionError:
            pass
        else:
            raise AssertionError('accepted swapped variant pointer')
        finally:
            t.rel[base] = original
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
    if not (len({w['body_sha256'] for w in windows}) == 3):
        raise AssertionError()
    # Main already owns the bare String case. Keep it only as the wrapper control.
    control = windows.pop()
    if not (control['start'] == 0x373b610):
        raise AssertionError()
    del pool[control['offset']:]
    print('control only', hex(control['start']), control['body_sha256'], control['target_body_sha256'])
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for a, (caller, site, model) in CALLERS.items():
        if not ((site, 5, 'call', hex(a)) in ins(caller)):
            raise AssertionError()
        stride = 41 if model == 'StakingLink' else 32
        if not (any(m == 'cmp' and op.endswith(', ' + hex((1 << 20) // stride))
                   for _, _, m, op in ins(a))):
            raise AssertionError()
        grow = 0x43bc7c0 if stride == 41 else 0x43bbe20
        if not ((grow + 0x2c, 6, 'mov', 'r9d, ' + hex(stride)) in ins(grow)):
            raise AssertionError()
        if stride == 32:
            load, call = (0x2db, 0x307) if model == 'UnvalidatedKeyword' else (0x2ca, 0x2f7)
            if not ((a+call, 3, 'call', 'r15') in ins(a)):
                raise AssertionError()
            if not (any(p == a+load and m == 'mov' and op.startswith('r15, qword ptr [rip')
                       for p, _, m, op in ins(a))):
                raise AssertionError()
            if not (a+load+7 + struct.unpack('<i', t.read(a+load+3, 4))[0] == 0x64df4a0):
                raise AssertionError()
            if not (t.rel[0x64df4a0] == FREE):
                raise AssertionError()
        print(hex(site), 'calls', hex(a), 'stride', stride, 'capacity cap', (1 << 20) // stride)
    if not ((0x2f6262c, 5, 'call', '0x3220210') in ins(0x2f625f0)):
        raise AssertionError()
    for off, reader, field, name in [
        (0x1b6, 0x30a8750, 'staking_user', 'TradingUser'),
        (0x1f3, 0x31311b0, 'staking_user', 'Requested'),
        (0x1fa, 0x338e710, 'trading_user', 'StakingUser'),
    ]:
        if not ((0x2f3c870+off, 5, 'call', hex(reader)) in ins(0x2f3c870)):
            raise AssertionError()
        for delta, text in [(0x1327, field), (0x1557, f'struct variant StakingLink::{name} with 1 element')]:
            site = reader + delta
            if not (any(p == site and m == 'lea' and 'rip' in op for p, _, m, op in ins(reader))):
                raise AssertionError()
            addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
            value = t.rel.get(addr, addr)
            if not (t.read(value, len(text)) == text.encode()):
                raise AssertionError()
            print(hex(site), hex(value), text)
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
        if f['start'] in CALLERS:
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
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode, table and binding controls')
