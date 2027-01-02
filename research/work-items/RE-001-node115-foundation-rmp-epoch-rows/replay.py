"""RE-001. Compare the CValidator reader and test a same-size UserUsd candidate."""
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
PANIC = 0x1680cab
VALIDATOR, VOTES = 0x3766880, 0x37647b0
EXPECTED = [ALLOC, ERR, 0x7c94ba, 0x2f660a0, 0x3202bc0, 0x43bbb80, 0x3cb3560,
            0x3da48c0, FREE, DUP, CUSTOM, FREE, RESUME, 0x36cf1e0, PANIC,
            0x36d0d80, RESUME, PANIC]
TEXT = {0x7c94ba: 'CValidator', DUP: 'duplicate key'}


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
    for r, expected in zip(rel, EXPECTED, strict=True):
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
                if 'ValidatorState' in symbol:
                    if not ('CValidator' in symbol):
                        raise AssertionError()
                    a = VALIDATOR
                elif 'UserUsd' in symbol:
                    a = VOTES
                elif 'EpochDelegation' in symbol:
                    a = 0x3757280
                else:
                    continue
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    pool, windows = bytearray(), []
    diagnostics = {}
    for a in (VOTES, 0x3757280):
        obj, fn = rows[a]
        code, body = target.body(a), fn[1]
        if not (len(code) == len(body)):
            raise AssertionError()
        fields = census.rows_for(fn)
        for field in fields:
            field.pop('symbol')
        metrics = census.byte_progress.compare(body, code, fields)
        diffs = metrics['non_relocation_difference_offsets']
        print('control', hex(a), len(body), metrics['raw_equal_bytes'], diffs[:32])
        diagnostics[hex(a)] = dict(symbol=census.demangle([fn[0]])[0], compiled=digest(body),
                                   captured=digest(code), fields=fields, **metrics)
        if a == VOTES:
            if not (not metrics['relocation_qualified'] and diffs[0] == 0x358):
                raise AssertionError()
            if not (body[0x358:0x35c] == bytes.fromhex('4883c720')):
                raise AssertionError()
            print('cleanup +0x358', body[0x358:0x360].hex(), code[0x358:0x360].hex())
        else:
            if not (metrics['relocation_qualified']):
                raise AssertionError()
    a, caller, site, model = VALIDATOR, 0x30e1030, 0x30e1165, 'ValidatorState'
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
    for (_, kind, sym, _), want, r in zip(fn[2], EXPECTED, rel, strict=True):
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
    if not (len(windows) == 1):
        raise AssertionError()
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows, unregistered=diagnostics)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, off, child in [
        (0x30e1030, 0x135, VALIDATOR), (VALIDATOR, 0x151, 0x3202bc0),
        (0x3202bc0, 0x288, 0x30a2c10), (0x3202bc0, 0x8d9, 0x30a2c10),
        (0x30a2c10, 0x135, 0x3757280), (0x3757280, 0x171, 0x305a800),
        (VALIDATOR, 0x3a5, 0x3da48c0), (0x3da48c0, 0xe6, 0x3904b80),
        (0x31e67c0, 0x135, VOTES), (VOTES, 0x112, 0x329c120),
        (VOTES, 0x147, 0x333a320), (VOTES, 0x36d, 0x3d89580),
        (VOTES, 0x3dc, 0x36d2630), (VOTES, 0x3fc, 0x3d89580),
        (0x333a320, 0x2ce, 0x33194c0), (0x333a320, 0x3b7, 0x33194c0),
        (0x333a320, 0x205, 0x318d340), (0x333a320, 0x9b3, 0x318d340),
        (0x33194c0, 0x135, 0x372bc00), (0x318d340, 0x135, 0x373eb20),
    ]:
        if not ((parent + off, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError()
        print(hex(parent+off), 'calls', hex(child))
    for parent, off, text in [
        (0x3202bc0, 0xaec, 'total_delegated'), (0x3202bc0, 0xe3e, 'delegator_to_epoch_delegation'),
        (0x372bc00, 0xb5, 'BridgeValidator'), (0x373eb20, 0xbd, 'CValidator'),
        (0x329c120, 0x10c5, 'user'), (0x329c120, 0x1648, 'usd'),
        (0x333a320, 0x7e3, 'vks'), (0x333a320, 0xac9, 'hvs'),
    ]:
        site = parent + off
        if not (any(p == site and m == 'lea' and 'rip' in op for p, _, m, op in ins(parent))):
            raise AssertionError()
        addr = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        if not (t.read(addr, len(text)) == text.encode()):
            raise AssertionError()
        print(hex(site), hex(addr), text)
    for a, stride, grow, skip in [(VALIDATOR, 64, 0x43bbb80, 0x55), (VOTES, 96, 0x43bbdb0, 0x26a)]:
        if not (any(m == 'cmp' and op == 'ebx, ' + hex((1 << 20) // stride)
                   for _, _, m, op in ins(a))):
            raise AssertionError()
        if not (any(p == a+0x30 and m == 'je' and op == hex(a+skip) for p, _, m, op in ins(a))):
            raise AssertionError()
        if not ((grow + 0x2c, 6, 'mov', 'r9d, ' + hex(stride)) in ins(grow)):
            raise AssertionError()
        print(hex(a), stride, (1 << 20) // stride)
    if not ((0x372bcaa, 5, 'mov', 'ecx, 0xf') in ins(0x372bc00)):
        raise AssertionError()
    if not ((0x373ebd2, 5, 'mov', 'ecx, 0xa') in ins(0x373eb20)):
        raise AssertionError()
    if not ((0x36d263c, 3, 'mov', 'rsi, qword ptr [rdi]') in ins(0x36d2630)):
        raise AssertionError()
    if not ((0x3d8958c, 4, 'mov', 'rsi, qword ptr [rdi + 0x20]') in ins(0x3d89580)):
        raise AssertionError()
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()

def voter_control(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    visitors = [f for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')
                for f in census.Obj(p).funcs if '4Rows' in f[0] and 'visit_map' in f[0]]
    outer, = [f for f in visitors if 'UserUsd' in f[0]]
    if not ('BridgeValidator' in outer[0] and 'CValidator' in outer[0]):
        raise AssertionError()
    result = census.byte_progress.compare(outer[1], target.body(VOTES), census.rows_for(outer))
    if not (result['non_relocation_difference_offsets'] == [856, 857, 859, 860, 861, 862, 863]):
        raise AssertionError()
    print('named voters', digest(outer[1]), result['raw_equal_bytes'],
          result['non_relocation_difference_offsets'])
    for name, a in [('BridgeValidator', 0x372bc00), ('CValidator', 0x373eb20)]:
        fn, = [f for f in visitors if name in f[0] and 'ValidatorState' not in f[0]
               and 'UserUsd' not in f[0]]
        body, code = fn[1], target.body(a)
        print(name, hex(a), digest(body), len(body), len(code))
        if name == 'BridgeValidator':
            if not ((len(body), len(code)) == (677, 678)):
                raise AssertionError()
        else:
            if not (len(body) == len(code) == 754):
                raise AssertionError()
            result = census.byte_progress.compare(body, code, census.rows_for(fn))
            if not (result['relocation_qualified']):
                raise AssertionError()
            print('nested CValidator', result['raw_equal_bytes'],
                  result['non_relocation_difference_offsets'][:12])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--voters', type=Path, required=True)
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    voter_control(target, args.voters)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] == VALIDATOR:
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
