"""RE-001. Compare four L1Map visitors and distinguish row and value cleanup."""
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
VOTES = 0x37647b0
# Key, value, direct caller, row size, zero-size branch, destination, growth.
CASES = {
    0x373f550: ('OutcomeDeployer', 'DeployerState', 0x33412e0, 104, 0x33, 0x55, 0x43bc210),
    0x3763390: ('Round', 'CValidatorStakes', 0x3126320, 80, 0x2b, 0x1fd, 0x43bc0c0),
    VOTES: ('UserUsd', 'ValueState', 0x31e67c0, 96, 0x30, 0x26a, 0x43bbdb0),
    0x3764c00: ('L1TxHash', 'Proposal', 0x322d850, 160, 0x30, 0x2ef, 0x43bc8a0),
}
TEXT = {0x7c86b3: 'OutcomeDeployer', 0x7d3b21: 'Round', 0x459370: 'L1TxHash', 0x79dce8: 'duplicate key'}
EXPECTED = {
    0x3763390: [
        0x6355830, 0x7d3b21, 0x2f4f140, 0x33a7340, 0x43bc0c0, 0x3cba0a0, 0x3d833b0, 0x635de30,
        0x79dce8, 0x30466c0, 0x141e264, 0x36df980, 0x1680cab, 0x3d833b0, 0x635de30, 0x63f0a50,
        0x1680cab, 0x36d0c20, 0x63f0a50, 0x1680cab,
    ],
    0x37647b0: [
        0x6355830, 0x329c120, 0x333a320, 0x43bbdb0, 0x3cb3740, 0x3d89580, 0x635de30, 0x79dce8,
        0x30466c0, 0x141e264, 0x36d2630, 0x1680cab, 0x3d89580, 0x635de30, 0x63f0a50, 0x1680cab,
        0x36d6720, 0x63f0a50, 0x1680cab,
    ],
    0x373f550: [
        0x6355830, 0x141e264, 0x7c86b3, 0x2f59670, 0x32b1830, 0x43bc210, 0x3cb6f00, 0x3d86960,
        0x635de30, 0x79dce8, 0x30466c0, 0x36e0260, 0x1680cab, 0x3d86960, 0x635de30, 0x63f0a50,
        0x1680cab, 0x36d3f50, 0x63f0a50, 0x1680cab,
    ],
    0x3764c00: [
        0x6355830, 0x64df508, 0x459370, 0x2f52fa0, 0x30c6800, 0x43bc8a0, 0x3cba660, 0x3d95770,
        0x635de30, 0x79dce8, 0x30466c0, 0x141e264, 0x36dc730, 0x1680cab, 0x3d95770, 0x635de30,
        0x63f0a50, 0x1680cab, 0x36cee50, 0x63f0a50, 0x1680cab,
    ],
}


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
        if r['type'] != 2 and value not in (MEMCPY, RESUME):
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
                for a, (key, model, *_) in CASES.items():
                    if key in symbol and model in symbol:
                        if not (a not in rows):
                            raise AssertionError()
                        rows[a] = obj, fn
    if not (rows.keys() == CASES.keys()):
        raise AssertionError()
    pool, windows = bytearray(), []
    for a, (key, model, caller, *_) in CASES.items():
        site = caller + 0x135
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
                helpers[hex(want)] = info
        names = census.demangle(names)
        if not (any('from_unique_rows' in n and model in n for n in names)):
            raise AssertionError()
        if not (any('grow_one' in n and model in n for n in names)):
            raise AssertionError()
        drops = [(i, name) for i, name in enumerate(names) if 'drop_in_place' in name]
        if not (len(drops) == 4):
            raise AssertionError(drops)
        row, value, again, vector = drops
        if not (row[1] == again[1] and key in row[1] and model in row[1]):
            raise AssertionError()
        if not (key not in value[1] and model in value[1]):
            raise AssertionError()
        if not ('Vec<' in vector[1] and key in vector[1]):
            raise AssertionError()
        if not (EXPECTED[a][row[0]] == EXPECTED[a][again[0]] != EXPECTED[a][value[0]]):
            raise AssertionError()
        print('row/value/vector', *(hex(EXPECTED[a][idx]) for idx, _ in (row, value, vector)))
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
        for dest, info in helpers.items():
            print('helper', dest, info['compiled'], info['target'], info.get('qualified'), info.get('raw'))
        # A valid but incorrect function entry is a stronger substitution than a bit flip.
        wrong = bytearray(code)
        pos = rel[row[0]]['offset']
        struct.pack_into('<i', wrong, pos, EXPECTED[a][value[0]] - a - pos - 4)
        if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            resolve(t, a, wrong, rel)
        except AssertionError:
            print('rejected value destructor in row loop', hex(a+pos))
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

    for parent, off, child in [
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
        (0x32b1830, 0xdbf, 'at'), (0x32b1830, 0x1057, 'ndo'), (0x32b1830, 0x10ce, 'vnm'),
        (0x32b1830, 0x11c2, 'a'), (0x32b1830, 0x1e73, 'sd'),
        (0x30c6800, 0xdf5, 'title'), (0x30c6800, 0x1640, 'votes'), (0x30c6800, 0x17cf, 'quorum'),
        (0x33a7340, 0xc1a, 'validator_to_stake'), (0x33a7340, 0x1bfb, 'hv'),
        (0x33a7340, 0x1cca, 'max_n_validators'),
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
    for a, (_, _, caller, stride, branch, skip, grow) in CASES.items():
        if not ((caller+0x135, 5, 'call', hex(a)) in ins(caller)):
            raise AssertionError()
        if not (any(m == 'cmp' and op.endswith(', ' + hex((1 << 20) // stride))
                   for _, _, m, op in ins(a))):
            raise AssertionError()
        if not (any(p == a+branch and m == 'je' and op == hex(a+skip) for p, _, m, op in ins(a))):
            raise AssertionError()
        if not (any(m == 'mov' and op == 'r9d, ' + hex(stride) for _, _, m, op in ins(grow))):
            raise AssertionError()
        print(hex(caller+0x135), 'calls', hex(a), 'stride', stride, 'cap', (1 << 20) // stride)
    if not ((0x372bcaa, 5, 'mov', 'ecx, 0xf') in ins(0x372bc00)):
        raise AssertionError()
    if not ((0x373ebd2, 5, 'mov', 'ecx, 0xa') in ins(0x373eb20)):
        raise AssertionError()
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    for row, value, offset, register, field, delta in [
        (0x3d86960, 0x36e0260, 12, 'rsi', 0, 24),
        (0x3d833b0, 0x36df980, 12, 'rax', 16, 8),
        (0x3d89580, 0x36d2630, 12, 'rsi', 0, 32),
        (0x3d95770, 0x36dc730, 10, 'rsi', 0, 32),
    ]:
        for start, disp in [(row, field+delta), (value, field)]:
            operand = register + ', qword ptr [rdi' + (f' + {disp:#x}' if disp else '') + ']'
            if not ((start+offset, 4 if disp else 3, 'mov', operand) in ins(start)):
                raise AssertionError()
            print(hex(start+offset), 'mov', operand)


def control(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    visitors = [f for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')
                for f in census.Obj(p).funcs if '4Rows' in f[0] and 'visit_map' in f[0]]
    for a, (key, model, *_) in CASES.items():
        fn, = [f for f in visitors if key in f[0] and model in f[0]]
        body, code = fn[1], target.body(a)
        print('without retained drops', hex(a), digest(body), len(body), len(code))
        if len(body) == len(code):
            r = census.byte_progress.compare(body, code, census.rows_for(fn))
            if not (not r['relocation_qualified']):
                raise AssertionError()
            print('raw', r['raw_equal_bytes'], 'first offsets', r['non_relocation_difference_offsets'][:8])
        else:
            if not (len(body) == len(code) + 16):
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
