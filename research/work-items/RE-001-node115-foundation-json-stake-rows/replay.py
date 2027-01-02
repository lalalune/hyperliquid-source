"""RE-001. Check JSON stake and deployer map visitors."""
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
START = 0x375ad90
TEXT = {0x79dce8: 'duplicate key'}
DEPLOY = 0x3738f60
EXPECTED = {START: [
    0x3f479f0, 0x3f4c9b0, 0x3f4b3a0, 0x43bc0c0, 0x3d833b0, 0x635de30,
    0x3cba0a0, 0x79dce8, 0x46f3240, 0x36df980, 0x1680cab, 0x3d833b0,
    0x635de30, 0x63f0a50, 0x1680cab, 0x36d0c20, 0x63f0a50, 0x1680cab,
], DEPLOY: [
    0x3f479f0, 0x420da50, 0x3f491c0, 0x43bc210, 0x3d86960, 0x635de30,
    0x3cb6f00, 0x79dce8, 0x46f3240, 0x36e0260, 0x1680cab, 0x3d86960,
    0x635de30, 0x63f0a50, 0x1680cab, 0x36d3f50, 0x63f0a50, 0x1680cab,
]}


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
            if '4Rows' in symbol and 'visit_map' in symbol:
                for key in ('Round', 'UserUsd', 'Address'):
                    if key in symbol:
                        if not (key not in rows):
                            raise AssertionError()
                        rows[key] = obj, fn
    # A second concrete instantiation for an already covered body.
    usd = rows['UserUsd'][1]
    prior = census.byte_progress.compare(usd[1], target.body(0x372f860), census.rows_for(usd))
    if not (prior['relocation_qualified']):
        raise AssertionError()
    print('uncredited UserUsd', digest(usd[1]), prior['raw_equal_bytes'], len(usd[1]))
    pool, windows = bytearray(), []
    for a, key, model, caller, site in [
        (DEPLOY, 'Address', 'DeployerState', 0x3c703a0, 0x3c705d2),
        (START, 'Round', 'CValidatorStakes', 0x3ca5220, 0x3ca5452),
    ]:
        obj, fn = rows[key]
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
                            dependency=None, symbol='JSON L1Map rows (model) ' + symbol,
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

    for parent, site, dest in [
        (0x3ca5220, 0x3ca5452, START),
        (0x3c703a0, 0x3c705d2, DEPLOY),
        (DEPLOY, DEPLOY + 0xf6, 0x420da50),
        (DEPLOY, DEPLOY + 0x12f, 0x3f491c0),
        (0x3f491c0, 0x3f49257, 0x4102fb0),
        (0x420da50, 0x420db07, 0x3fbc280),
        (START, 0x375ae72, 0x3f4c9b0),
        (START, 0x375ae84, 0x3f4b3a0),
        (0x3f4b3a0, 0x3f4b431, 0x40d3500),
        (0x3763390, 0x37634ae, 0x33a7340),
    ]:
        if not ((site, 5, 'call', hex(dest)) in ins(parent)):
            raise AssertionError()
        print(hex(site), 'calls', hex(dest))
    for site, operand in [(0x3f4c9db, 'al, 0x2f'), (0x3f4c9df, 'al, 0x39'),
                          (0x3f4ca06, 'byte ptr [rcx + rax], 0x22')]:
        if not (any(p == site and m == 'cmp' and op == operand for p, _, m, op in ins(0x3f4c9b0))):
            raise AssertionError()
    for name, json_off, msg_off in [('validator_to_stake', 0x76e, 0xc1a),
                                    ('hv', 0xc51, 0x1bfb), ('max_n_validators', 0xf87, 0x1cca)]:
        for base, off in [(0x40d3500, json_off), (0x33a7340, msg_off)]:
            site = base + off
            if not (any(p == site and m == 'lea' and 'rip' in op for p, _, m, op in ins(base))):
                raise AssertionError()
            dest = site + 7 + struct.unpack('<i', t.read(site + 3, 4))[0]
            if not (t.read(dest, len(name)) == name.encode()):
                raise AssertionError()
            print(hex(site), hex(dest), name)
    if not (any(m == 'mov' and op == 'r9d, 0x50' for _, _, m, op in ins(0x43bc0c0))):
        raise AssertionError()
    if not ((0x3d833bc, 4, 'mov', 'rax, qword ptr [rdi + 0x18]') in ins(0x3d833b0)):
        raise AssertionError()
    if not ((0x36df98c, 4, 'mov', 'rax, qword ptr [rdi + 0x10]') in ins(0x36df980)):
        raise AssertionError()
    for name, off, rmp_off in [('at', 0xc48, 0xdbf), ('ndo', 0xc92, 0x1057),
                               ('vnm', 0x8d5, 0x10ce), ('a', 0xd49, 0x11c2),
                               ('sd', 0x13c6, 0x1e73), ('OutcomeDeployer', None, 0x14e)]:
        parents = [(0x4102fb0, off), (0x32b1830, rmp_off)] if off else [(0x373f550, rmp_off)]
        for base, delta in parents:
            site = base + delta
            if not (any(p == site and m == 'lea' and 'rip' in op for p, _, m, op in ins(base))):
                raise AssertionError()
            dest = site + 7 + struct.unpack('<i', t.read(site + 3, 4))[0]
            if not (t.read(dest, len(name)) == name.encode()):
                raise AssertionError()
            print(hex(site), hex(dest), name)
    if not (any(m == 'mov' and op == 'r9d, 0x68' for _, _, m, op in ins(0x43bc210))):
        raise AssertionError()
    if not ((0x3d8696c, 4, 'mov', 'rsi, qword ptr [rdi + 0x18]') in ins(0x3d86960)):
        raise AssertionError()
    if not ((0x36e026c, 3, 'mov', 'rsi, qword ptr [rdi]') in ins(0x36e0260)):
        raise AssertionError()
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


def control(target, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    fn, = [f for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')
           for f in census.Obj(p).funcs
           if all(s in f[0] for s in ('4Rows', 'visit_map', 'CValidatorStakes', 'Round'))]
    if not (len(fn[1]) == len(target.body(START))):
        raise AssertionError()
    r = census.byte_progress.compare(fn[1], target.body(START), census.rows_for(fn))
    if not (not r['relocation_qualified']):
        raise AssertionError()
    print('without drops', digest(fn[1]), r['raw_equal_bytes'], r['non_relocation_difference_offsets'][:12])
    other, = [f for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')
              for f in census.Obj(p).funcs
              if all(s in f[0] for s in ('4Rows', 'visit_map', 'DeployerState', 'Address'))]
    print('without drops deployer', digest(other[1]), len(other[1]), len(target.body(DEPLOY)))
    if len(other[1]) == len(target.body(DEPLOY)):
        result = census.byte_progress.compare(other[1], target.body(DEPLOY), census.rows_for(other))
        if not (not result['relocation_qualified'] and result['raw_equal_bytes'] == 536):
            raise AssertionError()
        print('raw', result['raw_equal_bytes'], result['non_relocation_difference_offsets'][:12])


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
        if f['start'] in EXPECTED:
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
