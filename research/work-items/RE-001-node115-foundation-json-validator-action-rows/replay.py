"""RE-001. Compare the JSON validator action sequence visitor."""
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
START = 0x37716b0
CASES = {
    START: ('ValidatorL1VoteAction', 'ActionTracker', 'serde_json', 'visit_seq', 0x3c787b0, 0x3c788a1),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    START: [
        MEMCPY, 0x3f64390, 0x43bd0f0, 0x3da4490, 0x635de30, 0x3cb9810,
        0x79dce8, 0x46f3240, 0x635de30, RESUME, 0x36d05d0, 0x1680cab,
        0x36d25d0, RESUME, 0x1680cab,
    ],
}


def tags(t, obj):
    table = 0x6492b88
    for i, section in enumerate(obj.sections):
        if section['sh_size'] != 112 or sorted(obj.relocs.get(i, {})) != list(range(0, 112, 16)):
            continue
        data = obj.bytes(i)
        if any(struct.unpack_from('<Q', data, off+8)[0] != 1 for off in range(0, 112, 16)):
            continue
        names = []
        for off, (kind, sym, add) in sorted(obj.relocs[i].items()):
            if not ((kind, add) == (1, 0)):
                raise AssertionError()
            start = sym['st_value']
            name = obj.bytes(sym['st_shndx'])[start:start+1]
            if not (t.read(table+off+8, 8) == data[off+8:off+16]):
                raise AssertionError()
            if not (name == t.read(t.rel[table+off], 1)):
                raise AssertionError()
            names.append(name)
        if not (b''.join(names) == b'DQCPGOE'):
            raise AssertionError()
        if not (names[0] != t.read(t.rel[table+16], 1)):
            raise AssertionError()
        yield b''.join(names).decode()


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
        if r['type'] != 2 and value not in (MEMCPY, RESUME):
            if not (value in t.fde):
                raise AssertionError()
        bindings.append([hex(dest), hex(value)])
    return bindings


def compare(t, target, frames, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    defs, rows, functions = {}, {}, {}
    tables = []
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        tables.extend(tags(t, obj))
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
    if not (tables == ['DQCPGOE']):
        raise AssertionError()
    print('compiled and target tags', tables[0])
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
                helpers[hex(want)] = info
        names = census.demangle(names)
        for idx, operation in [(1, 'next_element_seed'), (2, 'grow_one'), (5, 'from_unique_rows'),
                               (3, 'Drop>::drop'), (10, 'drop_in_place'), (12, 'drop_in_place')]:
            if not (all(word in names[idx] for word in (operation, key, model))):
                raise AssertionError(names[idx])
        if not ('::<(' in names[10] and 'Vec<(' in names[12]):
            raise AssertionError()
        for addr in (0x43bd0f0, 0x3da4490, 0x3cb9810, 0x46f3240, 0x36d05d0, 0x36d25d0):
            if not (helpers[hex(addr)]['qualified']):
                raise AssertionError()
        if not (names[4] == names[8] == '_rjem_sdallocx'):
            raise AssertionError()
        if not ('custom' in names[7]):
            raise AssertionError()
        if not (names[9] == names[13] == '_Unwind_Resume'):
            raise AssertionError()
        if not ('panic_in_cleanup' in names[11] == names[14]):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map validator action sequence (model) ' + symbol,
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
        # Swap pair reader and collector, then confuse normal and panic cleanup.
        for idx, other in [(1, 0x3f76870), (5, 0x3cc5650), (3, 0x36d25d0), (10, 0x3da4490)]:
            if not (other in t.fde):
                raise AssertionError()
            wrong = bytearray(code)
            pos = rel[idx]['offset']
            struct.pack_into('<i', wrong, pos, other - a - pos - 4)
            if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected wrong destination', hex(other), 'at', hex(a+pos))
            else:
                raise AssertionError('accepted incorrect reader or collector')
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
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x402d190, 0x402d68d, 0x3c787b0),
        (0x402d190, 0x402d887, 0x3c787b0),
        (0x3c787b0, 0x3c788a1, START),
        (0x3c787b0, 0x3c789e2, 0x3727290),
        (0x3f64390, 0x3f644b4, 0x4730180),
        (0x3f64390, 0x3f6453e, 0x4050b60),
        (0x4730180, 0x4730206, 0x3fb9c00),
        (0x3727290, 0x372734f, 0x4730180),
        (0x3727290, 0x3727396, 0x3f49d00),
        (0x3f49d00, 0x3f49d97, 0x4050b60),
        (0x3727290, 0x3727491, 0x3cb9810),
        (0x3727290, 0x37274ea, 0x3da4490),
        (0x3da4490, 0x3da44c2, 0x3d94000),
        (0x3da4490, 0x3da44de, 0x3d92d40),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (START, 0x70, 'imul', 'rdi, rbx, 0x130'),
        (START, 0xb6, 'movabs', 'rax, 0x8000000000000001'),
        (START, 0xc3, 'je', '0x37718b6'),
        (START, 0x14f, 'je', '0x37718ec'),
        (START, 0x1f0, 'jne', '0x3771720'),
        (START, 0x27d, 'je', '0x3771960'),
        (0x43bd0f0, 0x2c, 'mov', 'r9d, 0x130'),
        (0x3da4490, 0x78, 'cmp', 'rax, 5'),
        (0x3da4490, 0x7c, 'je', '0x3da44bf'),
    ]:
        if not (any(p == a+off and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+off))
        print(hex(a+off), op, arg)
    md.detail = True
    inst, = [i for i in md.disasm(target.body(0x3fb9c00), 0x3fb9c00) if i.address == 0x3fb9ce6]
    if not (inst.mnemonic == 'lea' and 'rip' in inst.op_str):
        raise AssertionError()
    if not (inst.address + inst.size + inst.disp == 0x6492b88):
        raise AssertionError()
    print(hex(inst.address), 'loads tag table', hex(0x6492b88))
    for a, site, text in [
        (0x402d190, 0x402dd66, b'struct ValidatorL1VoteTracker with 4 elements'),
        (0x4050b60, 0x40518f6, b'struct ActionTracker with 4 elements'),
    ]:
        inst, = [i for i in md.disasm(target.body(a), a) if i.address == site]
        if not (inst.mnemonic == 'lea' and 'rip' in inst.op_str):
            raise AssertionError()
        dest = t.rel[inst.address + inst.size + inst.disp]
        if not (t.read(dest, len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(dest), text.decode())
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
