"""RE-001. Compare the JSON Token / TokenGenesis rows visitor."""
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
START = 0x37486a0
CASES = {
    START: ('Token', 'TokenGenesis', 'serde_json', 'visit_map', 0x3c9f150, 0x3c9f382),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    START: [
        0x3f479f0, 0x3f4ca70, 0x3f48e00, 0x43bbdb0, 0x3d95e10, 0x635de30,
        0x3cb2b50, 0x79dce8, 0x46f3240, 0x36de6d0, 0x1680cab, 0x3d95e10,
        0x635de30, RESUME, 0x1680cab, 0x36cf3e0, RESUME, 0x1680cab,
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
        names = census.demangle(names)
        if not ('has_next_key' in names[0]):
            raise AssertionError()
        if not ('MapKey' in names[1] and 'deserialize_u64' in names[1]):
            raise AssertionError()
        if not ('next_value_seed' in names[2] and model in names[2]):
            raise AssertionError()
        for idx, operation in [(3, 'grow_one'), (6, 'from_unique_rows'),
                               (4, 'drop_in_place'), (9, 'drop_in_place'), (15, 'drop_in_place')]:
            if not (all(word in names[idx] for word in (operation, model))):
                raise AssertionError(names[idx])
        if not (names[4] == names[11] and '::<(alt_state_decode::Token,' in names[4]):
            raise AssertionError()
        if not (names[9].endswith('::<alt_state_decode::exch::TokenGenesis>')):
            raise AssertionError()
        if not ('Vec<(alt_state_decode::Token,' in names[15]):
            raise AssertionError()
        if not (names[5] == names[12] == '_rjem_sdallocx'):
            raise AssertionError()
        if not ('custom' in names[8]):
            raise AssertionError()
        if not (names[13] == names[16] == '_Unwind_Resume'):
            raise AssertionError()
        if not ('panic_in_cleanup' in names[10] == names[14] == names[17]):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map Token / TokenGenesis rows (model) ' + symbol,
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
        # Swap value seed and collector, then confuse normal and panic cleanup.
        for idx, other in [(2, 0x3f4ba40), (6, 0x3cb53f0), (4, 0x36de6d0), (9, 0x3d95e10)]:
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
        (0x406a900, 0x406b3b5, 0x3c9f150),
        (0x406a900, 0x406cd09, 0x3c9f150),
        (0x3c9f150, 0x3c9f382, START),
        (0x3c9f150, 0x3c9f241, 0x3793390),
        (0x3f48e00, 0x3f48e97, 0x40149d0),
        (0x3f6a610, 0x3f6a787, 0x40149d0),
        (0x3793390, 0x379353d, 0x3d95e10),
        (0x3793390, 0x3793590, 0x3cb2b50),
        (0x3793390, 0x37935f5, 0x36de6d0),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (START, 0xd9, 'je', '0x374880f'),
        (START, 0xe4, 'jne', '0x3748867'),
        (START, 0xf9, 'jne', '0x3748814'),
        (START, 0x10e, 'je', '0x374880f'),
        (START, 0x15b, 'jne', '0x3748700'),
        (START, 0x1ee, 'je', '0x37488bb'),
        (0x43bbdb0, 0x2c, 'mov', 'r9d, 0x60'),
        (0x3d95e10, 0xc, 'mov', 'rsi, qword ptr [rdi + 8]'),
        (0x36de6d0, 0xc, 'mov', 'rsi, qword ptr [rdi]'),
    ]:
        if not (any(p == a+off and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+off))
        print(hex(a+off), op, arg)
    md.detail = True
    for a, site, text in [
        (0x406a900, 0x406bb65, b'struct SpotClearinghouse with 14 elements'),
        (0x40149d0, 0x40155bd, b'struct TokenGenesis with 3 elements'),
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
