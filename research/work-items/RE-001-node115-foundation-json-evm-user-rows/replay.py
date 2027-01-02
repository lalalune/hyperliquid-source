"""RE-001. Compare the JSON EVM user map visitor."""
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
START = 0x3758b60
CASES = {
    START: ('User', 'EvmUserState', 'serde_json', 'visit_map', 0x3c75790, 0x3c759d6),
}
TEXT = {0x79dce8: 'duplicate key'}
SLOTS = {START: 0x64e6638}
EXPECTED = {
    START: [0x3f479f0, 0x421a240, 0x3f4a880, 0x43bbe90, 0x3cbf7f0,
            0x635de30, 0x79dce8, 0x46f3240, 0x635de30, RESUME]
}


def select(symbol):
    if '4Rows' in symbol and ('visit_map' in symbol or 'visit_seq' in symbol):
        name, = census.demangle([symbol])
        for a, (key, model, wire, method, *_) in CASES.items():
            if name.startswith(f'<row_reads::Rows<alt_state_decode::{key},') and all(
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
        if len(bindings) == 3:
            if not (dest == SLOTS[a]):
                raise AssertionError()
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
    # The harness also emits the same value under a second key.
    for a, (key, model, *_) in CASES.items():
        other = 'CValidator'
        choices = [f for sym, fs in functions.items() if '4Rows' in sym and 'visit_map' in sym
                   and 'serde_json' in sym and model in sym and
                   census.demangle([sym])[0].startswith(f'<row_reads::Rows<alt_state_decode::{other},')
                   for f in fs]
        wrong, = choices
        if not (len(wrong[1]) != len(target.body(a))):
            raise AssertionError()
        print('wrong key', other, model, len(wrong[1]), 'expected', len(target.body(a)))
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
                if want == EXPECTED[a][2]:
                    if not (info['qualified']):
                        raise AssertionError()
                    value_field, = [edge for edge in helper[2] if edge[0] == 0x8e]
                    if not (value_field[1] == 4 and value_field[3] == -4):
                        raise AssertionError()
                    value_symbol = value_field[2].name
                    reader_name, = census.demangle([value_symbol])
                    if not ('deserialize_struct' in reader_name and model in reader_name):
                        raise AssertionError()
                    dest = want + 0x92 + struct.unpack_from('<i', actual, 0x8e)[0]
                    if not (dest == 0x3fdede0):
                        raise AssertionError()
                    info['reader'] = reader_name
                    info['reader_va'] = hex(dest)
                    if value_symbol in functions:
                        inner = functions[value_symbol][0]
                        node = target.body(dest)
                        check = dict(compiled=len(inner[1]), target=len(node),
                                     compiled_sha256=digest(inner[1]), target_sha256=digest(node))
                        if len(inner[1]) == len(node):
                            cmp = census.byte_progress.compare(inner[1], node, census.rows_for(inner))
                            check.update(qualified=cmp['relocation_qualified'], raw=cmp['raw_equal_bytes'])
                        helpers[hex(dest)] = check
                helpers[hex(want)] = info
        names = census.demangle(names)
        if not ('from_unique_rows' in names[4] and model in names[4]):
            raise AssertionError()
        if not ('grow_one' in names[3] and model in names[3]):
            raise AssertionError()
        if not ('has_next_key' in names[0] and 'MapKey' in names[1] and key in names[1]):
            raise AssertionError()
        if not ('next_value_seed' in names[2] and model in names[2]):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map EVM user rows (model) ' + symbol,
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
        # Same 56-byte stride as the publisher report, distinct value and collection.
        for idx, replacement in [(2, 0x3f4b520), (3, 0x64e65a0), (4, 0x3cb8b40)]:
            wrong = bytearray(code)
            pos = rel[idx]['offset']
            struct.pack_into('<i', wrong, pos, replacement - a - pos - 4)
            if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected sibling target', hex(replacement), 'at', hex(a+pos))
            else:
                raise AssertionError('accepted sibling binding')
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
    md.detail = True

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x3efb050, 0x3efcfd7, 0x3c75790),
        (0x3c75790, 0x3c759d6, START),
        (0x3c75790, 0x3c75881, 0x3773a20),
        (START, 0x3758c82, 0x3f4a880),
        (0x3f4a880, 0x3f4a90d, 0x3fdede0),
        (0x3773a20, 0x3773ac6, 0x3f4f0b0),
        (0x3f4f0b0, 0x3f4f32d, 0x3fdede0),
        (0x3773a20, 0x3773b9a, 0x3cbf7f0),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for site, text in [
        (0x3fdf6b1, 'T'), (0x3fdf6ba, 'b'), (0x3fdf6c3, 'g'), (0x3fdf6cc, 't'),
    ]:
        parent = 0x3fdede0
        i, = [i for i in md.disasm(target.body(parent), parent) if i.address == site]
        if not (i.mnemonic == 'lea' and 'rip' in i.op_str):
            raise AssertionError()
        ref = site + i.size + i.disp
        data = t.rel.get(ref, ref)
        if not (t.read(data, len(text)) == text.encode()):
            raise AssertionError()
        print(hex(site), hex(data), text)
    for a, off, op, arg in [
        (START, 0x55, 'imul', 'rcx, r15, 0x38'),
        (START, 0xda, 'jne', '0x3758cfb'),
        (START, 0xf2, 'je', '0x3758d66'),
        (START, 0x130, 'je', '0x3758dc7'),
        (START, 0x245, 'je', '0x3758e12'),
        (0x3fdede0, 0x8f8, 'mov', 'qword ptr [rsp + 0x28], 1'),
        (0x43bbe90, 0x2c, 'mov', 'r9d, 0x38'),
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
