"""RE-001. Compare the JSON block hash map visitor."""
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
START = 0x3752ce0
CASES = {
    START: ('BlockNumber', 'FixedBytes<32:', 'serde_json', 'visit_map', 0x3c897d0, 0x3c89a16),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    START: [0x3f479f0, 0x43c46f0, 0x3d411c0, 0x43bbb80, 0x3ef1a90,
            0x635de30, 0x3cb2780, 0x79dce8, 0x46f3240, 0x3ef1a90,
            0x647dd08, 0x1681da0, 0x635de30, RESUME]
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
        if not ('has_next_key' in names[0] and key in names[1] and 'MapKey' in names[1]):
            raise AssertionError()
        if not ('deserialize' in names[2] and model in names[2]):
            raise AssertionError()
        if not (key in names[3] and key in names[6]):
            raise AssertionError()
        control, = [fn for group in functions.values() for fn in group
                    if '4Rows' in fn[0] and 'visit_map' in fn[0]
                    and 'Rows<u64,' in census.demangle([fn[0]])[0]]
        if not (len(control[1]) != len(body)):
            raise AssertionError()
        print('excluded u64 keys', len(control[1]), digest(control[1]))
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map block hashes (model) ' + symbol,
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
        # Supply the other reader at each site. Both are valid FDE starts.
        for idx, other in [(1, 0x3d411c0), (2, 0x43c46f0)]:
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
                raise AssertionError('accepted incorrect reader')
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
        (0x40ea0d0, 0x40ea38c, 0x3c897d0),
        (0x40ea0d0, 0x40ea545, 0x3c897d0),
        (0x40ea0d0, 0x40ea7ed, 0x3c897d0),
        (0x3c897d0, 0x3c89a16, START),
        (0x43c46f0, 0x43c4777, 0x43bfb80),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (START, 0x68, 'shl', 'rcx, 6'),
        (START, 0xc9, 'jne', '0x3752f52'),
        (START, 0xe9, 'je', '0x3752f0d'),
        (START, 0x154, 'jne', '0x3752fbd'),
        (START, 0x177, 'je', '0x3752f08'),
        (START, 0x1f1, 'jne', '0x3752d40'),
        (START, 0x251, 'shl', 'rsi, 6'),
        (START, 0x2a4, 'je', '0x3752f9f'),
        (0x43bbb80, 0x2c, 'mov', 'r9d, 0x40'),
    ]:
        if not (any(p == a+off and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+off))
        print(hex(a+off), op, arg)
    md.detail = True
    for parent, site, dest, label in [
        (0x40ea0d0, 0x40ea920, 0x7c3320, b'block_hashes'),
        (0x40ea0d0, 0x40ea5da, 0x647d280, b'struct EvmState with 2 elements'),
    ]:
        inst, = [i for i in md.disasm(target.body(parent), parent) if i.address == site]
        if not (inst.mnemonic == 'lea' and 'rip' in inst.op_str):
            raise AssertionError()
        if not (site + inst.size + inst.disp == dest):
            raise AssertionError()
        if not (t.read(t.rel.get(dest, dest), len(label)) == label):
            raise AssertionError()
        print(hex(site), hex(dest), label)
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
