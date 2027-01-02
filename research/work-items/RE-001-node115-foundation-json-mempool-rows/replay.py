"""RE-001. Compare the JSON mempool L1Map visitor."""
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
START = 0x375d140
CASES = {
    START: ('Address', 'TransactionSigned', 'serde_json', 'visit_map', 0x3c8dd60, 0x3c8df92),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    START: [
        0x3f479f0, 0x3d42be0, 0x3fc6850, 0x43bc3d0, 0x3ef1a90, 0x3cc3be0,
        0x3da4ed0, 0x635de30, 0x79dce8, 0x46f3240, 0x3ef1a90, 0x647dd08,
        0x1681da0, 0x635de30, RESUME, 0x36d35d0, 0x1680cab, 0x36d4b30,
        RESUME, 0x1680cab,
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
    defs, rows, functions, sibling = {}, {}, {}, []
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            symbol = fn[0]
            functions.setdefault(symbol, []).append(fn)
            if '4Rows' in symbol and 'visit_seq' in symbol and 'TransactionSigned' in symbol:
                sibling.append(fn)
            a = select(symbol)
            if a:
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    if not (rows.keys() == CASES.keys()):
        raise AssertionError()
    other, = sibling
    code = target.body(0x37725a0)
    seq = census.byte_progress.compare(other[1], code, census.rows_for(other))
    if not (seq['relocation_qualified']):
        raise AssertionError()
    print('uncredited sequence', hex(0x37725a0), digest(other[1]), seq['raw_equal_bytes'], len(code))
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
        if not ('FixedBytes<20' in names[1]):
            raise AssertionError()
        if not ('Time' in names[2] and model in names[2]):
            raise AssertionError()
        if not (names[4] == names[10] and 'peek_error' in names[4]):
            raise AssertionError()
        if not ('panic_const_add_overflow' in names[12]):
            raise AssertionError()
        if not (all(key in names[i] and model in names[i] and 'drop_in_place' in names[i]
                   for i in (15, 17))):
            raise AssertionError()
        if not ('::<(' in names[15] and '::<alloc::vec::Vec<' in names[17]):
            raise AssertionError()
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map mempool rows (model) ' + symbol,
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
        pos = rel[2]['offset']
        for idx in (1, 4):
            wrong = bytearray(code)
            struct.pack_into('<i', wrong, pos, EXPECTED[a][idx] - a - pos - 4)
            if not (census.byte_progress.compare(body, wrong, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected alternate reader', hex(EXPECTED[a][idx]), 'at', hex(a+pos))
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
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x4038740, 0x4038af4, 0x3c8dd60),
        (0x4038740, 0x4038bf9, 0x3c8dd60),
        (0x3c8dd60, 0x3c8df92, START),
        (0x3c8dd60, 0x3c8de51, 0x37725a0),
        (START, 0x375d2bf, 0x3fc6850),
        (0x3fc6850, 0x3fc6912, 0x38afc60),
        (0x38afc60, 0x38afce4, 0x3f64890),
        (0x3f64890, 0x3f649bd, 0x3fd2100),
        (0x3fd2100, 0x3fd21d3, 0x472e8c0),
        (0x3f64890, 0x3f64a21, 0x4065df0),
        (0x37725a0, 0x37726dd, 0x3da4ed0),
        (0x37725a0, 0x377272a, 0x3cc3be0),
        (0x3da4ed0, 0x3da4f40, 0x3d85960),
        (0x38afc60, 0x38afd90, 0x3d85960),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))

    for site in (0x3d42c57, 0x3d42c7d):
        if not ((site-6, 6, 'mov', 'r8d, 0x14') in ins(0x3d42be0)):
            raise AssertionError()
        if not (any(p == site and l == 6 and op == 'call' and 'rip' in arg
                   for p, l, op, arg in ins(0x3d42be0))):
            raise AssertionError()
        slot = site + 6 + struct.unpack('<i', t.read(site+2, 4))[0]
        if not (slot == 0x64e1e48 and t.rel[slot] == 0x167a9c0):
            raise AssertionError()
        print(hex(site), '20-byte key via', hex(slot), hex(t.rel[slot]))
    site = 0x3f64a59
    if not (any(p == site and l == 6 and op == 'call' and 'rip' in arg
               for p, l, op, arg in ins(0x3f64890))):
        raise AssertionError()
    slot = site + 6 + struct.unpack('<i', t.read(site+2, 4))[0]
    if not (slot == 0x64e22b8 and t.rel[slot] == 0x176d6c0):
        raise AssertionError()
    print(hex(site), 'calls through', hex(slot), hex(t.rel[slot]))
    for base, site, text in [
        (0x4038740, 0x4038d6c, b'address_to_txs'),
        (0x4038740, 0x4039182, b'struct Mempool with 2 elements'),
        (0x4065df0, 0x40663f4, b'signature'),
        (0x4065df0, 0x40664e5, b'transaction'),
        (0x4065df0, 0x40668fb, b'struct TransactionSignedWire with 2 elements'),
    ]:
        if not (any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(base))):
            raise AssertionError()
        value = site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]
        if not (t.read(t.rel.get(value, value), len(text)) == text):
            raise AssertionError(hex(site))
        print(hex(site), hex(t.rel.get(value, value)), text.decode())
    for a, site, op, arg in [
        (START, 0x375d2a0, 'cmp', 'rsi, 0x3a'),
        (START, 0x375d2a4, 'jne', '0x375d41d'),
        (START, 0x375d2ad, 'je', '0x375d438'),
        (START, 0x375d327, 'jne', '0x375d1b0'),
        (START, 0x375d38e, 'je', '0x375d3ff'),
        (0x43bc3d0, 0x43bc3fc, 'mov', 'r9d, 0x30'),
        (0x38afc60, 0x38afcc0, 'imul', 'rdi, r14, 0x160'),
    ]:
        if not (any(p == site and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(site))
        print(hex(site), op, arg)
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
