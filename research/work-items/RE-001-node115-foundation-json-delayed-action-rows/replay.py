"""RE-001. Compare the JSON Time / delayed action rows visitor."""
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
START = 0x3743b70
KEY = 0x3f48390
CASES = {
    START: ('Time', 'DelayedAction', 'serde_json', 'visit_map', 0x3c978f0, 0x3c97b22),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    KEY: [0x3f479f0, 0x5c56b60, 0x472e8c0, 0x6479d30, 0x1681da0],
    START: [
        0x3f48390, 0x3fbe210, 0x43bbc60, 0x3ef1a90, 0x3da42d0, 0x635de30,
        0x3cbed70, 0x79dce8, 0x46f3240, 0x3ef1a90, 0x647dd08, 0x1681da0,
        0x635de30, RESUME, 0x36cd9e0, 0x1680cab, 0x36d04d0, RESUME, 0x1680cab,
    ],
}


def select(symbol, queue):
    if '4Rows' in symbol and ('visit_map' in symbol or 'visit_seq' in symbol):
        name, = census.demangle([symbol])
        for a, (key, model, wire, method, *_) in CASES.items():
            model = 'Withdrawal' if queue else model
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
    if dest in (0x647dd08, 0x6479d30):
        if not (t.read(t.rel[0x6479d30], 60) == t.read(t.rel[0x647dd08], 60)):
            raise AssertionError()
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


def key_unwind(t, f, obj, fn):
    # zR without a personality or exception table.
    i, = [i for i, section in enumerate(obj.sections) if section.name == '.eh_frame']
    loc, = [x for x, (kind, sym, add) in obj.relocs[i].items()
            if kind == 2 and not add and sym['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    if not (f['lsda'] is None):
        raise AssertionError()
    if not (raw[cie:cie+24] == t.read(f['cie'], 24)):
        raise AssertionError()
    original = t.read(f['fde'], 44)
    compiled = raw[start:start+44]
    if not (compiled[:4] == original[:4] == struct.pack('<I', 40)):
        raise AssertionError()
    if not (compiled[12:] == original[12:] and compiled[8:12] == bytes(4)):
        raise AssertionError()
    print('key CIE', raw[cie:cie+24].hex(), 'object FDE', compiled.hex(), 'target', original.hex())


def compare(t, target, frames, directory, queue=False):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    defs, rows, functions, keys = {}, {}, {}, {}
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            symbol = fn[0]
            functions.setdefault(symbol, []).append(fn)
            if 'next_key_seed' in symbol:
                keys.setdefault(symbol, []).append((obj, fn))
            a = select(symbol, queue)
            if a:
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    if not (rows.keys() == CASES.keys()):
        raise AssertionError()
    obj, visitor = rows[START]
    ref = visitor[2][0][2]
    name = ref.name or obj.sections[ref['st_shndx']].name.removeprefix('.text.')
    rows[KEY], = keys[name]
    parent = 0x37644b0 if queue else START
    pos = visitor[2][0][0]
    if not (parent + pos - 1 == (0x376454d if queue else 0x3743c24)):
        raise AssertionError()
    if not (visitor[2][0][1] == 4 and visitor[2][0][3] == -4):
        raise AssertionError()
    if not (visitor[1][pos-1:pos+4] == b'\xe8' + bytes(4)):
        raise AssertionError()
    if not (census.byte_progress.compare(visitor[1], target.body(parent),
                                        census.rows_for(visitor))['relocation_qualified']):
        raise AssertionError()
    if not ('PhantomData<row_reads::Time>>' in census.demangle([name])[0]):
        raise AssertionError()
    pool, windows = bytearray(), []
    for a in ([KEY] if queue else [START, KEY]):
        key, model, wire, method, caller, site = CASES[START]
        if a == KEY:
            caller, site = (0x37644b0, 0x376454d) if queue else (START, 0x3743c24)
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
        if not (not bad and (a == KEY or b'duplicate key' in data)):
            raise AssertionError()
        constants, helpers, names = {}, {}, []
        for (_, kind, sym, _), want, r in zip(fn[2], EXPECTED[a], rel, strict=True):
            if not (body[r['offset']:r['offset']+4] == bytes(4)):
                raise AssertionError()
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
        if a == KEY:
            if not ('has_next_key' in names[0]):
                raise AssertionError()
            if not ('StrRead' in names[1] and 'parse_str' in names[1]):
                raise AssertionError()
            if not ('NaiveDateTimeVisitor' in names[2] and 'visit_str' in names[2]):
                raise AssertionError()
            if not (names[3] == 'data' and 'add_overflow' in names[4]):
                raise AssertionError()
            if not (bindings[1][0] == '0x64e08f8' and bindings[4][0] == '0x64df520'):
                raise AssertionError()
            wrong_targets = [(0, 0x3f47d40), (2, 0x38db960), (3, 0x647dd08)]
            label = 'serde_json 1.0.154 Time key (model) '
        else:
            if not ('next_key_seed' in names[0] and key in names[0]):
                raise AssertionError()
            if not ('deserialize_seq' in names[1] and model in names[1]):
                raise AssertionError()
            for idx, operation in [(2, 'grow_one'), (4, 'Drop>::drop'), (6, 'from_unique_rows'),
                                   (14, 'drop_in_place'), (16, 'drop_in_place')]:
                if not (all(word in names[idx] for word in (operation, key, model))):
                    raise AssertionError(names[idx])
            if not ('::<(' in names[14] and 'Vec<(' in names[16]):
                raise AssertionError()
            if not ('peek_error' in names[3] == names[9]):
                raise AssertionError()
            if not (names[5] == names[12] == '_rjem_sdallocx'):
                raise AssertionError()
            if not ('custom' in names[8] and 'add_overflow' in names[11]):
                raise AssertionError()
            if not (names[13] == names[17] == '_Unwind_Resume'):
                raise AssertionError()
            if not ('panic_in_cleanup' in names[15] == names[18]):
                raise AssertionError()
            wrong_targets = [(0, 0x3f47d40), (1, 0x3fc89c0), (6, 0x3cb3940), (14, 0x36d04d0)]
            label = 'JSON L1Map Time / delayed action rows (model) '
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency='vendored-crates' if a == KEY else None, symbol=label + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=(key_unwind if a == KEY else unwind)(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants)
        for dest, info in helpers.items():
            print('helper', dest, info['compiled'], info['target'], info.get('qualified'), info.get('raw'))
        # A valid but incorrect function entry is a stronger substitution than a bit flip.
        for idx, other in wrong_targets:
            if not (other in t.fde or (other == 0x647dd08 and other in t.rel)):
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
        (START, 0x3743c24, KEY),
        (0x37644b0, 0x376454d, KEY),
        (KEY, 0x3f483a0, 0x3f479f0),
        (0x4030810, 0x4031059, 0x3c978f0),
        (0x4030810, 0x403119c, 0x3c978f0),
        (0x3c978f0, 0x3c97b22, START),
        (0x3c978f0, 0x3c979e1, 0x376c220),
        (0x3f48390, 0x3f48401, 0x472e8c0),
        (0x3fbe210, 0x3fbe2d2, 0x38aeb70),
        (0x38aeb70, 0x38aec31, 0x3fd7b40),
        (0x38aeb70, 0x38aecd0, 0x3d8e910),
        (0x3da42d0, 0x3da4350, 0x3d8e910),
        (0x376c220, 0x376c336, 0x3da42d0),
        (0x376c220, 0x376c381, 0x3cbed70),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (KEY, 0x31, 'je', '0x3f4841e'),
        (KEY, 0x3e, 'je', '0x3f48448'),
        (KEY, 0x65, 'je', '0x3f48412'),
        (KEY, 0x7b, 'jne', '0x3f48430'),
        (START, 0xbe, 'je', '0x3743d86'),
        (START, 0xcc, 'je', '0x3743d8d'),
        (START, 0x130, 'cmp', 'rdi, 0x3a'),
        (START, 0x134, 'jne', '0x3743e03'),
        (START, 0x13d, 'je', '0x3743e21'),
        (START, 0x159, 'je', '0x3743dd8'),
        (START, 0x194, 'jne', '0x3743be0'),
        (START, 0x24f, 'je', '0x3743de2'),
        (0x43bbc60, 0x2c, 'mov', 'r9d, 0x28'),
        (0x38aeb70, 0x60, 'imul', 'rdi, rbp, 0x148'),
        (0x3da42d0, 0x9d, 'imul', 'rsi, rax, 0x148'),
    ]:
        if not (any(p == a+off and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+off))
        print(hex(a+off), op, arg)
    md.detail = True
    for a, site, text in [
        (0x4030810, 0x40317ab, b'struct ActionDelayer with 6 elements'),
        (0x38aeb70, 0x38aec23, b'DelayedAction'),
    ]:
        inst, = [i for i in md.disasm(target.body(a), a) if i.address == site]
        if not (inst.mnemonic == 'lea' and 'rip' in inst.op_str):
            raise AssertionError()
        slot = inst.address + inst.size + inst.disp
        dest = t.rel.get(slot, slot)
        if not (t.read(dest, len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(dest), text.decode())
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--queue', nargs=2, type=Path)
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] == KEY:
            if not (cies[f['cie']]['augmentation'] == 'zR'):
                raise AssertionError()
        if f['start'] in CASES:
            if not (cies[f['cie']]['personality_slot'] == 0x64efa28):
                raise AssertionError()
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    if args.queue:
        if not (len({p.resolve() for p in args.dirs + args.queue}) == 4):
            raise AssertionError()
        for directory in args.queue:
            body, data = compare(t, target, frames, directory, queue=True)
            row, = json.loads(data)['windows']
            original = json.loads(first[1])['windows'][1]
            if not (body == first[0][original['offset']:]):
                raise AssertionError()
            for field in ('symbol', 'names', 'bindings', 'relocations', 'constants'):
                if not (row[field] == original[field]):
                    raise AssertionError(field)
            print('withdrawal queue key agrees with delayed action key')
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls')
