"""RE-001. Compare the JSON User / Vault rows visitor."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild

RESUME = 0x63f0a50
MEMCPY = 0x64df508
START = 0x3732d90
COLLECT = 0x3cb53f0
ROW = 0x3d93b70
PANIC_ROW = 0x36df260
DROP_CALLS = [0x635de30] * 3 + [0x3913600, 0x39094e0, 0x3935f50, RESUME, 0x1680cab]
CASES = {
    START: ('User', '::Vault>', 'serde_json', 'visit_map', 0x3c9ce80, 0x3c9d0b2),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    ROW: DROP_CALLS,
    PANIC_ROW: DROP_CALLS,
    COLLECT: [
        ROW, 0x3893770, 0x635de30, 0x4564a30, 0x4373e30, 0x36e3e40,
        0x3d14800, 0x1680cab, 0x3cf0320, 0x1680cab, ROW, 0x635de30, RESUME, 0x1680cab,
    ],
    START: [
        MEMCPY, 0x3f479f0, 0x422fa30, 0x3f4ba40, MEMCPY, 0x43bc670,
        0x3d93b70, 0x635de30, 0x3cb53f0, 0x79dce8, 0x46f3240, 0x36df260,
        0x1680cab, 0x3d93b70, 0x635de30, RESUME, 0x1680cab, 0x36e1500,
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
    raise AssertionError(hex(dest))


def unwind(t, f, obj, fn):
    # The FDE's initial location and LSDA are PC32 relocations.
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rel = obj.relocs[i]
    loc, = [x for x, (k, s, add) in rel.items() if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    if not (rel[cie + 19][1].name == 'DW.ref.rust_eh_personality'):
        raise AssertionError()
    if not (rel[loc + 9][0] == 2 and rel[loc + 9][2] == 0):
        raise AssertionError()
    j = rel[loc + 9][1]['st_shndx']
    if not (obj.sections[j].name == '.gcc_except_table.' + fn[0]):
        raise AssertionError()
    table = obj.bytes(j)
    if not (table and t.read(f['lsda'], len(table)) == table):
        raise AssertionError()
    for offset, va, fields in [(cie, f['cie'], range(19, 23)),
                               (start, f['fde'], [*range(4, 12), *range(17, 21)])]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        target_size = 4 + struct.unpack('<I', t.read(va, 4))[0]
        if offset == start:
            # Last FDE in a relocatable section may carry alignment DW_CFA_nop.
            print('FDE sizes', size, target_size)
            print(hex(va), "object", raw[offset:offset+size].hex(), "target", t.read(va,target_size).hex())
            if not (size - target_size == (4 if f['start'] == COLLECT else 0)):
                raise AssertionError()
            if not (raw[offset+target_size:offset+size] == bytes(size - target_size)):
                raise AssertionError()
            fields = [*range(4), *fields]
        else:
            if not (target_size == size):
                raise AssertionError()
        size = target_size
        capture = t.read(va, size)
        if not (all(x == y or n in fields for n, (x, y) in enumerate(
            zip(capture, raw[offset:offset+size], strict=True)))):
            raise AssertionError()
    if not (t.rel[0x64efa28] == 0x5cad7b0):
        raise AssertionError()
    return table.hex()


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


def extract(directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    defs, rows, functions = {}, {}, {}
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            symbol = fn[0]
            functions.setdefault(symbol, []).append((obj, fn))
            a = select(symbol)
            if a:
                if not (a not in rows):
                    raise AssertionError()
                rows[a] = obj, fn
    if not (rows.keys() == CASES.keys()):
        raise AssertionError()
    # Follow actual relocations, including LLVM suffixes that demangling strips.
    def reference(pair, idx):
        obj, fn = pair
        sym = fn[2][idx][2]
        return sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')

    for idx, dest in [(6, ROW), (11, PANIC_ROW), (8, COLLECT)]:
        rows[dest], = functions[reference(rows[START], idx)]
    return defs, rows, functions, reference


def ablation(t, directory, variant):
    _, rows, _, _ = extract(directory)
    length = {'neither': 162, 'map': 283, 'set': 270, 'windows': 384}[variant]
    for a in (START, COLLECT, ROW, PANIC_ROW):
        _, fn = rows[a]
        body = fn[1]
        n = t.fde[a] - a
        if not (len(body) == (length if a in (ROW, PANIC_ROW) else n)):
            raise AssertionError()
        if n != len(body):
            print(variant, hex(a), 'size', len(body), 'target', n)
            continue
        result = census.byte_progress.compare(body, t.read(a, n), census.rows_for(fn))
        mismatch = variant == 'windows' and a == COLLECT
        if not (result['relocation_qualified'] == (not mismatch)):
            raise AssertionError()
        print(variant, hex(a), len(body), result['raw_equal_bytes'],
              'first differences outside fields', result['non_relocation_difference_offsets'][:6])


def compare(t, target, frames, directory):
    defs, rows, functions, reference = extract(directory)
    pool, windows, controls = bytearray(), [], []
    if not (reference(rows[START], 13) == rows[ROW][1][0]):
        raise AssertionError()
    if not (rows[ROW][1][0] != rows[PANIC_ROW][1][0]):
        raise AssertionError()
    if not (reference(rows[COLLECT], 0) == reference(rows[COLLECT], 10) == rows[ROW][1][0]):
        raise AssertionError()
    print('distinct visitor drop symbols, collector shares normal drop')
    origins = {START: (0x3c9ce80, 0x3c9d0b2), ROW: (START, 0x3732f30),
               PANIC_ROW: (START, 0x3732fe7), COLLECT: (START, 0x3732f82)}
    key, model = CASES[START][:2]
    for a in sorted(origins):
        caller, site = origins[a]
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
        if not (not bad and (a != START or b'duplicate key' in data)):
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
            if want == MEMCPY:
                if not (name == target.imports[want] == 'memcpy'):
                    raise AssertionError()
            if name in functions:
                options = functions[name]
                if isinstance(sym['st_shndx'], int):
                    options = [(o, f) for o, f in options if o is obj and f[3] == sym['st_shndx']]
                (_, helper), = options
                candidate = helper[1]
                actual = target.body(want)
                info = dict(compiled=len(candidate), target=len(actual),
                            compiled_sha256=digest(candidate), target_sha256=digest(actual))
                if len(candidate) == len(actual):
                    metrics = census.byte_progress.compare(candidate, actual, census.rows_for(helper))
                    info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
                helpers[hex(want)] = info
        source_names = names
        names = census.demangle(names)
        if a == START:
            if not ('has_next_key' in names[1]):
                raise AssertionError()
            if not ('MapKey' in names[2] and key in names[2]):
                raise AssertionError()
            if not ('next_value_seed' in names[3] and model in names[3]):
                raise AssertionError()
            for idx, operation in [(5, 'grow_one'), (8, 'from_unique_rows'),
                                   (6, 'drop_in_place'), (11, 'drop_in_place'), (17, 'drop_in_place')]:
                if not (all(word in names[idx] for word in (operation, key, '::Vault'))):
                    raise AssertionError(names[idx])
            if not (names[6] == names[11] == names[13] and 'Vec<' in names[17]):
                raise AssertionError()
            if not (names[7] == names[14] == '_rjem_sdallocx'):
                raise AssertionError()
            if not ('custom' in names[10]):
                raise AssertionError()
            if not (names[15] == names[18] == '_Unwind_Resume'):
                raise AssertionError()
            if not ('panic_in_cleanup' in names[12] == names[16] == names[19]):
                raise AssertionError()
            if not (all(helpers[hex(dest)]['qualified'] for dest in (ROW, PANIC_ROW, COLLECT))):
                raise AssertionError()
            wrong_targets = [(3, 0x3f48e00), (8, 0x3cb2b50), (6, PANIC_ROW), (11, ROW)]
            label = 'JSON L1Map User / Vault rows (model) '
        elif a == COLLECT:
            for name, role in zip(names, (
                    'drop_in_place', 'FromIterator', '_rjem_sdallocx', 'shrink_to',
                    'insertion_sort_shift_left', 'driftsort_main', 'Vec<', 'panic_in_cleanup',
                    'VecDeque<', 'panic_in_cleanup', 'drop_in_place', '_rjem_sdallocx',
                    '_Unwind_Resume', 'panic_in_cleanup'), strict=True):
                if not (role in name):
                    raise AssertionError(name)
            if not (all('Vault' in names[i] for i in (0, 1, 3, 4, 5, 6, 8, 10))):
                raise AssertionError()
            wrong_targets = [(0, PANIC_ROW), (10, PANIC_ROW), (1, 0x516fd80)]
            label = 'collector control '
        else:
            if not (names[:3] == ['_rjem_sdallocx'] * 3):
                raise AssertionError()
            if not ('VaultUserState' in names[3] and 'dying_next' in names[3]):
                raise AssertionError()
            if not ('SetValZST' in names[4] and 'dying_next' in names[4]):
                raise AssertionError()
            if not ('SetValZST' in names[5] and 'Drop>::drop' in names[5]):
                raise AssertionError()
            if not (names[6:] == ['_Unwind_Resume', 'core::panicking::panic_in_cleanup']):
                raise AssertionError()
            wrong_targets = [(3, 0x39094e0), (4, 0x3913600)]
            label = 'L1Map Vault row ' + ('growth unwind ' if a == PANIC_ROW else 'loop cleanup ')
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        if not (f['end'] == a + len(body)):
            raise AssertionError()
        if a in (PANIC_ROW, ROW):
            if not (symbol.startswith('core::ptr::drop_in_place::<(alt_state_decode::User,')):
                raise AssertionError()
        dest_list = controls if a == COLLECT else windows
        dest_list.append(dict(start=a, end=f['end'], offset=None if a == COLLECT else len(pool),
                            component='foundation', mangled=fn[0],
                            dependency='rust-core' if a in (PANIC_ROW, ROW) else None,
                            symbol=label + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            source_references=source_names,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        if a != COLLECT:
            pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants)
        for dest, info in helpers.items():
            print('helper', dest, info['compiled'], info['target'], info.get('qualified'), info.get('raw'))
        # A valid but incorrect function entry is a stronger substitution than a bit flip.
        for idx, other in wrong_targets:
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
    if not (windows[0]['start'] == PANIC_ROW and windows[-1]['start'] == ROW):
        raise AssertionError()
    if not (windows[0]['body_sha256'] == windows[-1]['body_sha256']):
        raise AssertionError()
    if not (windows[0]['bindings'] == windows[-1]['bindings']):
        raise AssertionError()
    if not (windows[0]['target_body_sha256'] != windows[-1]['target_body_sha256']):
        raise AssertionError()
    doc = dict(collector_controls=controls, target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (START, 0x3732f30, ROW),
        (START, 0x3732fe7, PANIC_ROW),
        (START, 0x373300f, ROW),
        (START, 0x3732f82, COLLECT),
        (COLLECT, 0x3cb54a0, ROW),
        (COLLECT, 0x3cb55ef, ROW),
        (0x4112920, 0x4113348, 0x3c9ce80),
        (0x3c9ce80, 0x3c9d0b2, START),
        (0x3c9ce80, 0x3c9cf71, 0x37a4740),
        (0x3f4ba40, 0x3f4bad1, 0x3feb630),
        (0x3f5c240, 0x3f5c4bd, 0x3feb630),
        (0x37a4740, 0x37a4890, 0x3d93b70),
        (0x37a4740, 0x37a48e0, 0x3cb53f0),
        (0x37a4740, 0x37a4945, 0x36df260),
    ]:
        if not ((site, 5, 'call', hex(child)) in ins(parent)):
            raise AssertionError(hex(site))
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (COLLECT, 0x26, 'cmp', 'r12, 2'),
        (COLLECT, 0xbd, 'cmp', 'r12, 0x40'),
        (COLLECT, 0xc1, 'jbe', '0x3cb550d'),
        (COLLECT, 0x181, 'cmp', 'r12, 0x15'),
        (COLLECT, 0x185, 'jae', '0x3cb5591'),
        (ROW, 0xd3, 'cmp', 'dword ptr [rbx + 0x18], 2'),
        (PANIC_ROW, 0xd3, 'cmp', 'dword ptr [rbx + 0x18], 2'),
        (START, 0x50, 'imul', 'rdi, rbx, 0xd0'),
        (START, 0x87, 'je', '0x3732ef6'),
        (START, 0x92, 'jne', '0x3732f5a'),
        (START, 0xaa, 'je', '0x3732ef6'),
        (START, 0xe8, 'je', '0x3732ef6'),
        (START, 0x150, 'jne', '0x3732de0'),
        (START, 0x1fc, 'je', '0x3732fbc'),
        (0x43bc670, 0x2c, 'mov', 'r9d, 0xd0'),
    ]:
        if not (any(p == a+off and i == op and operand == arg for p, _, i, operand in ins(a))):
            raise AssertionError(hex(a+off))
        print(hex(a+off), op, arg)
    md.detail = True
    inst, = [i for i in md.disasm(target.body(0x3feb630), 0x3feb630) if i.address == 0x3fec68f]
    if not (inst.mnemonic == 'lea' and 'rip' in inst.op_str):
        raise AssertionError()
    dest = t.rel[inst.address + inst.size + inst.disp]
    text = b'struct Vault with 13 elements'
    if not (t.read(dest, len(text)) == text):
        raise AssertionError()
    print(hex(inst.address), hex(dest), text.decode())
    if not (target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs='+', type=Path)
    parser.add_argument('--ablation', choices=('map', 'set', 'neither', 'windows'))
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.ablation:
        if not (len(args.dirs) == 1 and not args.write):
            raise AssertionError()
        target = census.Target()
        print('node115', digest(target.raw))
        ablation(target, args.dirs[0], args.ablation)
        sys.exit(0)
    if not (len(args.dirs) == 2):
        raise AssertionError()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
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
