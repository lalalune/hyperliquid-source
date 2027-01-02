"""RE-001. Compare the JSON unit / UniqueKeyState sequence visitor and its collector."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, rebuild

RESUME = 0x63f0a50
MEMCPY = 0x64df508
START = 0x376f630
COLLECT = 0x3cc5650
CASES = {
    START: ('()', 'UniqueKeyState', 'serde_json', 'visit_seq', 0x3c76c30, 0x3c76d21),
    COLLECT: ('()', 'UniqueKeyState', None, 'from_unique_rows', START, 0x376f7c0),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    COLLECT: [
        0x3883940, 0x4562b00, 0x3da5cb0, 0x635de30, 0x36fa9f0, 0x3d035b0,
        0x1680cab, 0x635de30, RESUME, 0x3d058b0, RESUME, 0x1680cab,
    ],
    START: [
        MEMCPY, 0x3f76870, 0x43bbd40, 0x3d8ac70, 0x635de30, 0x3cc5650,
        0x79dce8, 0x46f3240, 0x36d6e90, 0x1680cab, 0x3d8ac70, 0x635de30,
        RESUME, 0x1680cab, 0x36d8820, RESUME, 0x1680cab,
    ],
}


def select(symbol):
    if '4Rows' in symbol and ('visit_map' in symbol or 'visit_seq' in symbol):
        name, = census.demangle([symbol])
        for a, (key, model, wire, method, *_) in CASES.items():
            if wire and name.startswith('<row_reads::Rows<') and all(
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
        assert obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))
        return TEXT[dest]
    raise AssertionError(hex(dest))


# Adapted from RE-001-node115-foundation-json-time.
def unwind(t, f, obj, fn):
    # The FDE's initial location and LSDA are PC32 relocations.
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rel = obj.relocs[i]
    loc, = [x for x, (k, s, add) in rel.items() if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    assert rel[cie + 19][1].name == 'DW.ref.rust_eh_personality'
    assert rel[loc + 9][0] == 2 and rel[loc + 9][2] == 0
    j = rel[loc + 9][1]['st_shndx']
    assert obj.sections[j].name == '.gcc_except_table.' + fn[0]
    table = obj.bytes(j)
    assert table and t.read(f['lsda'], len(table)) == table
    for offset, va, fields in [(cie, f['cie'], range(19, 23)),
                               (start, f['fde'], [*range(4, 12), *range(17, 21)])]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        target_size = 4 + struct.unpack('<I', t.read(va, 4))[0]
        if offset == start:
            # Last FDE in a relocatable section may carry alignment DW_CFA_nop.
            print('FDE sizes', size, target_size)
            print(hex(va), "object", raw[offset:offset+size].hex(), "target", t.read(va,target_size).hex())
            assert (size, target_size) == {START: (84, 84), COLLECT: (60, 56)}[f["start"]]
            assert raw[offset+target_size:offset+size] == bytes(size - target_size)
            fields = [*range(4), *fields]
        else:
            assert target_size == size
        size = target_size
        capture = t.read(va, size)
        assert _strict_all(x == y or n in fields for n, (x, y) in enumerate(
            zip(capture, raw[offset:offset+size], strict=True)))
    assert t.rel[0x64efa28] == 0x5cad7b0
    return table.hex()


def resolve(t, a, body, rel):
    bindings = []
    for r, expected in zip(rel, EXPECTED[a], strict=True):
        assert r['type'] in (2, 4, 9) and r['addend'] == -4
        pos = r['offset']
        dest = a + pos + 4 + struct.unpack_from('<i', body, pos)[0]
        value = t.rel.get(dest) if r['type'] == 9 and dest != MEMCPY else dest
        assert value == expected, (hex(a), hex(pos), hex(dest), value)
        if r['type'] != 2 and value not in (MEMCPY, RESUME):
            assert value in t.fde
        bindings.append([hex(dest), hex(value)])
    return bindings


def compare(t, target, frames, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    defs, rows, functions = {}, {}, {}
    objects = {}
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            symbol = fn[0]
            functions.setdefault(symbol, []).append(fn)
            objects[symbol] = obj
            a = select(symbol)
            if a:
                assert a not in rows
                rows[a] = obj, fn
    # Select by the actual object relocation, never by equal size or demangled name.
    obj, visitor = rows[START]
    _, kind, sym, add = visitor[2][5]
    assert kind == 4 and add == -4
    symbol = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
    fn, = functions[symbol]
    assert fn[0] == symbol
    assert 'from_unique_rows' in symbol
    obj = objects[symbol]
    rows[COLLECT] = obj, fn
    assert rows.keys() == CASES.keys()
    pool, windows = bytearray(), []
    for a, (key, model, wire, method, caller, site, *_) in CASES.items():
        obj, fn = rows[a]
        body, code = fn[1], target.body(a)
        assert len(body) == len(code)
        rel = census.rows_for(fn)
        bindings = resolve(t, a, code, rel)
        result = census.byte_progress.compare(body, code, rel)
        assert result['relocation_qualified']
        _, bad, data = census.operand_check(t, obj, fn, a)
        assert not bad and (a == COLLECT or b'duplicate key' in data)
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
                assert name == target.imports[want] == 'memcpy'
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
        if a == COLLECT:
            label = 'L1Map unit / UniqueKeyState collector (model) '
            for idx, role in [(0, 'BTreeMap'), (1, 'shrink_to'), (2, 'Drop>::drop'),
                              (4, 'driftsort_main'), (5, 'drop_in_place'), (9, 'drop_in_place')]:
                assert all(word in names[idx] for word in (role, key, model, 'VoteGlobalAction'))
            assert 'from_iter' in names[0] and 'VecDeque' in names[1]
            assert 'Vec<' in names[5] and 'VecDeque<' in names[9]
            assert names[3] == names[7] == '_rjem_sdallocx'
            assert names[8] == names[10] == '_Unwind_Resume'
            assert 'panic_in_cleanup' in names[6] == names[11]
        else:
            label = 'JSON L1Map unit / UniqueKeyState sequence (model) '
            for idx, operation in [(1, 'next_element_seed'), (2, 'grow_one'), (5, 'from_unique_rows'),
                                   (3, 'drop_in_place'), (8, 'drop_in_place'), (14, 'drop_in_place')]:
                assert all(word in names[idx] for word in (operation, key, model, 'VoteGlobalAction')), names[idx]
            for addr in (0x43bbd40, 0x3d8ac70, 0x3cc5650, 0x46f3240, 0x36d6e90, 0x36d8820):
                assert helpers[hex(addr)]['qualified']
            assert names[3] == names[8] == names[10] and 'Vec<' in names[14]
            assert names[4] == names[11] == '_rjem_sdallocx'
            assert 'custom' in names[7]
            assert names[12] == names[15] == '_Unwind_Resume'
            assert 'panic_in_cleanup' in names[9] == names[13] == names[16]
            del helpers[hex(COLLECT)]
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        assert f['end'] == a + len(body)
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol=label + symbol,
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
        alternatives = {
            START: [(1, 0x3f5c240), (5, 0x3cb53f0), (3, 0x36d6e90), (8, 0x3d8ac70)],
            COLLECT: [(0, 0x4562b00), (1, 0x3883940), (5, 0x3d058b0), (9, 0x3d035b0)],
        }
        for idx, other in alternatives[a]:
            assert other in t.fde
            wrong = bytearray(code)
            pos = rel[idx]['offset']
            struct.pack_into('<i', wrong, pos, other - a - pos - 4)
            assert census.byte_progress.compare(body, wrong, rel)['relocation_qualified']
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected wrong destination', hex(other), 'at', hex(a+pos))
            else:
                raise AssertionError('accepted incorrect reader or collector')
        for r in rel:
            changed = bytearray(code)
            changed[r['offset']] ^= 1
            assert census.byte_progress.compare(body, changed, rel)['relocation_qualified']
            try:
                resolve(t, a, changed, rel)
            except AssertionError:
                continue
            raise AssertionError('accepted altered operand')
        assert not census.byte_progress.compare(body, t.read(a+1, len(body)), rel)['relocation_qualified']
        wrong = bytearray(body)
        wrong[0] ^= 1
        assert not census.byte_progress.compare(wrong, code, rel)['relocation_qualified']
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x3727800, 0x3727a37, COLLECT),
        (START, 0x376f7c0, COLLECT),
        (0x378aa70, 0x378ac61, COLLECT),
        (0x37b0c90, 0x37b0e7d, COLLECT),
        (0x3f82010, 0x3f823b0, 0x3c76c30),
        (0x3f82010, 0x3f8267f, 0x3c76c30),
        (0x3c76c30, 0x3c76d21, START),
        (0x3c76c30, 0x3c76e62, 0x3749240),
        (0x3f76870, 0x3f769b9, 0x3fd2750),
        (0x3f76870, 0x3f76a1f, 0x405be20),
        (0x3f48d40, 0x3f48dd1, 0x405be20),
        (0x3749240, 0x37492e4, 0x3f48d40),
        (0x3749240, 0x3749380, 0x3d8ac70),
        (0x3749240, 0x37493d0, 0x3cc5650),
        (0x405be20, 0x405c17b, 0x3c7b1d0),
        (0x3c7b1d0, 0x3c7b402, 0x3739a70),
    ]:
        assert (site, 5, 'call', hex(child)) in ins(parent), hex(site)
        print(hex(parent), hex(site), 'calls', hex(child))
    for a, off, op, arg in [
        (COLLECT, 0x21, 'cmp', 'rsi, 2'),
        (COLLECT, 0x25, 'jae', '0x3cc5717'),
        (COLLECT, 0x31, 'je', '0x3cc56be'),
        (COLLECT, 0x33, 'lea', 'rcx, [r14 + 0x110]'),
        (COLLECT, 0xc7, 'cmp', 'rsi, 0x15'),
        (COLLECT, 0xcb, 'jae', '0x3cc5751'),
        (COLLECT, 0xd7, 'inc', 'rax'),
        (COLLECT, 0xed, 'imul', 'rsi, rax, 0x110'),
        (COLLECT, 0x10f, 'jmp', '0x3cc571d'),
        (START, 0x60, 'imul', 'rdi, r14, 0x110'),
        (START, 0x96, 'cmp', 'r12, 0x88'),
        (START, 0x9d, 'je', '0x376f72c'),
        (START, 0xaf, 'cmp', 'r12d, 0x87'),
        (START, 0xb6, 'je', '0x376f799'),
        (START, 0xe8, 'jne', '0x376f690'),
        (START, 0x19a, 'je', '0x376f7fb'),
        (0x43bbd40, 0x2c, 'mov', 'r9d, 0x110'),
    ]:
        assert any(p == a+off and i == op and operand == arg for p, _, i, operand in ins(a)), hex(a+off)
        print(hex(a+off), op, arg)
    md.detail = True
    for a, site, text in [
        (0x3f82010, 0x3f82925, b'struct RawSignatureTracker with 3 elements'),
        (0x405be20, 0x405c6c6, b'struct UniqueKeyState with 2 elements'),
    ]:
        inst, = [i for i in md.disasm(target.body(a), a) if i.address == site]
        assert inst.mnemonic == 'lea' and 'rip' in inst.op_str
        dest = t.rel[inst.address + inst.size + inst.disp]
        assert t.read(dest, len(text)) == text
        print(hex(site), hex(dest), text.decode())
    assert target.plt_import(RESUME) == '_Unwind_Resume'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw))
    edges(t, target)
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in CASES:
            assert cies[f['cie']]['personality_slot'] == 0x64efa28
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    assert first == second
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls')
