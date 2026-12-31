"""RE-001. Compare the JSON global vote L1Map visitor."""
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
START = 0x3739a70
CASES = {
    START: ('VoteGlobalAction', 'ValueState', 'serde_json', 'visit_map', 0x3c7b1d0, 0x3c7b402),
}
TEXT = {0x79dce8: 'duplicate key'}
EXPECTED = {
    START: [
        MEMCPY, 0x3f479f0, 0x4730610, 0x3f4a000, 0x43bd0f0, 0x3cc0bb0,
        0x36ddf40, 0x3d919d0, 0x3d86ec0, 0x635de30, 0x79dce8, 0x46f3240,
        0x36d58a0, 0x1680cab, 0x36ddf40, 0x1680cab, 0x36d77a0, 0x1680cab,
        0x3d86ec0, 0x1680cab, 0x3d89ef0, RESUME, 0x635de30, RESUME, 0x1680cab,
    ],
}


def tags(t, obj, section):
    table = 0x6491fa8
    data = obj.bytes(section)
    assert data == t.read(table, 114 * 16)
    entries = obj.relocs[section]
    assert sorted(entries) == list(range(0, len(data), 16))
    names = []
    for off in sorted(entries):
        kind, sym, add = entries[off]
        assert (kind, add) == (1, 0)
        size = struct.unpack_from('<Q', data, off + 8)[0]
        assert 1 <= size <= 3
        start = sym['st_value']
        name = obj.bytes(sym['st_shndx'])[start:start+size]
        assert name == t.read(t.rel[table + off], size)
        names.append(name.decode('ascii'))
    assert len(set(names)) == 114
    # Equal-length slots can be exchanged without changing the raw table.
    assert names[0].encode() != t.read(t.rel[table + 16], 1)
    print('114 relocated tags in order', *names, flush=True)
    return names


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
        assert obj.bytes(i)[off:off+len(expected)] == expected == t.read(dest, len(expected))
        return TEXT[dest]
    raise AssertionError(hex(dest))


def resolve(t, a, body, rel):
    bindings = []
    for r, expected in zip(rel, EXPECTED[a], strict=True):
        assert r['type'] in (2, 4, 9) and r['addend'] == -4
        pos = r['offset']
        dest = a + pos + 4 + struct.unpack_from('<i', body, pos)[0]
        value = t.rel.get(dest) if r['type'] == 9 and dest != MEMCPY else dest
        assert value == expected, (hex(a), hex(pos), hex(dest), value)
        if r['type'] != 2 and value not in (RESUME, MEMCPY):
            assert value in t.fde
        bindings.append([hex(dest), hex(value)])
    return bindings


def compare(t, target, frames, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    defs, rows, functions, tables = {}, {}, {}, []
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for section, records in obj.relocs.items():
            if len(records) == 114 and len(obj.bytes(section)) == 114 * 16:
                tables.append(tags(t, obj, section))
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            symbol = fn[0]
            functions.setdefault(symbol, []).append(fn)
            a = select(symbol)
            if a:
                assert a not in rows
                rows[a] = obj, fn
    tag_list, = tables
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
        assert not bad and b'duplicate key' in data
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
        assert any('from_unique_rows' in n and model in n for n in names)
        assert any('grow_one' in n and model in n for n in names)
        assert names[6] == names[14] and names[8] == names[18]
        assert all('drop_in_place' in names[i] for i in (6, 7, 8, 12, 16, 20))
        assert all(key in names[i] for i in (6, 7, 12, 16, 20))
        assert all(model in names[i] for i in (8, 12, 16, 20))
        assert 'Vec<' in names[16] and model not in names[6] and key not in names[8]
        symbol, = census.demangle([fn[0]])
        f, = [f for f in frames if f['start'] == a]
        assert f['end'] == a + len(body)
        windows.append(dict(start=a, end=f['end'], offset=len(pool), component='foundation',
                            dependency=None, symbol='JSON L1Map global vote rows (model) ' + symbol,
                            relocations=rel, bindings=bindings, names=names, constants=constants,
                            caller=hex(caller), site=hex(site), unregistered_helper_checks=helpers,
                            body_sha256=digest(body), target_body_sha256=digest(code),
                            exception_table=unwind(t, f, obj, fn),
                            **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **result))
        pool.extend(body)
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'],
              len(rel), constants, flush=True)
        for dest, info in helpers.items():
            print('helper', dest, info['compiled'], info['target'], info.get('qualified'), info.get('raw'), flush=True)
        # A valid but incorrect function entry is a stronger substitution than a bit flip.
        pos = rel[6]['offset']
        for idx in (7, 8, 12):
            wrong = bytearray(code)
            struct.pack_into('<i', wrong, pos, EXPECTED[a][idx] - a - pos - 4)
            assert census.byte_progress.compare(body, wrong, rel)['relocation_qualified']
            try:
                resolve(t, a, wrong, rel)
            except AssertionError:
                print('rejected alternate drop', hex(EXPECTED[a][idx]), 'at', hex(a+pos), flush=True)
            else:
                raise AssertionError('accepted incorrect cleanup')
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
    doc = dict(target_sha256=census.SHA, windows_total=len(windows), bytes_total=len(pool),
               variant_table=hex(0x6491fa8), variant_names=tag_list,
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def edges(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def ins(a):
        return list(md.disasm_lite(target.body(a), a))

    for parent, site, child in [
        (0x405be20, 0x405c17b, 0x3c7b1d0),
        (0x405be20, 0x405c412, 0x3c7b1d0),
        (0x3c7b1d0, 0x3c7b402, START),
        (START, 0x3739b12, 0x4730610),
        (0x4730610, 0x4730694, 0x3fb8680),
        (0x3fb8680, 0x3fb8749, 0x468f3a0),
        (START, 0x3739b59, 0x3f4a000),
        (0x3f4a000, 0x3f4a097, 0x4105ad0),
        (0x4105ad0, 0x4105d7a, 0x3c89e90),
        (0x4105ad0, 0x4105dde, 0x3ca1ae0),
        (0x3c89e90, 0x3c8a0c2, 0x3754eb0),
        (0x3ca1ae0, 0x3ca1d12, 0x374d230),
        (0x3754eb0, 0x375500a, 0x3fd2750),
        (0x374d230, 0x374d3aa, 0x3fd2750),
    ]:
        assert (site, 5, 'call', hex(child)) in ins(parent), hex(site)
        print(hex(parent), hex(site), 'calls', hex(child), flush=True)

    def lea(base, site):
        assert any(p == site and op == 'lea' and 'rip' in arg for p, _, op, arg in ins(base))
        return site + 7 + struct.unpack('<i', t.read(site+3, 4))[0]

    assert lea(0x468f3a0, 0x468f7bb) == 0x6491fa8
    for base, site, text in [
        (0x405be20, 0x405c6c6, b'struct UniqueKeyState with 2 elements'),
        (0x405be20, 0x405c743, b'vts'),
        (0x4105ad0, 0x4106089, b'vks'),
        (0x4105ad0, 0x410645b, b'hvs'),
        (0x4105ad0, 0x41064e7, b'struct ValueState with 2 elements'),
    ]:
        addr = lea(base, site)
        value = t.rel.get(addr, addr)
        assert t.read(value, len(text)) == text, hex(site)
        print(hex(site), hex(value), text.decode(), flush=True)
    for a, site, op, arg in [
        (START, 0x3739ac0, 'imul', 'rdi, rbx, 0x130'),
        (START, 0x3739b21, 'cmp', 'rbx, 0x86'),
        (START, 0x3739be2, 'cmp', 'rbx, 0x87'),
        (START, 0x3739c05, 'cmp', 'rbx, 0x86'),
        (START, 0x3739c3e, 'jne', '0x3739ac0'),
        (START, 0x3739c95, 'je', '0x3739d5c'),
        (0x4730610, 0x47306a1, 'cmp', 'eax, 0x72'),
        (0x43bd0f0, 0x43bd11c, 'mov', 'r9d, 0x130'),
        (0x43bc590, 0x43bc5bc, 'mov', 'r9d, 0x20'),
        (0x43bc600, 0x43bc62c, 'mov', 'r9d, 0x14'),
        (0x3d86ec0, 0x3d86f1b, 'shl', 'rsi, 5'),
        (0x3d86ec0, 0x3d86f94, 'shl', 'rax, 2'),
        (0x3d86ec0, 0x3d86f98, 'lea', 'rsi, [rax + rax*4]'),
    ]:
        assert any(p == site and i == op and operand == arg for p, _, i, operand in ins(a)), hex(site)
        print(hex(site), op, arg, flush=True)
    assert target.plt_import(RESUME) == '_Unwind_Resume'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = census.Target(), rebuild.Target()
    print('node115', digest(t.raw), flush=True)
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
        print(name, digest(data), flush=True)
    census.HERE = HERE
    census.verify()
    print('verified two builds, fields, xrefs, growth, CFI, LSDA, shift, opcode and binding controls', flush=True)
