"""RE-001 #3906. Follow the Date/Wei JSON visitor's key relocation."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROWS = HERE.parent / 'RE-001-node115-foundation-json-date-wei'
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records

A = 0x3f47d40
CALLER = 0x3738670
SITE = 0x37386e3
# Type, operand VA (slot for GOTPCREL) and resolved address.
FIELDS = [(4, 0x3f479f0, 0x3f479f0), (9, 0x64e08f8, 0x5c56b60),
          (4, 0x44ebd10, 0x44ebd10), (2, 0x648f428, 0x648f428),
          (9, 0x64df520, 0x1681da0)]


def bind(t, code, fields):
    for r, (kind, slot, dest) in zip(fields, FIELDS, strict=True):
        pos = r['offset']
        assert (r['type'], r['addend']) == (kind, -4)
        assert A + pos + 4 + struct.unpack_from('<i', code, pos)[0] == slot
        if kind == 9:
            assert t.rel[slot] == dest
        if kind != 2:
            assert dest in t.fde


def location(t, obj, sym, older):
    i, off, size = obj.referent(sym, 0)
    assert size == 24
    kind, path, add = obj.relocs[i][off]
    assert (kind, add) == (1, 0)
    n, line, col = struct.unpack_from('<QII', obj.bytes(i), off + 8)
    start = path['st_value']
    suffix = b'serde_json-1.0.140/src/read.rs' if older else b'serde_json-1.0.154/src/read.rs'
    assert obj.bytes(path['st_shndx'])[start:start+n].endswith(suffix)
    assert (line, col) == (570 if older else 597, 9)
    va = FIELDS[3][1]
    assert struct.unpack('<QII', t.read(va+8, 16)) == (60, 570, 9)
    assert t.read(t.rel[va], 60).endswith(b'serde_json/src/read.rs')
    print(f'Location serde_json/src/read.rs, probe {line}:{col} vs target 570:9', flush=True)


def cfi(t, frame, obj, fn):
    i, = [i for i, section in enumerate(obj.sections) if section.name == '.eh_frame']
    loc, = [x for x, (kind, sym, add) in obj.relocs[i].items()
            if kind == 2 and not add and sym['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    assert frame['lsda'] is None
    assert raw[cie:cie+24] == t.read(frame['cie'], 24)
    original = t.read(frame['fde'], 44)
    compiled = raw[start:start+44]
    assert compiled[:4] == original[:4] == struct.pack('<I', 40)
    assert compiled[12:] == original[12:] and compiled[8:12] == bytes(4)
    print('CIE', raw[cie:cie+24].hex(), 'object FDE', compiled.hex(), 'target', original.hex(), flush=True)


def edges(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def instructions(a):
        return {x: (op, text) for x, _, op, text in md.disasm_lite(t.read(a, t.fde[a]-a), a)}
    for caller, site in [(CALLER, SITE), (0x3741960, 0x37419d5), (0x3758e60, 0x3758ef9)]:
        assert instructions(caller)[site] == ('call', hex(A))
        print(hex(caller), hex(site), 'calls', hex(A), flush=True)
    decoded = instructions(A)
    for site, op, text in [
        (0x3f47d50, 'call', '0x3f479f0'),
        (0x3f47d55, 'cmp', 'byte ptr [rsp], 1'),
        (0x3f47d59, 'jne', '0x3f47d6c'),
        (0x3f47d6c, 'cmp', 'byte ptr [rsp + 1], 0'),
        (0x3f47d71, 'je', '0x3f47dce'),
        (0x3f47d7a, 'cmp', 'rax, -1'),
        (0x3f47d7e, 'je', '0x3f47def'),
        (0x3f47d84, 'inc', 'rax'),
        (0x3f47d9c, 'cmp', 'dword ptr [rsp], 2'),
        (0x3f47da5, 'je', '0x3f47dc2'),
        (0x3f47db1, 'call', '0x44ebd10'),
        (0x3f47db6, 'cmp', 'dword ptr [rsp + 0x18], 1'),
        (0x3f47dbb, 'jne', '0x3f47de0'),
        (0x3f47dc6, 'mov', 'dword ptr [rbx], 1'),
        (0x3f47dce, 'mov', 'qword ptr [rbx], 0'),
        (0x3f47de4, 'mov', 'dword ptr [rbx + 4], eax'),
    ]:
        assert decoded[site] == (op, text), decoded[site]
        print(hex(site), op, text, flush=True)


# The two direct callees are controls only. Follow their actual symbol references.
def helpers(t, obj, fn, functions, definitions):
    specs = {
        0: (0x3f479f0, [(4, -4, 0x3ef1a90), (2, -4, 0x647dd08), (9, -4, 0x64df520)]),
        2: (0x44ebd10, [(2, -4, 0x6405480), (2, 188, 0x6405540), (4, -4, 0x1620be0),
                       (9, -4, 0x64e1b48), (4, -4, 0x46f37a0)]),
    }
    for index, (a, targets) in specs.items():
        ref = fn[2][index][2]
        name = ref.name or obj.sections[ref['st_shndx']].name.removeprefix('.text.')
        (_, helper), = functions[name]
        body = helper[1]
        code = t.read(a, t.fde[a] - a)
        assert len(body) == len(code)
        result = census.byte_progress.compare(body, code, census.rows_for(helper))
        assert result['relocation_qualified']
        print('callee control', hex(a), digest(body), digest(code), result, flush=True)
        for (pos, kind, sym, add), spec in zip(helper[2], targets, strict=True):
            dest = a + pos + 4 + struct.unpack_from('<i', code, pos)[0]
            assert (kind, add, dest) == spec
            if kind == 9:
                assert t.rel[dest] == {0x64df520: 0x1681da0, 0x64e1b48: 0x1627430}[dest]
            if kind == 4:
                assert dest in t.fde
            print('field', hex(pos), kind, add, hex(dest), flush=True)
    # The two PC32 references point to the beginning and one-past-end.
    first, last = helper[2][:2]
    assert first[2].name == last[2].name
    table, sym = definitions[first[2].name]
    i, off, size = table.referent(sym, 0)
    base = 0x6405480
    data = table.bytes(i)[off:off+size]
    assert size == 192 and data == t.read(base, size)
    pointers = {p-off: r for p, r in table.relocs[i].items() if off <= p < off+size}
    assert sorted(pointers) == [56, 128] == [p for p in range(size) if base+p in t.rel]
    for p, (kind, ref, add) in pointers.items():
        assert (kind, add, t.rel[base+p]) == (1, 0, 0x46c5e8)
        src, sym = definitions[ref.name]
        section, at, length = src.referent(sym, 0)
        assert length == 1 and src.bytes(section)[at:at+1] == t.read(t.rel[base+p], 1) == b'-'
        assert int.from_bytes(data[p+8:p+16], 'little') == 1
    print('format table', hex(base), size, digest(data), 'two single hyphens at +56 and +128', flush=True)


def compare(t, frame, directory, control=False, older=False):
    functions, definitions = {}, {}
    for path in sorted((directory / 'x86_64-unknown-linux-gnu/release/deps').glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith("anon.") and isinstance(sym["st_shndx"], int):
                definitions[sym.name] = obj, sym
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append((obj, fn))
    caller, = [w for w in json.loads((ROWS / 'census.json').read_bytes())['windows'] if w['start'] == CALLER]
    parent, = [(o, f) for copies in functions.values() for o, f in copies
               if digest(f[1]) == caller['body_sha256']]
    obj, fn = parent
    assert census.byte_progress.compare(fn[1], t.read(CALLER, len(fn[1])), census.rows_for(fn))['relocation_qualified']
    pos, kind, sym, add = fn[2][0]
    assert (pos, kind, add) == (SITE-CALLER+1, 4, -4)
    name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
    (obj, fn), = functions[name]
    symbol, = census.demangle([name])
    assert 'next_key_seed::<core::marker::PhantomData<row_reads::Date>>' in symbol
    body = fn[1]
    if control:
        assert len(body) == 414
        refs = [sym.name or obj.sections[sym['st_shndx']].name for _, _, sym, _ in fn[2]]
        assert not any('has_next_key' in n for n in refs)
        assert any('peek_error' in n for n in refs)
        print('single key control', len(body), digest(body), 'no call to has_next_key', flush=True)
        return
    assert len(body) == frame['end'] - A == 188
    code = t.read(A, len(body))
    fields = census.rows_for(fn)
    assert not census.operand_check(t, obj, fn, A)[1]
    bind(t, code, fields)
    metrics = census.byte_progress.compare(body, code, fields)
    assert metrics['relocation_qualified']
    helper_sizes, names = {}, []
    for r, (_, kind, sym, _), (_, slot, dest) in zip(fields, fn[2], FIELDS, strict=True):
        assert body[r['offset']:r['offset']+4] == bytes(4)
        r.pop('symbol')
        if kind == 2:
            location(t, *definitions[sym.name], older)
            names.append('Location')
            continue
        ref = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(ref)
        if ref in functions:
            (_, helper), = functions[ref]
            helper_sizes[hex(dest)] = [len(helper[1]), t.fde[dest] - dest]
    names = census.demangle(names)
    for role, name in zip(('has_next_key', 'parse_str', 'NaiveDateVisitor', 'Location', 'add_overflow'),
                          names, strict=True):
        assert role in name, name
    print(hex(SITE), 'calls', hex(A), len(body), metrics['raw_equal_bytes'],
          metrics['equal_non_relocation_bytes'], names, helper_sizes, flush=True)
    for path in sorted((directory / 'x86_64-unknown-linux-gnu/release/deps').glob('row_reads-*.chrono-*.o')):
        dep = census.Obj(path)
        for sym in dep.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                definitions[sym.name] = dep, sym
    parse = fn[2][1][2].name
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    parsed, = [f[1] for path in deps.glob('row_reads-*.serde_json-*.o')
               for f in census.Obj(path).funcs if f[0] == parse]
    address = FIELDS[1][2]
    original = t.read(address, t.fde[address] - address)
    assert (len(parsed), len(original)) == (1069, 619)
    print('parse_str extent mismatch', len(parsed), digest(parsed), len(original), digest(original), flush=True)
    helpers(t, obj, fn, functions, definitions)
    cfi(t, frame, obj, fn)
    # Every one-bit change tested here must fail either comparison or destination checks.
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        if census.byte_progress.compare(body, changed, fields)['relocation_qualified']:
            try:
                bind(t, changed, fields)
            except AssertionError:
                continue
            raise AssertionError(i)
    assert not census.byte_progress.compare(body, t.read(A+1, len(body)), fields)['relocation_qualified']
    for idx, other in [(2, 0x472e8c0), (3, 0x6479d30)]:
        assert other in t.fde or other in t.rel
        changed = bytearray(code)
        pos = fields[idx]['offset']
        struct.pack_into('<i', changed, pos, other - A - pos - 4)
        assert census.byte_progress.compare(body, changed, fields)['relocation_qualified']
        try:
            bind(t, changed, fields)
        except AssertionError:
            print('rejected', hex(other), 'at', hex(A+pos), flush=True)
        else:
            raise AssertionError('accepted wrong destination')
    row = dict(**frame, offset=0, component='foundation', dependency='vendored-crates',
               symbol='serde_json 1.0.154 Date key JSON (model) ' + symbol,
               caller=hex(CALLER), site=hex(SITE), relocations=fields, names=names,
               bindings=[[hex(slot), hex(dest)] for _, slot, dest in FIELDS],
               helper_extents=helper_sizes, body_sha256=digest(body), target_body_sha256=digest(code), **metrics)
    return body, row


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--control', required=True, type=Path)
    parser.add_argument('--older', type=Path)
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t = census.Target()
    print('node115', digest(t.raw), flush=True)
    edges(t)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == A]
    assert cies[frame['cie']]['augmentation'] == 'zR'
    compare(t, frame, args.control, control=True)
    first, second = [compare(t, frame, d) for d in args.dirs]
    assert first == second
    if args.older:
        print('serde_json 1.0.140 control', flush=True)
        assert compare(t, frame, args.older, older=True) == first
    body, row = first
    doc = dict(target_sha256=census.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], windows=[row])
    for name, data in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data), flush=True)
    census.HERE = HERE
    census.verify()
    print('verified two builds, shift, bit flip at every offset, bindings and CFI', flush=True)
