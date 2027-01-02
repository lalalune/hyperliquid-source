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
        if not ((r['type'], r['addend']) == (kind, -4)):
            raise AssertionError()
        if not (A + pos + 4 + struct.unpack_from('<i', code, pos)[0] == slot):
            raise AssertionError()
        if kind == 9:
            if not (t.rel[slot] == dest):
                raise AssertionError()
        if kind != 2:
            if not (dest in t.fde):
                raise AssertionError()


def location(t, obj, sym, older):
    i, off, size = obj.referent(sym, 0)
    if not (size == 24):
        raise AssertionError()
    kind, path, add = obj.relocs[i][off]
    if not ((kind, add) == (1, 0)):
        raise AssertionError()
    n, line, col = struct.unpack_from('<QII', obj.bytes(i), off + 8)
    start = path['st_value']
    suffix = b'serde_json-1.0.140/src/read.rs' if older else b'serde_json-1.0.154/src/read.rs'
    if not (obj.bytes(path['st_shndx'])[start:start+n].endswith(suffix)):
        raise AssertionError()
    if not ((line, col) == (570 if older else 597, 9)):
        raise AssertionError()
    va = FIELDS[3][1]
    if not (struct.unpack('<QII', t.read(va+8, 16)) == (60, 570, 9)):
        raise AssertionError()
    if not (t.read(t.rel[va], 60).endswith(b'serde_json/src/read.rs')):
        raise AssertionError()
    print(f'Location serde_json/src/read.rs, probe {line}:{col} vs target 570:9')


def cfi(t, frame, obj, fn):
    i, = [i for i, section in enumerate(obj.sections) if section.name == '.eh_frame']
    loc, = [x for x, (kind, sym, add) in obj.relocs[i].items()
            if kind == 2 and not add and sym['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    if not (frame['lsda'] is None):
        raise AssertionError()
    if not (raw[cie:cie+24] == t.read(frame['cie'], 24)):
        raise AssertionError()
    original = t.read(frame['fde'], 44)
    compiled = raw[start:start+44]
    if not (compiled[:4] == original[:4] == struct.pack('<I', 40)):
        raise AssertionError()
    if not (compiled[12:] == original[12:] and compiled[8:12] == bytes(4)):
        raise AssertionError()
    print('CIE', raw[cie:cie+24].hex(), 'object FDE', compiled.hex(), 'target', original.hex())


def edges(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def instructions(a):
        return {x: (op, text) for x, _, op, text in md.disasm_lite(t.read(a, t.fde[a]-a), a)}
    for caller, site in [(CALLER, SITE), (0x3741960, 0x37419d5), (0x3758e60, 0x3758ef9)]:
        if not (instructions(caller)[site] == ('call', hex(A))):
            raise AssertionError()
        print(hex(caller), hex(site), 'calls', hex(A))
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
        if not (decoded[site] == (op, text)):
            raise AssertionError(decoded[site])
        print(hex(site), op, text)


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
        if not (len(body) == len(code)):
            raise AssertionError()
        result = census.byte_progress.compare(body, code, census.rows_for(helper))
        if not (result['relocation_qualified']):
            raise AssertionError()
        print('callee control', hex(a), digest(body), digest(code), result)
        for (pos, kind, sym, add), spec in zip(helper[2], targets, strict=True):
            dest = a + pos + 4 + struct.unpack_from('<i', code, pos)[0]
            if not ((kind, add, dest) == spec):
                raise AssertionError()
            if kind == 9:
                if not (t.rel[dest] == {0x64df520: 0x1681da0, 0x64e1b48: 0x1627430}[dest]):
                    raise AssertionError()
            if kind == 4:
                if not (dest in t.fde):
                    raise AssertionError()
            print('field', hex(pos), kind, add, hex(dest))
    # The two PC32 references point to the beginning and one-past-end.
    first, last = helper[2][:2]
    if not (first[2].name == last[2].name):
        raise AssertionError()
    table, sym = definitions[first[2].name]
    i, off, size = table.referent(sym, 0)
    base = 0x6405480
    data = table.bytes(i)[off:off+size]
    if not (size == 192 and data == t.read(base, size)):
        raise AssertionError()
    pointers = {p-off: r for p, r in table.relocs[i].items() if off <= p < off+size}
    if not (sorted(pointers) == [56, 128] == [p for p in range(size) if base+p in t.rel]):
        raise AssertionError()
    for p, (kind, ref, add) in pointers.items():
        if not ((kind, add, t.rel[base+p]) == (1, 0, 0x46c5e8)):
            raise AssertionError()
        src, sym = definitions[ref.name]
        section, at, length = src.referent(sym, 0)
        if not (length == 1 and src.bytes(section)[at:at+1] == t.read(t.rel[base+p], 1) == b'-'):
            raise AssertionError()
        if not (int.from_bytes(data[p+8:p+16], 'little') == 1):
            raise AssertionError()
    print('format table', hex(base), size, digest(data), 'two single hyphens at +56 and +128')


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
    if not (census.byte_progress.compare(fn[1], t.read(CALLER, len(fn[1])), census.rows_for(fn))['relocation_qualified']):
        raise AssertionError()
    pos, kind, sym, add = fn[2][0]
    if not ((pos, kind, add) == (SITE-CALLER+1, 4, -4)):
        raise AssertionError()
    name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
    (obj, fn), = functions[name]
    symbol, = census.demangle([name])
    if not ('next_key_seed::<core::marker::PhantomData<row_reads::Date>>' in symbol):
        raise AssertionError()
    body = fn[1]
    if control:
        if not (len(body) == 414):
            raise AssertionError()
        refs = [sym.name or obj.sections[sym['st_shndx']].name for _, _, sym, _ in fn[2]]
        if not (not any('has_next_key' in n for n in refs)):
            raise AssertionError()
        if not (any('peek_error' in n for n in refs)):
            raise AssertionError()
        print('single key control', len(body), digest(body), 'no call to has_next_key')
        return
    if not (len(body) == frame['end'] - A == 188):
        raise AssertionError()
    code = t.read(A, len(body))
    fields = census.rows_for(fn)
    if not (not census.operand_check(t, obj, fn, A)[1]):
        raise AssertionError()
    bind(t, code, fields)
    metrics = census.byte_progress.compare(body, code, fields)
    if not (metrics['relocation_qualified']):
        raise AssertionError()
    helper_sizes, names = {}, []
    for r, (_, kind, sym, _), (_, slot, dest) in zip(fields, fn[2], FIELDS, strict=True):
        if not (body[r['offset']:r['offset']+4] == bytes(4)):
            raise AssertionError()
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
        if not (role in name):
            raise AssertionError(name)
    print(hex(SITE), 'calls', hex(A), len(body), metrics['raw_equal_bytes'],
          metrics['equal_non_relocation_bytes'], names, helper_sizes)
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
    if not ((len(parsed), len(original)) == (1069, 619)):
        raise AssertionError()
    print('parse_str extent mismatch', len(parsed), digest(parsed), len(original), digest(original))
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
    if not (not census.byte_progress.compare(body, t.read(A+1, len(body)), fields)['relocation_qualified']):
        raise AssertionError()
    for idx, other in [(2, 0x472e8c0), (3, 0x6479d30)]:
        if not (other in t.fde or other in t.rel):
            raise AssertionError()
        changed = bytearray(code)
        pos = fields[idx]['offset']
        struct.pack_into('<i', changed, pos, other - A - pos - 4)
        if not (census.byte_progress.compare(body, changed, fields)['relocation_qualified']):
            raise AssertionError()
        try:
            bind(t, changed, fields)
        except AssertionError:
            print('rejected', hex(other), 'at', hex(A+pos))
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
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    edges(t)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == A]
    if not (cies[frame['cie']]['augmentation'] == 'zR'):
        raise AssertionError()
    compare(t, frame, args.control, control=True)
    first, second = [compare(t, frame, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    if args.older:
        print('serde_json 1.0.140 control')
        if not (compare(t, frame, args.older, older=True) == first):
            raise AssertionError()
    body, row = first
    doc = dict(target_sha256=census.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], windows=[row])
    for name, data in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, shift, bit flip at every offset, bindings and CFI')
