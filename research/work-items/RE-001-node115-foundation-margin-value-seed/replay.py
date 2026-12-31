"""RE-001 #3906. Follow the MarginTable JSON visitor's value relocation."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROWS = HERE.parent / 'RE-001-node115-foundation-margin-table-rows'
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records

A = 0x3f4a540
CALLER = 0x375da20
SITE = 0x375db18
# Type, operand VA (slot for GOTPCREL) and resolved address.
FIELDS = [(4, 0x3ef1a90, 0x3ef1a90), (4, 0x40ff620, 0x40ff620),
          (9, 0x64e4ce8, 0x3896d80), (2, 0x647dd08, 0x647dd08),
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


def location(t, obj, sym):
    i, off, size = obj.referent(sym, 0)
    assert size == 24
    kind, path, add = obj.relocs[i][off]
    assert (kind, add) == (1, 0)
    n, line, col = struct.unpack_from('<QII', obj.bytes(i), off + 8)
    start = path['st_value']
    assert obj.bytes(path['st_shndx'])[start:start+n].endswith(b'serde_json-1.0.154/src/read.rs')
    assert (line, col) == (597, 9)
    va = FIELDS[3][1]
    assert struct.unpack('<QII', t.read(va+8, 16)) == (60, 570, 9)
    assert t.read(t.rel[va], 60).endswith(b'serde_json/src/read.rs')
    print('Location serde_json/src/read.rs, probe 597:9 vs target 570:9', flush=True)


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
    assert instructions(CALLER)[SITE] == ('call', hex(A))
    decoded = instructions(A)
    for site, op, text in [
        (0x3f4a556, 'jae', '0x3f4a596'),
        (0x3f4a562, 'movabs', 'rdi, 0x100002600'),
        (0x3f4a572, 'cmp', 'r8, 0x3a'),
        (0x3f4a576, 'ja', '0x3f4a617'),
        (0x3f4a57c, 'bt', 'rdi, r8'),
        (0x3f4a580, 'jae', '0x3f4a5bf'),
        (0x3f4a596, 'mov', 'qword ptr [rsp + 8], 3'),
        (0x3f4a5bf, 'cmp', 'r8, 0x3a'),
        (0x3f4a5c3, 'jne', '0x3f4a617'),
        (0x3f4a5c8, 'je', '0x3f4a625'),
        (0x3f4a5d3, 'call', '0x40ff620'),
        (0x3f4a5df, 'jno', '0x3f4a600'),
        (0x3f4a617, 'mov', 'qword ptr [rsp + 8], 6'),
    ]:
        assert decoded[site] == (op, text), decoded[site]
        print(hex(site), op, text, flush=True)
    mask = int.from_bytes(t.read(0x3f4a564, 8), 'little')
    for b in range(256):
        branch = 6 if b > 58 else 'skip' if mask >> b & 1 else 'value' if b == 58 else 6
        assert branch == ('skip' if b in b' \t\r\n' else 'value' if b == ord(':') else 6)
    print('delimiter classes over 256 bytes verified', flush=True)


def compare(t, frame, directory):
    functions = {}
    for path in sorted((directory / 'x86_64-unknown-linux-gnu/release/deps').glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = census.Obj(path)
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append((obj, fn))
    caller, = [w for w in json.loads((ROWS / 'census.json').read_bytes())['windows'] if w['start'] == CALLER]
    parent, = [(o, f) for copies in functions.values() for o, f in copies
               if digest(f[1]) == caller['body_sha256']]
    obj, fn = parent
    assert census.byte_progress.compare(fn[1], t.read(CALLER, len(fn[1])), census.rows_for(fn))['relocation_qualified']
    pos, kind, sym, add = fn[2][2]
    assert (pos, kind, add) == (SITE-CALLER+1, 4, -4)
    name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
    (obj, fn), = functions[name]
    symbol, = census.demangle([name])
    assert 'next_value_seed::<core::marker::PhantomData<row_reads::MarginTable>>' in symbol
    body = fn[1]
    assert len(body) == frame['end'] - A == 242
    code = t.read(A, len(body))
    fields = census.rows_for(fn)
    assert not census.operand_check(t, obj, fn, A)[1]
    bind(t, code, fields)
    metrics = census.byte_progress.compare(body, code, fields)
    assert metrics['relocation_qualified']
    helpers, names = {}, []
    for r, (_, kind, sym, _), (_, slot, dest) in zip(fields, fn[2], FIELDS, strict=True):
        assert body[r['offset']:r['offset']+4] == bytes(4)
        r.pop('symbol')
        if kind == 2:
            location(t, obj, sym)
            names.append('Location')
            continue
        ref = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(ref)
        if ref in functions:
            (_, helper), = functions[ref]
            helpers[hex(dest)] = [len(helper[1]), t.fde[dest] - dest]
    names = census.demangle(names)
    for role, name in zip(('peek_error', 'MarginTableSerde', 'take_table', 'Location', 'add_overflow'),
                          names, strict=True):
        assert role in name, name
    print(hex(SITE), 'calls', hex(A), len(body), metrics['raw_equal_bytes'],
          metrics['equal_non_relocation_bytes'], names, helpers, flush=True)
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
    for idx, other in [(1, 0x3349dc0), (3, 0x6479d30)]:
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
               symbol='serde_json 1.0.154 MarginTable JSON (model) ' + symbol,
               caller=hex(CALLER), site=hex(SITE), relocations=fields, names=names,
               bindings=[[hex(slot), hex(dest)] for _, slot, dest in FIELDS],
               helper_extents=helpers, body_sha256=digest(body), target_body_sha256=digest(code), **metrics)
    return body, row


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t = census.Target()
    print('node115', digest(t.raw), flush=True)
    edges(t)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == A]
    assert cies[frame['cie']]['augmentation'] == 'zR'
    first, second = [compare(t, frame, d) for d in args.dirs]
    assert first == second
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
