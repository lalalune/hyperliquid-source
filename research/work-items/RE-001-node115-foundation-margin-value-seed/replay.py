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


def location(t, obj, sym):
    i, off, size = obj.referent(sym, 0)
    if not (size == 24):
        raise AssertionError()
    kind, path, add = obj.relocs[i][off]
    if not ((kind, add) == (1, 0)):
        raise AssertionError()
    n, line, col = struct.unpack_from('<QII', obj.bytes(i), off + 8)
    start = path['st_value']
    if not (obj.bytes(path['st_shndx'])[start:start+n].endswith(b'serde_json-1.0.154/src/read.rs')):
        raise AssertionError()
    if not ((line, col) == (597, 9)):
        raise AssertionError()
    va = FIELDS[3][1]
    if not (struct.unpack('<QII', t.read(va+8, 16)) == (60, 570, 9)):
        raise AssertionError()
    if not (t.read(t.rel[va], 60).endswith(b'serde_json/src/read.rs')):
        raise AssertionError()
    print('Location serde_json/src/read.rs, probe 597:9 vs target 570:9')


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
    if not (instructions(CALLER)[SITE] == ('call', hex(A))):
        raise AssertionError()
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
        if not (decoded[site] == (op, text)):
            raise AssertionError(decoded[site])
        print(hex(site), op, text)
    mask = int.from_bytes(t.read(0x3f4a564, 8), 'little')
    for b in range(256):
        branch = 6 if b > 58 else 'skip' if mask >> b & 1 else 'value' if b == 58 else 6
        if not (branch == ('skip' if b in b' \t\r\n' else 'value' if b == ord(':') else 6)):
            raise AssertionError()
    print('delimiter classes over 256 bytes verified')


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
    if not (census.byte_progress.compare(fn[1], t.read(CALLER, len(fn[1])), census.rows_for(fn))['relocation_qualified']):
        raise AssertionError()
    pos, kind, sym, add = fn[2][2]
    if not ((pos, kind, add) == (SITE-CALLER+1, 4, -4)):
        raise AssertionError()
    name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
    (obj, fn), = functions[name]
    symbol, = census.demangle([name])
    if not ('next_value_seed::<core::marker::PhantomData<row_reads::MarginTable>>' in symbol):
        raise AssertionError()
    body = fn[1]
    if not (len(body) == frame['end'] - A == 242):
        raise AssertionError()
    code = t.read(A, len(body))
    fields = census.rows_for(fn)
    if not (not census.operand_check(t, obj, fn, A)[1]):
        raise AssertionError()
    bind(t, code, fields)
    metrics = census.byte_progress.compare(body, code, fields)
    if not (metrics['relocation_qualified']):
        raise AssertionError()
    helpers, names = {}, []
    for r, (_, kind, sym, _), (_, slot, dest) in zip(fields, fn[2], FIELDS, strict=True):
        if not (body[r['offset']:r['offset']+4] == bytes(4)):
            raise AssertionError()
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
        if not (role in name):
            raise AssertionError(name)
    print(hex(SITE), 'calls', hex(A), len(body), metrics['raw_equal_bytes'],
          metrics['equal_non_relocation_bytes'], names, helpers)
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
    for idx, other in [(1, 0x3349dc0), (3, 0x6479d30)]:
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
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    edges(t)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == A]
    if not (cies[frame['cie']]['augmentation'] == 'zR'):
        raise AssertionError()
    first, second = [compare(t, frame, d) for d in args.dirs]
    if not (first == second):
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
