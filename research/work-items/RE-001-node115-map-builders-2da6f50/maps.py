"""RE-001 #3906. Four SmallMap builders, their readers and linked helpers."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-text-builders-2dacee0'))
from builders import BCMP, FIXED, FREE, PANIC, RESUME, c, check_cie, edge, fde_extents
from builders import helper, imported, linked, resolve, sha, unwind
from levels import lea

FEE, CAP, ORACLE, ARCHIVE = 0x2d9ef20, 0x2da51c0, 0x2da6f50, 0x2dabca0
CASES = {
    FEE: ('alloc::string::String, map_rows::UnvalidatedHip3DeployerFee', 427, 0x36f6630,
          [0x24d5f10, 0x26cd230, BCMP, 0x2326380, FREE, 0x23acde0, 0x64e81e8,
           0x2de8d20, RESUME, 0x2decaa0, RESUME, PANIC]),
    CAP: ('alloc::string::String, core::option::Option<u64>', 426, 0x36f21a0,
          [0x24cee80, 0x26ce3f0, BCMP, 0x2328620, FREE, 0x23a9e90, 0x64e83a0,
           0x2ded7e0, RESUME, 0x2def7f0, RESUME]),
    ORACLE: ('alt_state_decode::votes::ReferenceOracleScalar, '
             'alt_state_decode::votes::UnvalidatedReferenceOracleConfigChange', 449, 0x36e6e90,
             [FREE, 0x23a31a0, FREE, 0x24d61d0, 0x26c6c10, 0x64e8420,
              0x2de9b00, RESUME, 0x2ded990, RESUME, PANIC]),
    ARCHIVE: ('map_rows::ReadPrecompileInput, map_rows::ReadPrecompileResult', 471, 0x4f406a0,
              [0x24d42d0, 0x26ce820, BCMP, 0x2325100, FREE, 0x23a4300, 0x64e8570,
               0x2de0200, PANIC, FREE, RESUME, 0x2de5790, RESUME, PANIC]),
}

# Visitor FDE, constructor call, row or value call, reader.
READERS = {
    FEE: [(0x2792220, 0x2792442, 0x279231d, 0x21e34f0),
          (0x2815930, 0x2815b52, 0x2815a2d, 0x21f1c00),
          (0x27b9380, 0x27b9597, 0x27b946a, 0x21e2fa0),
          (0x27e7450, 0x27e7667, 0x27e753a, 0x21ecc20)],
    CAP: [(0x27a6ca0, 0x27a6e43, 0x27a6d63, 0x21e5b50),
          (0x2804f80, 0x2805123, 0x2805043, 0x21e8230),
          (0x27ad7d0, 0x27ad97b, 0x27ad893, 0x21e66b0),
          (0x27d62f0, 0x27d649b, 0x27d63b3, 0x21e9ec0)],
    ORACLE: [(0x27f9290, 0x27f944a, 0x27f934b, 0x21e70d0),
             (0x2809e10, 0x2809faa, 0x2809e9e, 0x1dc9cd0),
             (0x28125e0, 0x28127a0, 0x281269b, 0x21ea740),
             (0x27b5240, 0x27b540a, 0x27b530a, 0x1dbe040),
             (0x27c1b40, 0x27c1d00, 0x27c1bfb, 0x21e6a90),
             (0x27c36e0, 0x27c389a, 0x27c379b, 0x21e6e40),
             (0x27e5400, 0x27e558a, 0x27e54fd, 0x264b310),
             (0x2807ac0, 0x2807c3b, 0x2807b98, 0x1b66c60),
             (0x27bf360, 0x27bf58f, 0x27bf4b7, 0x1983790)],
    ARCHIVE: [(0x27dbb20, 0x27dbd9e, 0x27dbc18, 0x1c35ed0),
              (0x2813940, 0x2813baf, 0x2813a73, 0x264dc40),
              (0x27b4150, 0x27b4407, 0x27b42ad, 0x17b0ce0)],
}


def paths(t):
    def call(start, site, dst):
        edge(t, start, site, dst)
        print(hex(start), hex(site), t.read(site, 5).hex(), hex(dst))

    def label(pos, value):
        if not (t.read(pos+8, 8) == struct.pack('<Q', len(value))):
            raise AssertionError()
        if not (t.read(t.rel[pos], len(value)) == value):
            raise AssertionError()
        print('label', hex(pos), hex(t.rel[pos]), value)

    for a, readers in READERS.items():
        for start, site, element, dst in readers:
            call(start, site, a)
            call(start, element, dst)
    for start, site, dst in [
        (0x286e6e0, 0x286e6f5, 0x1fa6cf0), (0x1fa6cf0, 0x1fa6d5b, 0x287acf0),
        (0x286ee50, 0x286ee68, 0x1fa8140), (0x1fa8140, 0x1fa818e, 0x287b080),
        (0x21e34f0, 0x21e35f0, 0x211a450), (0x21f1c00, 0x21f1dfc, 0x211a450),
        (0x21e2fa0, 0x21e307d, 0x20e8de0), (0x21ecc20, 0x21ece99, 0x20e8de0),
        (0x21e5b50, 0x21e5c3e, 0x200cae0), (0x21e8230, 0x21e8404, 0x200cae0),
        (0x21e66b0, 0x21e678a, 0x200d600), (0x21e9ec0, 0x21ea11f, 0x200d600),
        (0x200cae0, 0x200cbd5, 0x1fefdf0), (0x200d600, 0x200d680, 0x1ff05c0),
        (0x1dc9cd0, 0x1dc9deb, 0x2831210), (0x1dc9cd0, 0x1dc9eb4, 0x1ecafc0),
        (0x21e70d0, 0x21e7277, 0x2062270), (0x21ea740, 0x21ea927, 0x2100f20),
        (0x19505d0, 0x1950832, 0x1bca080), (0x1bca080, 0x1bca263, 0x27dbb20),
        (0x1bca080, 0x1bca578, 0x2813940), (0x27b4150, 0x27b424c, 0x1b8c5a0),
    ]:
        call(start, site, dst)
    if not (lea(t, 0x287b01e) == lea(t, 0x287b3a3) == 0x643ef28):
        raise AssertionError()
    if not (lea(t, 0x211a942) == lea(t, 0x20e9362) == 0x642b698):
        raise AssertionError()
    label(0x642b698, b'struct UnvalidatedHip3DeployerFee with 2 elements')
    if not (lea(t, 0x1ecb7e3) == 0x64222b8):
        raise AssertionError()
    label(0x64222b8, b'struct UnvalidatedReferenceOracleConfigChange with 5 elements')
    for index, word in [(7, b'setOpenInterestCaps'), (13, b'setDeployerFees')]:
        label(0x643ef28+16*index, word)
    for root, table_ref, index, arm, site, wrap, dispatch, decoder, left, right, group, i in [
        (0x286e6e0, 0x286e6ff, 7, 0x286e9c3, 0x286e9f8, 0x2128040, 0x2128090,
         0x1fdc660, 0x1fdc7e8, 0x1fdc716, CAP, 0),
        (0x286ee50, 0x286ee75, 7, 0x286f199, 0x286f1ce, 0x21225c0, 0x2122603,
         0x1fddfc0, 0x1fde107, 0x1fde047, CAP, 2),
        (0x286e6e0, 0x286e6ff, 13, 0x286ead3, 0x286eb08, 0x2126ee0, 0x2126f30,
         0x1fbce70, 0x1fbcff7, 0x1fbcf25, FEE, 0),
        (0x286ee50, 0x286ee75, 13, 0x286f2c8, 0x286f2fd, 0x2124690, 0x21246d3,
         0x1fd7780, 0x1fd78c6, 0x1fd7806, FEE, 2),
    ]:
        table = lea(t, table_ref)
        if not (t.read(table_ref+7, 9) == bytes.fromhex('486304814801c8ffe0')):
            raise AssertionError()
        if not (table + struct.unpack('<i', t.read(table+4*index, 4))[0] == arm):
            raise AssertionError()
        print('arm', hex(table), index, hex(arm))
        call(root, site, wrap)
        call(wrap, dispatch, decoder)
        call(decoder, left, READERS[group][i][0])
        call(decoder, right, READERS[group][i+1][0])
    for site, size in [(0x2815956, 56), (0x27d6315, 40), (0x27dbb39, 88)]:
        if not (t.read(site, 7 if size != 88 else 6)[-4:] == struct.pack('<I', (1 << 20)//size)):
            raise AssertionError()
    for site, raw in [(0x2da6fdd, '4885f67eee'), (0x2325139, 'ff5020'), (0x2325153, 'ff5020')]:
        if not (t.read(site, len(raw)//2).hex() == raw):
            raise AssertionError()


def objects(directory, count):
    units = sorted(directory.glob('retain.map_rows.*.rcgu.o'))
    if not (len(units) == count):
        raise AssertionError()
    index = {}
    for path in units:
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size):
            raise AssertionError()
        obj = c.Obj(path)
        for fn in obj.funcs:
            index.setdefault(fn[0], []).append((obj, fn))
    return index


def controls(t, start, code, source, fields, expected):
    def matches(addr, data):
        return (c.byte_progress.compare(source, data, fields)['relocation_qualified']
                and linked(addr, data, fields) == expected)
    for delta in [-1, 1]:
        if not (not matches(start+delta, t.read(start+delta, len(code)))):
            raise AssertionError()
    for i in range(len(code)):
        edited = bytearray(code)
        edited[i] ^= 1
        if not (not matches(start, edited)):
            raise AssertionError()
    band = [a for a in t.bylen[len(code)] if 0x2d98000 <= a < 0x2daf000]
    if not ([a for a in band if c.byte_progress.compare(
        source, t.read(a, len(code)), fields)['relocation_qualified']] == [start]):
        raise AssertionError()
    print('unique in band of', len(band), 'same-length FDEs, rejected shifts and', len(code), 'flips')


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    paths(t)
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    primary = objects(root/'link', 4)
    secondary = objects(root/'ten', 10)
    public = {s: entries[0] for s, entries in primary.items() if len(entries) == 1}
    pool = bytearray()
    rows = []
    for start, (types, size, sort, expected) in CASES.items():
        name = 'small_map::build::build::<' + types + '>'
        [(obj, fn)] = [entries[0] for s, entries in primary.items() if 'small_map5build5build' in s
                       and len(entries) == 1 and c.demangle([s])[0] == name]
        if not (frames[start]['end'] == t.fde[start] == start + len(fn[1]) == start + size):
            raise AssertionError()
        body = t.read(start, size)
        rel = c.rows_for(fn)
        diff = c.byte_progress.compare(fn[1], body, rel)
        if not (diff['relocation_qualified'] and linked(start, body, rel) == expected):
            raise AssertionError()
        counts, bad, _ = c.operand_check(t, obj, fn, start)
        if not (not bad):
            raise AssertionError()
        eh = unwind(t, obj, fn, frames[start])
        eh['cie_hex'] = check_cie(t, obj, fn, frames[start])
        print(hex(start), hex(t.fde[start]), name, sha(fn[1]), sha(body))
        print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
        print('raw', diff['raw_equal_bytes'], 'outside', diff['equal_non_relocation_bytes'])
        controls(t, start, body, fn[1], rel, expected)
        helpers = {}
        for dest, r, (offset, k, symbol, add) in zip(expected, rel, fn[2], strict=True):
            if not (k == (9 if dest in (BCMP, FREE, PANIC) or dest >= 0x64e8000 else 4)):
                raise AssertionError()
            if not (add == -4 and r['offset'] == offset):
                raise AssertionError()
            r['destination'] = hex(dest)
            print(offset, k, add, dest-start-offset-4, hex(dest))
            if k == 9 and dest != BCMP:
                r['pointee'] = hex(t.rel[dest])
            if dest in FIXED:
                if not (symbol.name.endswith(FIXED[dest])):
                    raise AssertionError()
                r['symbol'] = FIXED[dest]
                continue
            target = dest
            if k == 9:
                if not (t.rel[dest] == sort):
                    raise AssertionError()
                target = sort
            unit, child = resolve(obj, symbol, public)
            role = c.demangle([child[0]])[0]
            r['symbol'] = role
            if not (types in role):
                raise AssertionError()
            if not (frames[target]['end'] == t.fde[target]):
                raise AssertionError()
            first = helper(t, unit, child, target)
            tree = 'FromIterator' in role
            if not (first['status'] == ('length' if tree else 'code' if target == 0x4f406a0 else 'qualified')):
                raise AssertionError()
            print(hex(target), role, first['status'], first['compiled'], first['linked'])
            record = dict(four=first)
            if tree or target == sort:
                [(other, alt)] = secondary[child[0]]
                second = helper(t, other, alt, target)
                if not (second['status'] == ('code' if target == 0x4f406a0 else 'qualified')):
                    raise AssertionError()
                record['ten'] = second
                print('ten', hex(target), second['status'], second['compiled'], second['linked'])
                if tree:
                    unit, child = other, alt
            if target != 0x4f406a0:
                record['destinations'] = list(map(hex, linked(target, t.read(target, len(child[1])), c.rows_for(child))))
                if frames[target]['lsda'] is not None:
                    record['unwind'] = unwind(t, unit, child, frames[target])
                    check_cie(t, unit, child, frames[target])
            helpers[hex(target)] = record
        if not (len(helpers) == (6 if start == ORACLE else 7)):
            raise AssertionError()
        caller, call, _, _ = READERS[start][0]
        rows.append(dict(start=start, end=t.fde[start], component='foundation', dependency=None,
                         caller=hex(caller), call_site=hex(call), symbol='SmallMap '+name, rust_symbol=name,
                         offset=len(pool), body_sha256=sha(fn[1]), target_body_sha256=sha(body),
                         unwind=eh, comparison=diff, raw_equal_bytes=diff['raw_equal_bytes'],
                         operands=dict(counts), helpers=helpers, relocations=rel))
        pool.extend(fn[1])
    raw = sum(r['raw_equal_bytes'] for r in rows)
    fields = sum(len(r['relocations']) for r in rows)
    print('total', len(pool), 'raw', raw, 'fields', fields, 'outside', len(pool)-4*fields,
          'LSDA bytes', sum(len(r['unwind']['lsda_hex'])//2 for r in rows))
    if not (len({r['body_sha256'] for r in rows}) == len(rows) == 4):
        raise AssertionError()
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=4, bytes_total=len(pool),
               raw_equal_bytes=raw, unique_bodies=4, windows=rows)
    return {'bodies.bin': bytes(pool), 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            if not ((HERE/file).read_bytes() == data):
                raise AssertionError()
