"""RE-001 #3906. Test the Vec row cleanup layout and its two direct helpers."""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest, eh_frame_records, rebuild, unwind

# Outer stride, consuming iterator, row drop, all direct call sites in this lane.
CASES = {
    0x3da33b0: (80, 0x39077c0, 0x3d94ee0, [0x374429c, 0x374c3af, 0x3769aad, 0x376be5b, 0x376ceb0]),
    0x3da48c0: (64, 0x3904b80, 0x3d837f0, [0x3739602, 0x3766c25]),
    0x3da5ec0: (104, 0x3905690, 0x3d96000, [0x3732c8a, 0x37676e7]),
    0x3da66a0: (56, 0x3908620, 0x3d843c0, [0x373675d, 0x37683d8]),
    0x3da7270: (72, 0x3904b80, 0x3d8b1b0, [0x373c3d6, 0x3767c2a, 0x3772a76]),
    0x3da79d0: (56, 0x3904b80, 0x3d88030, [0x373be6d, 0x3753940]),
}


def callers(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = {a: [] for a in CASES}
    for start, end in sorted(t.fde.items()):
        if 0x372eed0 <= start < 0x377cfe0:
            last = start
            for x, n, op, arg in md.disasm_lite(t.read(start, end-start), start):
                last = x+n
                if op == 'call' and arg.startswith('0x') and int(arg, 16) in refs:
                    refs[int(arg, 16)].append([hex(start), hex(x)])
            if not (last == end):
                raise AssertionError()
    for a, (stride, _, _, sites) in CASES.items():
        if not ([int(r[1], 16) for r in refs[a]] == sites):
            raise AssertionError()
        ins = [(op, arg) for _, _, op, arg in md.disasm_lite(t.read(a, t.fde[a]-a), a)]
        if not (('add', 'rbx, ' + hex(stride)) in ins):
            raise AssertionError()
        if not (('mov', 'rax, qword ptr [rdi + 0x10]') in ins):
            raise AssertionError()
        if not (sum(op == 'jno' for op, arg in ins) == 1):
            raise AssertionError()
        print(hex(a), stride, refs[a])
    return refs


def bind(t, a, code, fields):
    _, cursor, drop, _ = CASES[a]
    expected = [(9, 0x64df4a0, 0x635de30), (4, cursor, cursor), (4, drop, drop),
                (4, 0x63f0a50, 0x63f0a50), (9, 0x64df4c0, 0x1680cab)]
    for r, (kind, slot, dest) in zip(fields, expected, strict=True):
        pos = r['offset']
        if not ((r['type'], r['addend']) == (kind, -4)):
            raise AssertionError()
        if not (a + pos + 4 + struct.unpack_from('<i', code, pos)[0] == slot):
            raise AssertionError()
        if kind == 9:
            if not (t.rel[slot] == dest):
                raise AssertionError()
        if dest != 0x63f0a50:
            if not (dest in t.fde):
                raise AssertionError()
    return [[hex(x), hex(y)] for _, x, y in expected]


def functions(directory):
    found = {}
    for path in sorted((directory / 'x86_64-unknown-linux-gnu/release/deps').glob('row_cleanup-*.row_cleanup.*.rcgu.o')):
        o = census.Obj(path)
        for f in o.funcs:
            found.setdefault(f[0], []).append((o, f))
    return found


def compare(t, frames, refs, directory):
    defs = functions(directory)
    rows = []
    pool = b''
    for a in CASES:
        code = t.read(a, t.fde[a]-a)
        (obj, fn), = [(o, f) for instances in defs.values() for o, f in instances
                      if 'Vec' in f[0] and len(f[1]) == len(code) and
                      census.byte_progress.compare(f[1], code, census.rows_for(f))['relocation_qualified']]
        symbol, = census.demangle([fn[0]])
        if not (symbol.startswith('<alloc::vec::Vec<') and symbol.endswith('Drop>::drop')):
            raise AssertionError()
        body, rel = fn[1:3]
        fields = census.rows_for(fn)
        names = [s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.') for _, _, s, _ in rel]
        labels = census.demangle(names)
        bindings = bind(t, a, code, fields)
        if not (not census.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        for field, role, label in zip(fields, ['_rjem_sdallocx', 'dying_next', 'drop_in_place',
                                              '_Unwind_Resume', 'panic_in_cleanup'], labels, strict=True):
            if not (role in label):
                raise AssertionError()
            field.pop('symbol')
            x = field['offset']
            if not (body[x:x+4] == bytes(4)):
                raise AssertionError()
            changed = bytearray(code)
            changed[x] ^= 1
            if not (census.byte_progress.compare(body, changed, fields)['relocation_qualified']):
                raise AssertionError()
            try:
                bind(t, a, changed, fields)
            except AssertionError:
                pass
            else:
                raise AssertionError('accepted changed displacement')
        if not (not census.byte_progress.compare(body, t.read(a+1, len(body)), fields)['relocation_qualified']):
            raise AssertionError()
        if not (not census.byte_progress.compare(body, bytes([code[0]^1])+code[1:], fields)['relocation_qualified']):
            raise AssertionError()
        metrics = census.byte_progress.compare(body, code, fields)
        print(hex(a), len(body), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'], symbol)
        checks = {}
        for i in (1, 2):
            (_, helper), = defs[names[i]]
            dest = int(bindings[i][1], 16)
            original = t.read(dest, t.fde[dest]-dest)
            b = helper[1]
            check = dict(source=len(b), target=len(original), source_sha256=digest(b), target_sha256=digest(original))
            if len(b) == len(original):
                result = census.byte_progress.compare(b, original, census.rows_for(helper))
                check.update(raw=result['raw_equal_bytes'], outside_differences=len(result['non_relocation_difference_offsets']))
            print('helper', hex(dest), check)
            checks[hex(dest)] = check
        frame = frames[a]
        table = unwind(t, frame, obj, fn)
        print('LSDA', table)
        rows.append(dict(**frame, offset=len(pool), component='foundation', dependency='rust-alloc',
                         symbol='Vec::drop (layout model) ' + symbol, callers=refs[a], relocations=fields,
                         names=labels, bindings=bindings, helpers=checks, exception_table=table,
                         body_sha256=digest(body), target_body_sha256=digest(code), **metrics))
        pool += body
    if not (len({r['body_sha256'] for r in rows}) == len(CASES)):
        raise AssertionError()
    return pool, rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    if not (rebuild.Target().plt_import(0x63f0a50) == '_Unwind_Resume'):
        raise AssertionError()
    refs = callers(t)
    _, records = eh_frame_records(t.raw)
    frames = {r['start']: r for r in records if r['start'] in CASES}
    first, second = [compare(t, frames, refs, path) for path in args.dirs]
    if not (first == second):
        raise AssertionError()
    pool, rows = first
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified both builds, CFI, LSDA, shift, bit flip and all displacement controls')
