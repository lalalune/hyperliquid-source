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

# Inner stride, element drop, deallocation helper and direct caller sites in the lane.
CASES = {
    0x3da42d0: (328, 0x3d8e910, 0x43c7ce0, [0x373089d, 0x3743d4d, 0x376c336]),
    0x3da4ed0: (352, 0x3d85960, 0x43c7d00, [0x373410b, 0x375d3c6, 0x376bad9, 0x376f57a, 0x37726dd]),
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
        if not (('mov', 'rax, qword ptr [rdi + 0x10]') in ins):
            raise AssertionError()
        if not (('add', 'rdi, 0x10') in ins):
            raise AssertionError()
        if not (('cmp', 'rbx, 1') in ins):
            raise AssertionError()
        if not (('lea', f'r14, [rdi + {hex(stride)}]') in ins):
            raise AssertionError()
        if not (('imul', f'rsi, rax, {hex(stride)}') in ins):
            raise AssertionError()
        if not (('test', 'rax, rax') in ins):
            raise AssertionError()
        print(hex(a), stride, refs[a])
    return refs


def bind(t, a, code, fields):
    _, element, cleanup, _ = CASES[a]
    item = (4, element, element)
    release = (9, 0x64df4a0, 0x635de30)
    panic = (9, 0x64df4c0, 0x1680cab)
    expected = [item, release, item, panic, release, item, (4, 0x63f0a50, 0x63f0a50),
                item, (4, cleanup, cleanup), panic, panic]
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
        roles = ['Payload', '_rjem_sdallocx', 'Payload', 'panic_in_cleanup', '_rjem_sdallocx',
                 'Payload', '_Unwind_Resume', 'Payload', 'RawVec', 'panic_in_cleanup', 'panic_in_cleanup']
        if not (len({names[i] for i in (0, 2, 5, 7)}) == 1):
            raise AssertionError()
        for field, role, label in zip(fields, roles, labels, strict=True):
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
        other = next(x for x in CASES if x != a)
        for idx, alternate in [(0, CASES[other][1]), (8, CASES[other][2])]:
            changed = bytearray(code)
            pos = fields[idx]['offset']
            struct.pack_into('<i', changed, pos, alternate-a-pos-4)
            if not (census.byte_progress.compare(body, changed, fields)['relocation_qualified']):
                raise AssertionError()
            try:
                bind(t, a, changed, fields)
            except AssertionError:
                print('rejected other layout helper', hex(alternate))
            else:
                raise AssertionError('accepted wrong layout helper')
        metrics = census.byte_progress.compare(body, code, fields)
        print(hex(a), len(body), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'], symbol)
        checks = {}
        for i in (0, 8):
            (_, helper), = defs[names[i]]
            dest = int(bindings[i][1], 16)
            original = t.read(dest, t.fde[dest]-dest)
            b = helper[1]
            check = dict(source=len(b), target=len(original), source_sha256=digest(b), target_sha256=digest(original))
            if len(b) == len(original):
                result = census.byte_progress.compare(b, original, census.rows_for(helper))
                check.update(raw=result['raw_equal_bytes'], outside_differences=len(result['non_relocation_difference_offsets']))
            print('helper', hex(dest), check)
            if i == 8:
                if not (len(b) == 28 and check['outside_differences'] == 0):
                    raise AssertionError()
                (x, kind, ref, add), = helper[2]
                if not ((x, kind, ref.name, add) == (23, 9, '_rjem_sdallocx', -4)):
                    raise AssertionError()
                if not (dest+x+4+struct.unpack_from('<i', original, x)[0] == 0x64df4a0):
                    raise AssertionError()
            checks[hex(dest)] = check
        frame = frames[a]
        table = unwind(t, frame, obj, fn)
        print('LSDA', table)
        rows.append(dict(**frame, offset=len(pool), component='foundation', dependency='rust-alloc',
                         symbol='Vec::drop (layout model, opaque element destructor) ' + symbol, callers=refs[a], relocations=fields,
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
