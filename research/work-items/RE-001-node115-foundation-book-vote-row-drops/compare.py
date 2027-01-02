"""RE-001 #3906. Cleanup of two book rows and a pending vote row."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest, eh_frame_records, rebuild, unwind

BOOK, OTHER, PENDING = 0x36ce420, 0x36ce500, 0x36d6fd0
FREE, END, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab}
CASES = {
    BOOK: [(0x3734590, 0x3734abd), (0x3763f50, 0x376420b)],
    OTHER: [(0x3743370, 0x374362b)],
    PENDING: [(0x372eed0, 0x372f250), (0x3768480, 0x3768710)],
}
MAP = {BOOK: 0x36d1c00, OTHER: 0x36d1c70}


def expected(a):
    if a == PENDING:
        return [0x458c6e0, FREE, 0x393a200, FREE, END], [
            'VecDeque', '_rjem_sdallocx', 'IntoIter', '_rjem_sdallocx', '_Unwind_Resume']
    return [0x392f8e0, FREE, 0x39337c0, 0x458bc60, FREE, FREE, END, FREE, MAP[a], END, PANIC], [
        'SetValZST', '_rjem_sdallocx', 'BTreeMap<u64, row_cleanup::Order>',
        'VecDeque<(u64, row_cleanup::Order)>', '_rjem_sdallocx', '_rjem_sdallocx',
        '_Unwind_Resume', '_rjem_sdallocx', 'drop_in_place::<row_cleanup::Map',
        '_Unwind_Resume', 'panic_in_cleanup']


def sites(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def instructions(start):
        seq = list(md.disasm_lite(t.read(start, t.fde[start]-start), start))
        if not (seq[-1][0] + seq[-1][1] == t.fde[start]):
            raise AssertionError()
        return seq

    for a, pairs in CASES.items():
        for start, pc in pairs:
            caller = instructions(start)
            if not ((pc, 5, 'call', hex(a)) in caller):
                raise AssertionError()
            if a == PENDING:
                if not ((start+0x70, 5, 'mov', 'edx, 0x88') in caller):
                    raise AssertionError()
            else:
                if not (any(op == 'imul' and arg.endswith(', 0x70') for _, _, op, arg in caller)):
                    raise AssertionError()
        print(hex(a), [(hex(s), hex(pc)) for s, pc in pairs])
    for a in MAP.values():
        # Already registered drops. The five external edges agree even though
        # the book cleanups need distinct destinations at +0xbf.
        if not (t.fde[a] == a + 108):
            raise AssertionError()
        code = t.read(a, 108)
        offsets = [0x1a, 0x22, 0x3f, 0x60, 0x68]
        ends = {x+n for x, n, op, _ in instructions(a) if op in ('call', 'jmp')}
        if not (all(a+o+4 in ends for o in offsets)):
            raise AssertionError()
        dests = [a+o+4+struct.unpack_from('<i', code, o)[0] for o in offsets]
        if not (dests == [0x39337c0, 0x458bc60, FREE, FREE, END]):
            raise AssertionError()
        print('map cleanup', hex(a), digest(code), list(map(hex, dests)))
    if not ([arg for _, _, op, arg in instructions(0x458c6e0)
            if op == 'call'].count('0x452fc60') == 4):
        raise AssertionError()


def bindings(t, a, code, fields):
    for f, d in zip(fields, expected(a)[0], strict=True):
        pos = f['offset']
        if not ((f['type'], f['addend']) == (9 if d in SLOTS else 4, -4)):
            raise AssertionError()
        if not (a + pos + 4 + struct.unpack_from('<i', code, pos)[0] == d):
            raise AssertionError()
        if d in SLOTS:
            if not (t.rel[d] == SLOTS[d]):
                raise AssertionError()
        elif d != END:
            if not (d in t.fde):
                raise AssertionError()


def compare(t, frames, directory):
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    # Use the same post-ThinLTO unit for both types. Exclude alternate
    # inlining contexts and fail on ambiguous build outputs.
    objects = [census.Obj(p) for p in deps.glob('row_cleanup-*.row_cleanup.*-cgu.2.rcgu.o')]
    obj, = objects
    rows, pool = [], b''
    for a, pairs in CASES.items():
        code = t.read(a, t.fde[a]-a)
        symbol = 'core::ptr::drop_in_place::<' + (
            'row_cleanup::Pending>' if a == PENDING else '([u8; 20: usize], row_cleanup::Book)>')
        fn, = [f for f in obj.funcs if len(f[1]) == len(code) and census.demangle([f[0]]) == [symbol]]
        body, rel = fn[1:3]
        fields = census.rows_for(fn)
        names = census.demangle([s.name for _, _, s, _ in rel])
        dests, roles = expected(a)
        for field, label, role in zip(fields, names, roles, strict=True):
            if not (role in label):
                raise AssertionError(label)
            field.pop('symbol')
            pos = field['offset']
            if not (body[pos:pos+4] == bytes(4)):
                raise AssertionError()
        bindings(t, a, code, fields)
        if not (not census.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        metrics = census.byte_progress.compare(body, code, fields)
        if not (metrics['relocation_qualified']):
            raise AssertionError()

        def reject(changed):
            if not (census.byte_progress.compare(body, changed, fields)['relocation_qualified']):
                raise AssertionError()
            try:
                bindings(t, a, changed, fields)
            except AssertionError:
                return
            raise AssertionError('accepted changed displacement')

        for field in fields:
            changed = bytearray(code)
            changed[field['offset']] ^= 1
            reject(changed)
        if a in MAP:
            changed = bytearray(code)
            wrong = MAP[OTHER if a == BOOK else BOOK]
            struct.pack_into('<i', changed, 0xbf, wrong - (a + 0xc3))
            reject(changed)
        for changed in [t.read(a+1, len(code)), bytes([code[0]^1])+code[1:]]:
            if not (not census.byte_progress.compare(body, changed, fields)['relocation_qualified']):
                raise AssertionError()
        print(hex(a), len(code), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'], symbol)
        frame = frames[a]
        table = unwind(t, frame, obj, fn)
        print('LSDA', table, 'bindings', list(map(hex, dests)))
        rows.append(dict(**frame, offset=len(pool), component='foundation', dependency='rust-core',
                         symbol=symbol+' (layout model)', callers=[[hex(s), hex(x)] for s, x in pairs],
                         relocations=fields, names=names, bindings=list(map(hex, dests)), exception_table=table,
                         body_sha256=digest(body), target_body_sha256=digest(code), **metrics))
        pool += body
    if not (rows[0]['body_sha256'] == rows[1]['body_sha256']):
        raise AssertionError()
    if not (len({r['body_sha256'] for r in rows}) == 2):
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
    sites(t)
    _, records = eh_frame_records(t.raw)
    frames = {r['start']: r for r in records if r['start'] in CASES}
    first, second = [compare(t, frames, path) for path in args.dirs]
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
