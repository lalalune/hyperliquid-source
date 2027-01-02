"""RE-001 #3906. Pair deployer row and pending-value cleanup via their call sites."""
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

VALUE, ROW = 0x36e0260, 0x3d86960
FREE, END = 0x64df4a0, 0x63f0a50
CASES = {
    VALUE: [0x373921b, 0x373fa38],
    ROW: [0x373916d, 0x373923c, 0x373f9dd, 0x373fa5c],
}
DESTS = [FREE, 0x4590c70, FREE, 0x393fa50, FREE, END]


def callers(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = {a: [] for a in CASES}
    for start in (0x3738f60, 0x373f550):
        seq = list(md.disasm_lite(t.read(start, t.fde[start]-start), start))
        if not (seq[-1][0] + seq[-1][1] == t.fde[start]):
            raise AssertionError()
        for pc, _, op, arg in seq:
            if op == 'call' and arg in (hex(VALUE), hex(ROW)):
                refs[int(arg, 16)].append([hex(start), hex(pc)])
    for a, sites in CASES.items():
        if not ([int(p, 16) for _, p in refs[a]] == sites):
            raise AssertionError()
        seq = list(md.disasm_lite(t.read(a, t.fde[a]-a), a))
        if not (seq[5][3] == ('rsi, qword ptr [rdi]' if a == VALUE else 'rsi, qword ptr [rdi + 0x18]')):
            raise AssertionError()
        if not ([arg for _, _, op, arg in seq if op == 'shl'] == ['r14, 5', 'r14, 5']):
            raise AssertionError()
        print(hex(a), refs[a], seq[5][3])
    return refs


def bindings(t, a, code, fields):
    for f, d in zip(fields, DESTS, strict=True):
        pos = f['offset']
        if not ((f['type'], f['addend']) == (9 if d == FREE else 4, -4)):
            raise AssertionError()
        if not (a + pos + 4 + struct.unpack_from('<i', code, pos)[0] == d):
            raise AssertionError()
        if d == FREE:
            if not (t.rel[d] == 0x635de30):
                raise AssertionError()
        elif d != END:
            if not (d in t.fde):
                raise AssertionError()


def compare(t, frames, refs, directory):
    functions = []
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('row_cleanup-*.row_cleanup.*.rcgu.o')):
        obj = census.Obj(path)
        functions.extend((obj, f) for f in obj.funcs)
    rows, pool = [], b''
    for a in CASES:
        code = t.read(a, t.fde[a]-a)
        (obj, fn), = [(o, f) for o, f in functions if 'Named' in f[0] and len(f[1]) == len(code)]
        body, rel = fn[1:3]
        symbol, = census.demangle([fn[0]])
        if not (symbol.startswith('core::ptr::drop_in_place::<')):
            raise AssertionError()
        if not (('::<([u8; 20: usize],' in symbol) == (a == ROW)):
            raise AssertionError()
        fields = census.rows_for(fn)
        names = census.demangle([s.name for _, _, s, _ in rel])
        for field, label, role in zip(fields, names, ['_rjem_sdallocx', 'VecDeque', '_rjem_sdallocx',
                                                    'IntoIter', '_rjem_sdallocx', '_Unwind_Resume'], strict=True):
            if not (role in label):
                raise AssertionError(label)
            field.pop('symbol')
            pos = field['offset']
            if not (body[pos:pos+4] == bytes(4)):
                raise AssertionError()
            changed = bytearray(code)
            changed[pos] ^= 1
            if not (census.byte_progress.compare(body, changed, fields)['relocation_qualified']):
                raise AssertionError()
            try:
                bindings(t, a, changed, fields)
            except AssertionError:
                continue
            raise AssertionError('accepted changed displacement')
        bindings(t, a, code, fields)
        if not (not census.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        metrics = census.byte_progress.compare(body, code, fields)
        if not (metrics['relocation_qualified']):
            raise AssertionError()
        for changed in [t.read(a+1, len(code)), bytes([code[0]^1])+code[1:]]:
            if not (not census.byte_progress.compare(body, changed, fields)['relocation_qualified']):
                raise AssertionError()
        print(hex(a), len(code), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'], symbol)
        frame = frames[a]
        table = unwind(t, frame, obj, fn)
        print('LSDA', table)
        rows.append(dict(**frame, offset=len(pool), component='foundation', dependency='rust-core',
                         symbol=symbol+' (layout model)', callers=refs[a], relocations=fields,
                         names=names, bindings=[hex(d) for d in DESTS], exception_table=table,
                         body_sha256=digest(body), target_body_sha256=digest(code), **metrics))
        pool += body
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
