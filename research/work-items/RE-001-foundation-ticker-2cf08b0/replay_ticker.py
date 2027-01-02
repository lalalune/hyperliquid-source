"""Static two-build replay of the lu.rs periodic stream and its cancellation paths."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-foundation-shell-spawn-2b3c9d0')
from check import TASK_GOT, c, digest, eh_frame_records, rebuild, resolve, symbol, unwind

HERE = Path(__file__).resolve().parent
POLL, DROP = 0x2cf08b0, 0x2decdf0
TIMER, WAIT, INNER = 0x2dfec10, 0x2d4f790, 0x2d4f8b0
ARC1, ARC0, FAIL, RESUME = 0x64dfdc8, 0x64dfdb8, 0x64df4c0, 0x63f0a50
GOT = {**TASK_GOT, 0x64e1360: (0x1681e80, 'panic_const_async_fn_resumed_panic'),
       0x64e1368: (0x1681e60, 'panic_const_async_fn_resumed')}
EDGES = {
    POLL: [DROP, 0x60fa24, INNER, ARC1, WAIT, ARC1, ARC0, TIMER, ARC0, TIMER,
           DROP, 0x61671d, 0x644f7e8, 0x64df730, 0x6451440, 0x64e1360,
           0x6451440, 0x64e1368, TIMER, FAIL, TIMER, FAIL, RESUME, RESUME,
           0x2dfeca0, 0x2e00f30, RESUME, FAIL, RESUME],
    DROP: [ARC1, ARC1, ARC0, ARC0, TIMER, TIMER, FAIL, TIMER, RESUME, FAIL],
}
HELPERS = {
    WAIT: [0x6105f4, INNER, ARC1, ARC0, TIMER, 0x6451428, 0x64e1360,
           0x6451428, 0x64e1368, TIMER, FAIL, RESUME, 0x2e00f30, RESUME, FAIL],
    0x2dfeca0: [ARC1, ARC0, TIMER, TIMER, RESUME, FAIL],
    0x2e00f30: [ARC1, ARC0, TIMER, TIMER, RESUME, FAIL],
}


def extract(directory):
    if not ((directory/'driver.rs').read_bytes() == (HERE/'driver.rs').read_bytes()):
        raise AssertionError()
    module = Path('src/node115-base/src/scheduled.rs').read_text()
    if not ((directory/'scheduled.rs').read_text() == module.replace('//!', '//')):
        raise AssertionError()
    functions = {}
    for path in sorted(directory.glob('sched.sched.*.rcgu.o')):
        obj = c.Obj(path)
        for f in obj.funcs:
            if f[0] in functions:
                if not (functions[f[0]][1][1] == f[1]):
                    raise AssertionError()
            functions[f[0]] = obj, f
    (obj, fn), = [v for k, v in functions.items() if '9poll_next' in k and 'Unfold' in k]
    if not ('futures_util::stream::unfold::Unfold' in c.demangle([fn[0]])[0]):
        raise AssertionError()
    return functions, obj, fn


def check_switch(t, obj, f, s, va, code):
    ins = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = {x for x, *_ in ins.disasm_lite(code, POLL)}
    expected = [0x2cf0959, 0x2cf0a80, 0x2cf0a73, 0x2cf097f, 0x2cf09c0]
    rel = obj.relocs[s['st_shndx']]
    if not (sorted(rel) == list(range(0, 20, 4))):
        raise AssertionError()
    for i, addr in enumerate(expected):
        k, ref, add = rel[4*i]
        if not (k == 2 and ref['st_shndx'] == f[3]):
            raise AssertionError()
        if not (POLL+add-4*i == addr and addr in starts):
            raise AssertionError()
    def decode(buf):
        return [va+x for x in struct.unpack('<5i', buf)]
    buf = t.read(va, 20)
    if not (decode(buf) == expected and decode(buf[:12]+buf[16:]+buf[12:16]) != expected):
        raise AssertionError()
    return 'resume states ' + str(list(map(hex, expected)))


def data(t, obj, s, va):
    j = s['st_shndx']
    buf = obj.bytes(j)
    if va == 0x61671d:
        if not (buf == t.read(va, 63) == b'Unfold must not be polled after it returned `Poll::Ready(None)`'):
            raise AssertionError()
        return buf.decode()
    size, line, col = struct.unpack('<QII', buf[8:])
    k, ref, add = obj.relocs[j][0]
    if not (k == 1):
        raise AssertionError()
    off = ref['st_value'] + add
    path = obj.bytes(ref['st_shndx'])[off:off+size]
    n, l, x = struct.unpack('<QII', t.read(va+8, 16))
    source = t.read(t.rel[va], n)
    if va == 0x644f7e8:
        suffix = b'/src/stream/unfold.rs'
        if not (source.endswith(suffix) and path.endswith(suffix)):
            raise AssertionError()
        if not ((l, x) == (line, col) == (108, 21)):
            raise AssertionError()
        return 'unfold.rs:108:21'
    if not (va == 0x6451440 and (source, l, x) == (b'base/src/lu.rs', 386, 64)):
        raise AssertionError()
    if not ((path, line, col) == (b'timer/driver.rs', 30, 51)):
        raise AssertionError()
    return 'base/src/lu.rs:386:64 vs timer/driver.rs:30:51'


def helper(target, funcs, key, va):
    obj, f = funcs[key]
    name, = c.demangle([key])
    if va == WAIT:
        if not ('Boundary<F>' in name and len(f[1]) == 273):
            raise AssertionError()
        inner, = [symbol(obj, sym) for i, kind, sym, add in f[2]
                  if kind == 4 and resolve(va, target.body(va), i) == INNER]
        if not ('::timer_wait::' in c.demangle([inner])[0]):
            raise AssertionError()
    elif va == INNER:
        if not ('Boundary<F>' in name and f[1] == bytes.fromhex('e900000000')):
            raise AssertionError()
        (i, kind, sym, add), = f[2]
        if not ((i, kind, add) == (1, 4, -4)):
            raise AssertionError()
        key = symbol(obj, sym)
        _, f = funcs[key]
        sub, = c.demangle([key])
        if not ('::timer_wait::' in sub):
            raise AssertionError()
        name += ' -> '+sub
    else:
        if not ('drop_in_place' in name and {
            TIMER: 'Option<tokio::runtime::Timer>', 0x2dfeca0: '::wait<',
            0x2e00f30: '::timer_wait<'}[va] in name):
            raise AssertionError()
    code = target.body(va)
    info = dict(source=len(f[1]), capture=len(code), source_sha256=digest(f[1]),
                capture_sha256=digest(code))
    if va in HELPERS:
        stats = c.byte_progress.compare(f[1], code, c.rows_for(f))
        if not (stats['relocation_qualified']):
            raise AssertionError()
        dests = [resolve(va, code, i) for i, *_ in f[2]]
        if not (dests == HELPERS[va]):
            raise AssertionError()
        info.update(raw=stats['raw_equal_bytes'], outside=stats['equal_non_relocation_bytes'],
                    destinations=list(map(hex, dests)))
    else:
        if not ((len(f[1]), len(code)) == {INNER: (772, 784), TIMER: (210, 136)}[va]):
            raise AssertionError()
    return name, info


def controls(a, body, b, fields):
    def valid(buf):
        return (len(buf) == len(body)
                and [resolve(a, buf, r['offset']) for r in fields] == EDGES[a]
                and c.byte_progress.compare(body, buf, fields)['relocation_qualified'])
    if not (valid(b) and not valid(b[1:]+b'\0') and not valid(b[:-1]) and not valid(b+b'\0')):
        raise AssertionError()
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        if not (not valid(bad)):
            raise AssertionError()
    for i, alt in ([(2, WAIT), (4, INNER), (24, 0x2e00f30)] if a == POLL else [(0, ARC0)]):
        off = fields[i]['offset']
        bad = bytearray(b)
        struct.pack_into('<i', bad, off, alt-a-off-4)
        if not (c.byte_progress.compare(body, bad, fields)['relocation_qualified']):
            raise AssertionError()
        if not (not valid(bad)):
            raise AssertionError()
        print('rejected redirection', hex(a+off), hex(alt))
    print('rejected shift, extension, truncation and', len(b), 'low-bit changes')


def bundle(t, target, frames, directory):
    funcs, obj, poll = extract(directory)
    key = symbol(obj, poll[2][0][2])
    if not ('UnfoldState<core::option::Option<f64>' in c.demangle([key])[0]):
        raise AssertionError()
    pool, rows, arc = bytearray(), [], {}
    for a, (o, f) in [(POLL, (obj, poll)), (DROP, funcs[key])]:
        code, body, frame = target.body(a), f[1], frames[a]
        if not (len(body) == len(code) == frame['end']-a == (650 if a == POLL else 262)):
            raise AssertionError()
        fields, helpers, names = c.rows_for(f), {}, []
        for row, (off, k, s, ad), va in zip(fields, f[2], EDGES[a], strict=True):
            if not (ad == -4 and resolve(a, code, off) == va):
                raise AssertionError()
            row.pop('symbol')
            sym = symbol(o, s)
            name, = c.demangle([sym])
            if k == 2:
                name = check_switch(t, o, f, s, va, code) if va == 0x60fa24 else data(t, o, s, va)
            elif k == 9:
                dest, role = GOT[va]
                if not (role in name and t.rel[va] == dest and dest in t.fde):
                    raise AssertionError()
                if va in (ARC0, ARC1):
                    if not (arc.setdefault(va, sym) == sym):
                        raise AssertionError()
            else:
                if not (k == 4):
                    raise AssertionError()
                if va == RESUME:
                    if not (target.plt_import(va) == name == '_Unwind_Resume'):
                        raise AssertionError()
                elif va == DROP:
                    if not (sym == key):
                        raise AssertionError()
                else:
                    name, info = helper(target, funcs, sym, va)
                    if not (helpers.setdefault(hex(va), info) == info):
                        raise AssertionError()
            print(hex(a+off), k, ad, hex(va), name)
            names.append(name)
        if not (len(set(arc.values())) == 2):
            raise AssertionError()
        stats = c.byte_progress.compare(body, code, fields)
        controls(a, body, code, fields)
        table = unwind(t, frame, o, f)
        print(hex(a), hex(frame['fde']), hex(frame['lsda']), len(table)//2, stats)
        row = dict(start=a, end=frame['end'], offset=len(pool), component='foundation',
                   dependency='vendored-crates' if a == POLL else 'rust-core',
                   symbol='Periodic stream '+c.demangle([f[0]])[0],
                   body_sha256=digest(body), target_body_sha256=digest(code), relocations=fields,
                   destinations=list(map(hex, EDGES[a])), names=names, exception_table=table,
                   got={hex(k): hex(v[0]) for k, v in GOT.items() if k in EDGES[a]}, helpers=helpers,
                   **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
        pool.extend(body)
        rows.append(row)
    doc = dict(target_sha256=c.SHA, windows_total=2, bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    return bytes(pool), json.dumps(doc, indent=2).encode()+b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA, capstone.__version__)
    cies, records = eh_frame_records(t.raw)
    frames = {r['start']: r for r in records if r['start'] in EDGES}
    if not (all(cies[r['cie']]['personality_slot'] == 0x64efa28 for r in frames.values())):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, sites in [(0x2cdca20, [0x2cdcce3, 0x2cdcdd9]), (0x2ce0de0, [0x2ce0e84, 0x2ce0f04])]:
        ins = list(md.disasm_lite(target.body(a), a))
        if not ([pc for pc, _, m, op in ins if (m, op) == ('call', hex(POLL))] == sites):
            raise AssertionError()
        print('incoming', hex(a), list(map(hex, sites)))
    first, second = [bundle(t, target, frames, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for file, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/file).write_bytes(data)
        if not ((HERE/file).read_bytes() == data):
            raise AssertionError()
        print(file, digest(data))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
