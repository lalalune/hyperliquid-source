"""Static two-build replay of the lu.rs periodic stream and its cancellation paths."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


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
    assert (directory/'driver.rs').read_bytes() == (HERE/'driver.rs').read_bytes()
    module = Path('src/node115-base/src/scheduled.rs').read_text()
    assert (directory/'scheduled.rs').read_text() == module.replace('//!', '//')
    functions = {}
    for path in sorted(directory.glob('sched.sched.*.rcgu.o')):
        obj = c.Obj(path)
        for f in obj.funcs:
            if f[0] in functions:
                assert functions[f[0]][1][1] == f[1]
            functions[f[0]] = obj, f
    (obj, fn), = [v for k, v in functions.items() if '9poll_next' in k and 'Unfold' in k]
    assert 'futures_util::stream::unfold::Unfold' in c.demangle([fn[0]])[0]
    return functions, obj, fn


def check_switch(t, obj, f, s, va, code):
    ins = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = {x for x, *_ in ins.disasm_lite(code, POLL)}
    expected = [0x2cf0959, 0x2cf0a80, 0x2cf0a73, 0x2cf097f, 0x2cf09c0]
    rel = obj.relocs[s['st_shndx']]
    assert sorted(rel) == list(range(0, 20, 4))
    for i, addr in enumerate(expected):
        k, ref, add = rel[4*i]
        assert k == 2 and ref['st_shndx'] == f[3]
        assert POLL+add-4*i == addr and addr in starts
    def decode(buf):
        return [va+x for x in struct.unpack('<5i', buf)]
    buf = t.read(va, 20)
    assert decode(buf) == expected and decode(buf[:12]+buf[16:]+buf[12:16]) != expected
    return 'resume states ' + str(list(map(hex, expected)))


def data(t, obj, s, va):
    j = s['st_shndx']
    buf = obj.bytes(j)
    if va == 0x61671d:
        assert buf == t.read(va, 63) == b'Unfold must not be polled after it returned `Poll::Ready(None)`'
        return buf.decode()
    size, line, col = struct.unpack('<QII', buf[8:])
    k, ref, add = obj.relocs[j][0]
    assert k == 1
    off = ref['st_value'] + add
    path = obj.bytes(ref['st_shndx'])[off:off+size]
    n, l, x = struct.unpack('<QII', t.read(va+8, 16))
    source = t.read(t.rel[va], n)
    if va == 0x644f7e8:
        suffix = b'/src/stream/unfold.rs'
        assert source.endswith(suffix) and path.endswith(suffix)
        assert (l, x) == (line, col) == (108, 21)
        return 'unfold.rs:108:21'
    assert va == 0x6451440 and (source, l, x) == (b'base/src/lu.rs', 386, 64)
    assert (path, line, col) == (b'timer/driver.rs', 30, 51)
    return 'base/src/lu.rs:386:64 vs timer/driver.rs:30:51'


def helper(target, funcs, key, va):
    obj, f = funcs[key]
    name, = c.demangle([key])
    if va == WAIT:
        assert 'Boundary<F>' in name and len(f[1]) == 273
        inner, = [symbol(obj, sym) for i, kind, sym, add in f[2]
                  if kind == 4 and resolve(va, target.body(va), i) == INNER]
        assert '::timer_wait::' in c.demangle([inner])[0]
    elif va == INNER:
        assert 'Boundary<F>' in name and f[1] == bytes.fromhex('e900000000')
        (i, kind, sym, add), = f[2]
        assert (i, kind, add) == (1, 4, -4)
        key = symbol(obj, sym)
        _, f = funcs[key]
        sub, = c.demangle([key])
        assert '::timer_wait::' in sub
        name += ' -> '+sub
    else:
        assert 'drop_in_place' in name and {
            TIMER: 'Option<tokio::runtime::Timer>', 0x2dfeca0: '::wait<',
            0x2e00f30: '::timer_wait<'}[va] in name
    code = target.body(va)
    info = dict(source=len(f[1]), capture=len(code), source_sha256=digest(f[1]),
                capture_sha256=digest(code))
    if va in HELPERS:
        stats = c.byte_progress.compare(f[1], code, c.rows_for(f))
        assert stats['relocation_qualified']
        dests = [resolve(va, code, i) for i, *_ in f[2]]
        assert dests == HELPERS[va]
        info.update(raw=stats['raw_equal_bytes'], outside=stats['equal_non_relocation_bytes'],
                    destinations=list(map(hex, dests)))
    else:
        assert (len(f[1]), len(code)) == {INNER: (772, 784), TIMER: (210, 136)}[va]
    return name, info


def controls(a, body, b, fields):
    def valid(buf):
        return (len(buf) == len(body)
                and [resolve(a, buf, r['offset']) for r in fields] == EDGES[a]
                and c.byte_progress.compare(body, buf, fields)['relocation_qualified'])
    assert valid(b) and not valid(b[1:]+b'\0') and not valid(b[:-1]) and not valid(b+b'\0')
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        assert not valid(bad)
    for i, alt in ([(2, WAIT), (4, INNER), (24, 0x2e00f30)] if a == POLL else [(0, ARC0)]):
        off = fields[i]['offset']
        bad = bytearray(b)
        struct.pack_into('<i', bad, off, alt-a-off-4)
        assert c.byte_progress.compare(body, bad, fields)['relocation_qualified']
        assert not valid(bad)
        print('rejected redirection', hex(a+off), hex(alt))
    print('rejected shift, extension, truncation and', len(b), 'low-bit changes')


def bundle(t, target, frames, directory):
    funcs, obj, poll = extract(directory)
    key = symbol(obj, poll[2][0][2])
    assert 'UnfoldState<core::option::Option<f64>' in c.demangle([key])[0]
    pool, rows, arc = bytearray(), [], {}
    for a, (o, f) in [(POLL, (obj, poll)), (DROP, funcs[key])]:
        code, body, frame = target.body(a), f[1], frames[a]
        assert len(body) == len(code) == frame['end']-a == (650 if a == POLL else 262)
        fields, helpers, names = c.rows_for(f), {}, []
        for row, (off, k, s, ad), va in zip(fields, f[2], EDGES[a], strict=True):
            assert ad == -4 and resolve(a, code, off) == va
            row.pop('symbol')
            sym = symbol(o, s)
            name, = c.demangle([sym])
            if k == 2:
                name = check_switch(t, o, f, s, va, code) if va == 0x60fa24 else data(t, o, s, va)
            elif k == 9:
                dest, role = GOT[va]
                assert role in name and t.rel[va] == dest and dest in t.fde
                if va in (ARC0, ARC1):
                    assert arc.setdefault(va, sym) == sym
            else:
                assert k == 4
                if va == RESUME:
                    assert target.plt_import(va) == name == '_Unwind_Resume'
                elif va == DROP:
                    assert sym == key
                else:
                    name, info = helper(target, funcs, sym, va)
                    assert helpers.setdefault(hex(va), info) == info
            print(hex(a+off), k, ad, hex(va), name)
            names.append(name)
        assert len(set(arc.values())) == 2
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
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print(c.SHA, capstone.__version__)
    cies, records = eh_frame_records(t.raw)
    frames = {r['start']: r for r in records if r['start'] in EDGES}
    assert _strict_all(cies[r['cie']]['personality_slot'] == 0x64efa28 for r in frames.values())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, sites in [(0x2cdca20, [0x2cdcce3, 0x2cdcdd9]), (0x2ce0de0, [0x2ce0e84, 0x2ce0f04])]:
        ins = list(md.disasm_lite(target.body(a), a))
        assert [pc for pc, _, m, op in ins if (m, op) == ('call', hex(POLL))] == sites
        print('incoming', hex(a), list(map(hex, sites)))
    first, second = [bundle(t, target, frames, d) for d in args.dirs]
    assert first == second
    for file, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
        print(file, digest(data))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
