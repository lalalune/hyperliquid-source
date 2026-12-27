"""RE-001 #3906. Rebuild and check the poll of the shell task."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-foundation-shell-spawn-2b3c9d0')
from check import TASK_GOT, c, digest, eh_frame_records, rebuild, resolve, symbol, unwind

START = 0x2b1d460
EDGES = [
    0x604514, -0x1130, 0x2b328a0, 0x2aaf700, 0x64df4a0, 0x94cee2, 0x64c5e60,
    0x64df730, 0x94d01c, 0x64c5f38, 0x64df730, 0x6068f4, 0x644a478, 0x64df6b8,
    0x5cdf410, 0x64e0510, 0x5cdf410, 0x64e0510, 0x64472d0, 0x64e0a20, 0x64df4a0,
    0x604e4a, 0x6445d60, 0x64df770, 0x5cdf410, 0x64e0510, 0x2aae1b0, 0x5cdf410,
    0x64e0510, 0x5cdf410, 0x64e0510, 0x2aae1b0, 0x5cdf410, 0x64e0510, 0x2b34500,
    0x2aae1b0, 0x64e18e0, 0x64df4c0, 0x64df4c0, 0x64df4a0, 0x64e18e0, 0x64dfe88,
    0x64dfe90, -0x460, -0x458, 0x64df4a0, 0x64df4c0, 0x64df4a0, 0x63f0a50,
    0x64e18e0, 0x64df4c0, 0x2ab14f0, 0x64dfe88, 0x64dfe90, -0x460, -0x458,
    -0x1130, 0x64df4c0,
]
GOT = {**TASK_GOT, 0x64e0a20: (0x1535fd0, 'worker::run'),
       0x64df770: (0x1680bd0, 'option::expect_failed')}
LOC = {
    0x64c5e60: (b'task/state.rs', 120, 13), 0x64c5f38: (b'task/state.rs', 633, 9),
    0x644a478: (b'task/core.rs', 373, 26), 0x6445d60: (b'blocking/task.rs', 32, 14),
}
HELPERS = {
    0x2b328a0: 'harness::cancel_task', 0x2aaf700: '::Cell<',
    0x2aae1b0: '::Stage<', 0x2b34500: '::complete::', 0x2ab14f0: '::Guard<',
}


def data(t, defs, obj, sym, va, fn):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    j = sym['st_shndx']
    buf = obj.bytes(j)
    assert sym['st_value'] == 0
    if va == 0x604514:
        assert len(buf) == 16 and len(obj.relocs[j]) == 4
        offsets = []
        for i in range(0, 16, 4):
            kind, ref, add = obj.relocs[j][i]
            assert kind == 2 and ref['st_shndx'] == fn[3] and ref['st_value'] == 0
            assert va+struct.unpack('<i', t.read(va+i, 4))[0] == START+add-i
            offsets.append(add-i)
        assert offsets == [0x77, 0xbc, 0x34d, 0xca]
        return 'state dispatch ' + ' '.join(map(hex, offsets))
    if va in (0x94cee2, 0x94d01c, 0x6068f4, 0x604e4a):
        assert buf and buf == t.read(va, len(buf))
        return repr(buf)
    size, line, col = struct.unpack('<QII', buf[8:])
    length, l, n = struct.unpack('<QII', t.read(va+8, 16))
    kind, src, add = obj.relocs[j][0]
    assert kind == 1
    off = src['st_value'] + add
    path = obj.bytes(src['st_shndx'])[off:off+size]
    actual = t.read(t.rel[va], length)
    if va == 0x64472d0:
        assert actual == b'base/src/shell.rs' and (l, n) == (129, 42)
        assert path.endswith(b'worker.rs') and (line, col) == (25, 13)
        return 'probe worker.rs:25:13 -> base/src/shell.rs:129:42'
    suffix, row, column = LOC[va]
    assert (line, col) == (l, n) == (row, column)
    assert path.endswith(b'/src/runtime/'+suffix) and actual.endswith(b'/src/runtime/'+suffix)
    return f'{suffix.decode()}:{line}:{col}'


def helper(target, fn, va):
    body, code = fn[1], target.body(va)
    rel = c.rows_for(fn)
    for r, (i, k, _, add) in zip(rel, fn[2], strict=True):
        if k in (22, 23):
            want = -0x1130 if k == 22 else -0x460+add
            assert struct.unpack_from('<i', code, i)[0] == want
            if k == 22:
                r['relaxation'] = 'gottpoff-ie-le'
            else:
                r['tls_offset'] = -0x460
    assert len(body) == len(code)
    stats = c.byte_progress.compare(body, code, rel)
    print('helper', hex(va), len(code), stats['raw_equal_bytes'], stats['relocation_qualified'])
    assert stats['relocation_qualified']
    return dict(bytes=len(body), compiled_sha256=digest(body), target_sha256=digest(code))


def check_body(body, code, rel):
    def valid(b):
        if len(b) != len(body):
            return False
        dests = [struct.unpack_from('<i', b, r['offset'])[0] if r['type'] in (22, 23)
                 else resolve(START, b, r['offset']) for r in rel]
        if dests != EDGES:
            return False
        try:
            return c.byte_progress.compare(body, b, rel)['relocation_qualified']
        except ValueError:
            return False

    stats = c.byte_progress.compare(body, code, rel)
    assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
    assert not valid(code[1:]+b'\0')
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not valid(changed)
    for off, dest in [(0x349, 0x2b328a0), (0x1e5, 0x64df4a0), (0x6a, 0x604518)]:
        changed = bytearray(code)
        struct.pack_into('<i', changed, off, dest-START-off-4)
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
        assert not valid(changed)
        print('rejected redirection', hex(START+off), hex(dest))
    print('rejected all single-byte low-bit flips, shift, truncation, extension')
    return stats


def extract(directory):
    defs, funcs = {}, {}
    for path in sorted(directory.glob('driver.*rcgu.o')):
        obj = c.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        if 'driver.blocking.' in path.name:
            for fn in obj.funcs:
                funcs[fn[0]] = obj, fn
    (obj, fn), = [(o, f) for o, f in funcs.values()
                  if '4task3raw4poll' in f[0] and len(f[1]) > 1200]
    return obj, fn, defs, funcs


def compare(t, target, frame, directory):
    obj, fn, defs, funcs = extract(directory)
    name, = c.demangle([fn[0]])
    assert name.startswith('tokio::runtime::task::raw::poll::')
    body, code = fn[1], target.body(START)
    assert len(body) == len(code) == frame['end']-START == 1331
    rel, labels, helpers = c.rows_for(fn), [], {}
    for row, (i, k, sym, add), va in zip(rel, fn[2], EDGES, strict=True):
        row.pop('symbol')
        key = symbol(obj, sym)
        label, = c.demangle([key])
        if k == 22:
            assert add == -4 and 'context::CONTEXT' in label and va == -0x1130
            row['relaxation'] = 'gottpoff-ie-le'
        elif k == 23:
            assert 'LOCAL_PANIC_COUNT' in label and va == -0x460+add
            row['tls_offset'] = -0x460
        else:
            assert add == -4 and resolve(START, code, i) == va
            if k == 9:
                addr, token = GOT[va]
                assert token in label and t.rel[va] == addr
                assert addr in t.fde or va == 0x64dfe90
            elif k == 2:
                if va == 0x5cdf410:
                    assert 'eager::destroy' in label and va in t.fde
                else:
                    label = data(t, defs, obj, sym, va, fn)
            else:
                assert k == 4
                if va == 0x63f0a50:
                    assert label == target.plt_import(va) == '_Unwind_Resume'
                else:
                    assert HELPERS[va] in label
                    if hex(va) not in helpers:
                        helpers[hex(va)] = helper(target, funcs[key][1], va)
        print(hex(START+i), k, add, hex(va), label)
        labels.append(label)
    assert set(helpers) == set(map(hex, HELPERS))
    assert len(rel) == 58
    stats = check_body(body, code, rel)
    assert b'\x48\x83\xec\x78' in code[:16]
    table = unwind(t, frame, obj, fn)
    assert len(table) == 2*152
    print('LSDA', table)
    print(name, stats, 'FDE', hex(frame['fde']), 'LSDA', hex(frame['lsda']), len(table)//2)
    row = dict(start=START, end=frame['end'], offset=0, component='foundation',
               dependency='vendored-crates', symbol='Shell task '+name,
               body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
               destinations=list(map(hex, EDGES)), names=labels, exception_table=table,
               got={hex(k): hex(v[0]) for k, v in GOT.items() if k in EDGES}, helpers=helpers,
               **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[row])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


EXPECTED_OFFLINE_LOG_SHA256 = '414e473deb45cae9b1c9dc04014699d7ca34b996bdc23e2b22e01c57e07ab5a4'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--control', required=True, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print(c.SHA, capstone.__version__)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == START]
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    assert t.rel[0x6449b00] == START and t.fde[START] == START+1331
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    assert (0x2b1d7a8, 5, 'call', hex(0x2b34500)) in md.disasm_lite(target.body(START), START)
    assert t.rel[0x64e06b0] == 0x5c9f140
    assert t.read(0x5c9f140, 14) == bytes.fromhex('6448833c25a0fbffff000f94c0c3')
    _, control, _, _ = extract(args.control)
    assert len(control[1]) == 1328 and b'\x48\x83\xec\x68' in control[1][:16]
    print('implicit drop rejected', len(control[1]), digest(control[1]))
    first, second = [compare(t, target, frame, d) for d in args.dirs]
    assert first == second
    for file, content in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
        print(file, digest(content))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
