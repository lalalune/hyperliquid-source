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
    if not (sym['st_value'] == 0):
        raise AssertionError()
    if va == 0x604514:
        if not (len(buf) == 16 and len(obj.relocs[j]) == 4):
            raise AssertionError()
        offsets = []
        for i in range(0, 16, 4):
            kind, ref, add = obj.relocs[j][i]
            if not (kind == 2 and ref['st_shndx'] == fn[3] and ref['st_value'] == 0):
                raise AssertionError()
            if not (va+struct.unpack('<i', t.read(va+i, 4))[0] == START+add-i):
                raise AssertionError()
            offsets.append(add-i)
        if not (offsets == [0x77, 0xbc, 0x34d, 0xca]):
            raise AssertionError()
        return 'state dispatch ' + ' '.join(map(hex, offsets))
    if va in (0x94cee2, 0x94d01c, 0x6068f4, 0x604e4a):
        if not (buf and buf == t.read(va, len(buf))):
            raise AssertionError()
        return repr(buf)
    size, line, col = struct.unpack('<QII', buf[8:])
    length, l, n = struct.unpack('<QII', t.read(va+8, 16))
    kind, src, add = obj.relocs[j][0]
    if not (kind == 1):
        raise AssertionError()
    off = src['st_value'] + add
    path = obj.bytes(src['st_shndx'])[off:off+size]
    actual = t.read(t.rel[va], length)
    if va == 0x64472d0:
        if not (actual == b'base/src/shell.rs' and (l, n) == (129, 42)):
            raise AssertionError()
        if not (path.endswith(b'worker.rs') and (line, col) == (25, 13)):
            raise AssertionError()
        return 'probe worker.rs:25:13 -> base/src/shell.rs:129:42'
    suffix, row, column = LOC[va]
    if not ((line, col) == (l, n) == (row, column)):
        raise AssertionError()
    if not (path.endswith(b'/src/runtime/'+suffix) and actual.endswith(b'/src/runtime/'+suffix)):
        raise AssertionError()
    return f'{suffix.decode()}:{line}:{col}'


def helper(target, fn, va):
    body, code = fn[1], target.body(va)
    rel = c.rows_for(fn)
    for r, (i, k, _, add) in zip(rel, fn[2], strict=True):
        if k in (22, 23):
            want = -0x1130 if k == 22 else -0x460+add
            if not (struct.unpack_from('<i', code, i)[0] == want):
                raise AssertionError()
            if k == 22:
                r['relaxation'] = 'gottpoff-ie-le'
            else:
                r['tls_offset'] = -0x460
    if not (len(body) == len(code)):
        raise AssertionError()
    stats = c.byte_progress.compare(body, code, rel)
    print('helper', hex(va), len(code), stats['raw_equal_bytes'], stats['relocation_qualified'])
    if not (stats['relocation_qualified']):
        raise AssertionError()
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
    if not (valid(code) and not valid(code[:-1]) and not valid(code+b'\0')):
        raise AssertionError()
    if not (not valid(code[1:]+b'\0')):
        raise AssertionError()
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        if not (not valid(changed)):
            raise AssertionError()
    for off, dest in [(0x349, 0x2b328a0), (0x1e5, 0x64df4a0), (0x6a, 0x604518)]:
        changed = bytearray(code)
        struct.pack_into('<i', changed, off, dest-START-off-4)
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not valid(changed)):
            raise AssertionError()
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
    if not (name.startswith('tokio::runtime::task::raw::poll::')):
        raise AssertionError()
    body, code = fn[1], target.body(START)
    if not (len(body) == len(code) == frame['end']-START == 1331):
        raise AssertionError()
    rel, labels, helpers = c.rows_for(fn), [], {}
    for row, (i, k, sym, add), va in zip(rel, fn[2], EDGES, strict=True):
        row.pop('symbol')
        key = symbol(obj, sym)
        label, = c.demangle([key])
        if k == 22:
            if not (add == -4 and 'context::CONTEXT' in label and va == -0x1130):
                raise AssertionError()
            row['relaxation'] = 'gottpoff-ie-le'
        elif k == 23:
            if not ('LOCAL_PANIC_COUNT' in label and va == -0x460+add):
                raise AssertionError()
            row['tls_offset'] = -0x460
        else:
            if not (add == -4 and resolve(START, code, i) == va):
                raise AssertionError()
            if k == 9:
                addr, token = GOT[va]
                if not (token in label and t.rel[va] == addr):
                    raise AssertionError()
                if not (addr in t.fde or va == 0x64dfe90):
                    raise AssertionError()
            elif k == 2:
                if va == 0x5cdf410:
                    if not ('eager::destroy' in label and va in t.fde):
                        raise AssertionError()
                else:
                    label = data(t, defs, obj, sym, va, fn)
            else:
                if not (k == 4):
                    raise AssertionError()
                if va == 0x63f0a50:
                    if not (label == target.plt_import(va) == '_Unwind_Resume'):
                        raise AssertionError()
                else:
                    if not (HELPERS[va] in label):
                        raise AssertionError()
                    if hex(va) not in helpers:
                        helpers[hex(va)] = helper(target, funcs[key][1], va)
        print(hex(START+i), k, add, hex(va), label)
        labels.append(label)
    if not (set(helpers) == set(map(hex, HELPERS))):
        raise AssertionError()
    if not (len(rel) == 58):
        raise AssertionError()
    stats = check_body(body, code, rel)
    if not (b'\x48\x83\xec\x78' in code[:16]):
        raise AssertionError()
    table = unwind(t, frame, obj, fn)
    if not (len(table) == 2*152):
        raise AssertionError()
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--control', required=True, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA, capstone.__version__)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == START]
    if not (cies[frame['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    if not (t.rel[0x6449b00] == START and t.fde[START] == START+1331):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if not ((0x2b1d7a8, 5, 'call', hex(0x2b34500)) in md.disasm_lite(target.body(START), START)):
        raise AssertionError()
    if not (t.rel[0x64e06b0] == 0x5c9f140):
        raise AssertionError()
    if not (t.read(0x5c9f140, 14) == bytes.fromhex('6448833c25a0fbffff000f94c0c3')):
        raise AssertionError()
    _, control, _, _ = extract(args.control)
    if not (len(control[1]) == 1328 and b'\x48\x83\xec\x68' in control[1][:16]):
        raise AssertionError()
    print('implicit drop rejected', len(control[1]), digest(control[1]))
    first, second = [compare(t, target, frame, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for file, content in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/file).write_bytes(content)
        if not ((HERE/file).read_bytes() == content):
            raise AssertionError()
        print(file, digest(content))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
