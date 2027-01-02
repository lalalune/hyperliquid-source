"""RE-001. Compare both file-marker polls and follow the two completion jumps."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
sys.path.insert(0, str(BASE / 'RE-001-foundation-shell-poll-2b1d460'))
import verify as poll
from check import c, digest, eh_frame_records, rebuild, resolve, symbol, unwind

spec = importlib.util.spec_from_file_location(
    'complete', BASE / 'RE-001-foundation-shell-complete-2b34500/verify.py')
complete = importlib.util.module_from_spec(spec)
spec.loader.exec_module(complete)

KEEP, DISCARD = 0x2b27960, 0x2b2b3f0
FINISH, PEER = 0x2b36dd0, 0x2b39820
GOT = {**complete.GOT, 0x64df770: (0x1680bd0, 'option::expect_failed'),
       0x64e09e0: (0x1505a50, 'worker::run')}
LOCATION = {0x64470e0: (252, 32, 24, 13), 0x63fc108: (256, 23, 28, 20)}
TABLES = {0x6047e4: [0x77, 0xf4, 0xbc, 0xcb], 0x604914: [0x77, 0xf3, 0xbb, 0xca]}
DIRECT = {
    0x2aaf040: '::Cell<', 0x2aae3b0: '::Cell<',
    0x2b32ae0: 'harness::cancel_task', 0x2b32cf0: 'harness::cancel_task',
    0x2aade80: '::Stage<', 0x2aad5d0: '::Stage<',
    0x2ab09a0: '::Guard<', 0x2aaf7d0: '::Guard<',
    FINISH: '::complete::', PEER: '::complete::',
}
POLL = [
    0x6047e4, -0x1130, 0x2aaf040, 0x64df4a0, 0x2b32ae0, 0x94cee2, 0x64c5e60,
    0x64df730, 0x94d01c, 0x64c5f38, 0x64df730, 0x6068f4, 0x644a478, 0x64df6b8,
    0x5cdf410, 0x64e0510, 0x5cdf410, 0x64e0510, 0x64470e0, 0x64e09e0, 0x64df4a0,
    0x604e4a, 0x6445d60, 0x64df770, 0x5cdf410, 0x64e0510, 0x2aade80, 0x5cdf410,
    0x64e0510, 0x5cdf410, 0x64e0510, 0x2aade80, 0x5cdf410, 0x64e0510, 0x2b36dd0,
    0x2aade80, 0x64e18e0, 0x64df4c0, 0x64df4c0, 0x64df4a0, 0x64e18e0, 0x64dfe88,
    0x64dfe90, -0x460, -0x458, 0x64df4a0, 0x64df4c0, 0x64df4a0, 0x63f0a50,
    0x64e18e0, 0x64df4c0, 0x2ab09a0, 0x64dfe88, 0x64dfe90, -0x460, -0x458,
    -0x1130, 0x64df4c0,
]
END = [
    -0x1130, 0x94cf2b, 0x64c5e90, 0x64df730, 0x94cf06, 0x64c5e78, 0x64df730,
    0x5cdf410, 0x64e0510, 0x2aade80, 0x5cdf410, 0x64e0510, 0x2aaf040, 0x64df4a0,
    0x64df6c8, 0x43507c, 0x64c5ea8, 0x64df6b8, 0x94d9c5, 0x64c6970, 0x64df6b8,
    0x64c5ed8, 0x94cf78, 0x64c5ec0, 0x94cf4e, 0x64df730, 0x2aade80, 0x64df4a0,
    0x63f0a50, 0x64e18e0, 0x64df4c0, 0x64dfe88, 0x64dfe90, -0x460, -0x458,
    0x64df4a0,
]
OTHER = {0x6047e4: 0x604914, 0x64470e0: 0x63fc108, 0x2aaf040: 0x2aae3b0,
         0x2b32ae0: 0x2b32cf0, 0x2aade80: 0x2aad5d0, FINISH: PEER, 0x2ab09a0: 0x2aaf7d0}
# A different ordering of cleanup calls follows the discard path.
ALT = [OTHER.get(x, x) for x in POLL[:37]] + [
    0x64df4c0, 0x64e18e0, 0x64dfe88, 0x64dfe90, -0x460, -0x458,
    0x64df4a0, 0x64df4c0, 0x64df4a0, 0x63f0a50, 0x64df4a0,
    0x64e18e0, 0x64df4c0, 0x2aaf7d0, 0x64dfe88, 0x64dfe90,
    -0x460, -0x458, -0x1130, 0x64df4c0,
]
EDGES = {KEEP: POLL, DISCARD: ALT, FINISH: END, PEER: [OTHER.get(x, x) for x in END]}


def payload(t, obj, sym, defs, va, a, fn):
    if va in TABLES:
        j = sym['st_shndx']
        if not (len(obj.bytes(j)) == 16 and len(obj.relocs[j]) == 4):
            raise AssertionError()
        for i, entry in enumerate(TABLES[va]):
            k, dest, add = obj.relocs[j][i*4]
            if not (k == 2 and dest['st_shndx'] == fn[3] and not dest['st_value']):
                raise AssertionError()
            if not (add-i*4 == entry == va-a+struct.unpack('<i', t.read(va+i*4, 4))[0]):
                raise AssertionError()
        return 'poll dispatch ' + ' '.join(map(hex, TABLES[va]))
    if va in LOCATION:
        line, col, row, n = LOCATION[va]
        if not (t.read(va+8, 16) == struct.pack('<QII', 14, line, col)):
            raise AssertionError()
        if not (t.read(t.rel[va], 14) == b'base/src/fu.rs'):
            raise AssertionError()
        j = sym['st_shndx']
        size, l, c0 = struct.unpack('<QII', obj.bytes(j)[8:])
        kind, src, add = obj.relocs[j][0]
        off = src['st_value'] + add
        if not ((kind, l, c0) == (1, row, n)):
            raise AssertionError()
        if not (obj.bytes(src['st_shndx'])[off:off+size].endswith(b'worker.rs')):
            raise AssertionError()
        return f'worker.rs:{row}:{n} -> base/src/fu.rs:{line}:{col}'
    if a in (FINISH, PEER):
        return complete.data(t, defs, sym, va)
    return poll.data(t, defs, obj, sym, va, fn)


def check(t, target, frames, funcs, defs, a, key):
    obj, fn = funcs[key]
    name, = c.demangle([key])
    code, body = target.body(a), fn[1]
    f = frames[a]
    if not (len(body) == len(code) == f['end']-a):
        raise AssertionError()
    rel, labels, calls = c.rows_for(fn), [], {}
    for r, (i, k, s, add), va in zip(rel, fn[2], EDGES[a], strict=True):
        r.pop('symbol')
        dest = symbol(obj, s)
        label, = c.demangle([dest])
        if k in (22, 23):
            if not (struct.unpack_from('<i', code, i)[0] == va):
                raise AssertionError()
            if k == 22:
                if not (add == -4 and 'context::CONTEXT' in label and va == -0x1130):
                    raise AssertionError()
                r['relaxation'] = 'gottpoff-ie-le'
            else:
                if not ('LOCAL_PANIC_COUNT' in label and va == -0x460+add):
                    raise AssertionError()
                r['tls_offset'] = -0x460
        else:
            if not (add == -4 and resolve(a, code, i) == va):
                raise AssertionError()
            if k == 9:
                addr, tok = GOT[va]
                if not (t.rel[va] == addr and tok in label):
                    raise AssertionError()
                if not (addr in t.fde or va == 0x64dfe90):
                    raise AssertionError()
            elif k == 2:
                if va == 0x5cdf410:
                    if not ('eager::destroy' in label and va in t.fde):
                        raise AssertionError()
                else:
                    label = payload(t, obj, s, defs, va, a, fn)
            else:
                if not (k == 4):
                    raise AssertionError()
                if va == 0x63f0a50:
                    if not (label == target.plt_import(va) == '_Unwind_Resume'):
                        raise AssertionError()
                else:
                    if not (DIRECT[va] in label and calls.setdefault(va, dest) == dest):
                        raise AssertionError()
        labels.append(label)
        print(hex(a+i), k, add, hex(va), label)
    stats = c.byte_progress.compare(body, code, rel)
    print(hex(a), name, stats)
    if a == DISCARD:
        if not (stats['non_relocation_difference_offsets'] == [673, 675]):
            raise AssertionError()
        if not (code[672:676] == bytes.fromhex('31c031c9')):
            raise AssertionError()
        if not (body[672:676] == bytes.fromhex('31c931c0')):
            raise AssertionError()
        return None, calls
    if not (stats['relocation_qualified']):
        raise AssertionError()
    table = unwind(t, f, obj, fn)
    print('FDE', hex(f['fde']), 'LSDA', hex(f['lsda']), table)
    def valid(b):
        if len(b) != len(body):
            return False
        values = [struct.unpack_from('<i', b, r['offset'])[0] if r['type'] in (22, 23)
                  else resolve(a, b, r['offset']) for r in rel]
        if values != EDGES[a]:
            return False
        try:
            return c.byte_progress.compare(body, b, rel)['relocation_qualified']
        except ValueError:
            return False
    if not (valid(code) and not valid(code[1:]) and not valid(code+b'\0')):
        raise AssertionError()
    field, new = (0x346, PEER) if a == KEEP else (0x155, 0x2aade80 if a == PEER else 0x2aad5d0)
    changed = bytearray(code)
    struct.pack_into('<i', changed, field, new-a-field-4)
    if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
        raise AssertionError()
    if not (not valid(changed)):
        raise AssertionError()
    print('rejected peer destination', hex(a+field), hex(new))
    for i in range(len(body)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (not valid(bad)):
            raise AssertionError()
    print('rejected all low-bit flips, truncation and extension')
    row = dict(start=a, end=f['end'], component='foundation', dependency='vendored-crates',
               symbol='File marker '+name, body_sha256=digest(body), target_body_sha256=digest(code),
               relocations=rel, destinations=list(map(hex, EDGES[a])), names=labels,
               exception_table=table, **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    return (row, body), calls


def compare(t, target, frames, directory):
    funcs, defs = {}, {}
    for path in sorted(directory.glob('driver.*rcgu.o')):
        obj = c.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        if 'driver.blocking.' in path.name:
            for fn in obj.funcs:
                funcs[fn[0]] = obj, fn
    rows, completion_keys, pool = [], [], b''
    for a, end in [(KEEP, FINISH), (DISCARD, PEER)]:
        key, = [s for s, (_, f) in funcs.items()
                if '4task3raw4poll' in s and len(f[1]) == t.fde[a]-a]
        if not (t.rel[{KEEP: 0x6449740, DISCARD: 0x644a140}[a]] == a):
            raise AssertionError()
        first, calls = check(t, target, frames, funcs, defs, a, key)
        second, drops = check(t, target, frames, funcs, defs, end, calls[end])
        completion_keys.append(calls[end])
        if not (all(calls[addr] == symbol for addr, symbol in drops.items())):
            raise AssertionError()
        for va, key in calls.items():
            if va == end:
                continue
            f = funcs[key][1]
            if DIRECT[va] == '::Stage<':
                if not (len(f[1]) == 209 and t.fde[va]-va == (208 if a == KEEP else 186)):
                    raise AssertionError()
                print('Stage length miss', hex(va), len(f[1]), t.fde[va]-va, digest(f[1]))
            else:
                poll.helper(target, f, va)
        if a == KEEP:
            for row, body in (first, second):
                row['offset'] = len(pool)
                pool += body
                rows.append(row)
        else:
            if not (first is None and second[1] == pool[1304:]):
                raise AssertionError()
    if not (completion_keys[0] == completion_keys[1]):
        raise AssertionError()
    doc = dict(target_sha256=c.SHA, windows_total=2, bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows), windows=rows)
    return pool, json.dumps(doc, indent=2).encode()+b'\n'


def negative(target, directory):
    # The implicit destructor preserves the poll length but moves two loads.
    fn, = [f for path in directory.glob('driver.blocking.*rcgu.o')
           for f in c.Obj(path).funcs if '4task3raw4poll' in f[0] and len(f[1]) == 1304]
    rel = c.rows_for(fn)
    for r in rel:
        if r['type'] == 22:
            r['relaxation'] = 'gottpoff-ie-le'
        if r['type'] == 23:
            r['tls_offset'] = -0x460
    stats = c.byte_progress.compare(fn[1], target.body(KEEP), rel)
    if not (not stats['relocation_qualified']):
        raise AssertionError()
    if not (stats['non_relocation_difference_offsets'] == [*range(384, 408), *range(409, 413)]):
        raise AssertionError()
    print('implicit drop control', digest(fn[1]), stats)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--implicit', required=True, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs if f['start'] in EDGES}
    if not (all(cies[f['cie']]['personality_slot'] == 0x64efa28 for f in frames.values())):
        raise AssertionError()
    negative(target, args.implicit)
    one, two = [compare(t, target, frames, directory) for directory in args.dirs]
    if not (one == two):
        raise AssertionError()
    for file, buf in zip(('bodies.bin', 'census.json'), one):
        if args.write:
            (HERE/file).write_bytes(buf)
        if not ((HERE/file).read_bytes() == buf):
            raise AssertionError()
        print(file, digest(buf))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
