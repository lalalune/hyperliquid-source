"""Compare the unit-returning marker task to the full #115 FDE at 0x2b2b3f0."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-poll-2b27960')
import replay_marker as marker
from replay_marker import (ALT, DIRECT, DISCARD, FINISH, GOT, PEER, c, digest,
                           eh_frame_records, poll, rebuild, resolve, symbol, unwind)


def objects(directory):
    funcs, defs = {}, {}
    for path in sorted(directory.glob('driver.*rcgu.o')):
        obj = c.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        if 'driver.blocking.' in path.name:
            for fn in obj.funcs:
                funcs[fn[0]] = obj, fn
    return funcs, defs


# The four leaves have no data tables. Follow their inner fields too,
# particularly the eight calls back to this exact Stage drop symbol.
TLS = (0x5cdf410, 0x64e0510)
STAGE, PANIC, RESUME = 0x2aad5d0, 0x64df4c0, 0x63f0a50
INNER = {
    0x2aae3b0: [0x64dfdc0, STAGE, 0x64dfdc0, STAGE, PANIC, 0x64dfdc0,
                PANIC, 0x2ab8fe0, RESUME, PANIC],
    0x2b32cf0: [-0x1130, *TLS, STAGE, *TLS, *TLS, STAGE, *TLS, STAGE, STAGE,
                0x64e18e0, RESUME, PANIC, 0x64e18e0, 0x64dfe88, 0x64dfe90,
                -0x460, -0x458, PANIC],
    STAGE: [0x64df4a0, 0x64df4a0, 0x64df4a0, RESUME],
    0x2aaf7d0: [-0x1130, *TLS, STAGE, *TLS, STAGE, 0x64e18e0, RESUME, PANIC],
}


def check_inner(t, target, funcs, calls):
    slots = {**GOT, 0x64dfdc0: (0x5ce8580, 'drop_slow')}
    for va, edges in INNER.items():
        obj, fn = funcs[calls[va]]
        code = target.body(va)
        for (i, k, s, add), dst in zip(fn[2], edges, strict=True):
            sym = symbol(obj, s)
            label, = c.demangle([sym])
            if dst < 0:
                if not (struct.unpack_from('<i', code, i)[0] == dst):
                    raise AssertionError()
                if dst == -0x1130:
                    if not (k == 22 and add == -4 and 'context::CONTEXT' in label):
                        raise AssertionError()
                else:
                    if not (k == 23 and dst == -0x460 + add and 'LOCAL_PANIC_COUNT' in label):
                        raise AssertionError()
            else:
                if not (add == -4 and resolve(va, code, i) == dst):
                    raise AssertionError()
                if dst in slots:
                    addr, token = slots[dst]
                    if not (k == 9 and token in label and t.rel[dst] == addr):
                        raise AssertionError()
                elif dst == STAGE:
                    if not (k == 4 and sym == calls[STAGE]):
                        raise AssertionError()
                elif dst == RESUME:
                    if not (k == 4 and label == target.plt_import(dst) == '_Unwind_Resume'):
                        raise AssertionError()
                elif dst == 0x5cdf410:
                    if not (k == 2 and 'eager::destroy' in label and dst in t.fde):
                        raise AssertionError()
                else:
                    if not (k == 4 and dst == 0x2ab8fe0 and '::Trailer' in label and dst in t.fde):
                        raise AssertionError()
            print('inner', hex(va+i), k, add, hex(dst), label)


def compare(t, target, frames, directory):
    a = DISCARD
    funcs, defs = objects(directory)
    key, = [s for s, (_, fn) in funcs.items()
            if '4task3raw4poll' in s and len(fn[1]) == t.fde[a] - a]
    obj, fn = funcs[key]
    name, = c.demangle([key])
    code, body = target.body(a), fn[1]
    f = frames[a]
    if not (t.rel[0x644a140] == a and len(body) == len(code) == f['end'] - a):
        raise AssertionError()
    rel, labels, calls = c.rows_for(fn), [], {}
    for r, (i, k, s, add), va in zip(rel, fn[2], ALT, strict=True):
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
                if not ('LOCAL_PANIC_COUNT' in label and va == -0x460 + add):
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
                    label = marker.payload(t, obj, s, defs, va, a, fn)
            elif va == 0x63f0a50:
                if not (k == 4 and label == target.plt_import(va) == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not (k == 4 and DIRECT[va] in label and calls.setdefault(va, dest) == dest):
                    raise AssertionError()
        labels.append(label)
        print(hex(a + i), k, add, hex(va), label)

    stats = c.byte_progress.compare(body, code, rel)
    print(hex(a), name, stats)
    if not (stats['relocation_qualified'] and body[672:676] == bytes.fromhex('31c031c9')):
        raise AssertionError()
    table = unwind(t, f, obj, fn)
    print('FDE', hex(f['fde']), 'LSDA', hex(f['lsda']), table)
    controls(body, code, rel)
    if not (len(calls) == 5):
        raise AssertionError()
    helpers = {hex(va): poll.helper(target, funcs[s][1], va) for va, s in calls.items()}
    check_inner(t, target, funcs, calls)
    # This completion already has a comparison. Follow this specific symbol to
    # confirm that the Stage and Cell drops agree with the poll in both images.
    _, drops = marker.check(t, target, frames, funcs, defs, PEER, calls[PEER])
    if not (set(drops) == {0x2aad5d0, 0x2aae3b0}):
        raise AssertionError()
    if not (all(calls[va] == s for va, s in drops.items())):
        raise AssertionError()
    row = dict(start=a, end=f['end'], offset=0, component='foundation', dependency='vendored-crates',
               symbol='File marker discard '+name, body_sha256=digest(body), target_body_sha256=digest(code),
               relocations=rel, destinations=list(map(hex, ALT)), names=labels, direct_helpers=helpers,
               exception_table=table, **{k: f[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], windows=[row])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


def controls(body, code, rel):
    def valid(b):
        if len(b) != len(body):
            return False
        values = [struct.unpack_from('<i', b, r['offset'])[0] if r['type'] in (22, 23)
                  else resolve(DISCARD, b, r['offset']) for r in rel]
        if values != ALT:
            return False
        try:
            return c.byte_progress.compare(body, b, rel)['relocation_qualified']
        except ValueError:
            return False

    if not (valid(code) and not valid(code[1:]) and not valid(code+b'\0')):
        raise AssertionError()
    for old, new in [(PEER, FINISH), (0x2aad5d0, 0x2aade80)]:
        field = rel[ALT.index(old)]['offset']
        changed = bytearray(code)
        struct.pack_into('<i', changed, field, new-DISCARD-field-4)
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not valid(changed)):
            raise AssertionError()
        print('rejected peer destination', hex(DISCARD+field), hex(new))
    for i in range(len(body)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (not valid(bad)):
            raise AssertionError()
    print('rejected all low-bit flips, truncation and extension')


def negative(target, default, result):
    funcs, _ = objects(default)
    obj, fn = next(pair for s, pair in funcs.items()
                   if '4task3raw4poll' in s and len(pair[1][1]) == 1080)
    if not (sum('set_stage' in symbol(obj, s) for _, _, s, _ in fn[2]) == 5):
        raise AssertionError()
    print('default inlining calls set_stage five times', len(fn[1]), digest(fn[1]))
    funcs, _ = objects(result)
    fn, = [f for s, (_, f) in funcs.items() if '4task3raw4poll' in s and len(f[1]) == 1262]
    rel = c.rows_for(fn)
    for r in rel:
        if r['type'] == 22:
            r['relaxation'] = 'gottpoff-ie-le'
        if r['type'] == 23:
            r['tls_offset'] = -0x460
    stats = c.byte_progress.compare(fn[1], target.body(DISCARD), rel)
    if not (not stats['relocation_qualified']):
        raise AssertionError()
    if not (stats['non_relocation_difference_offsets'] == [673, 675]):
        raise AssertionError()
    if not (fn[1][672:676] == bytes.fromhex('31c931c0')):
        raise AssertionError()
    print('Ok(()) control', digest(fn[1]), stats)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--default', required=True, type=Path)
    parser.add_argument('--result', required=True, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs if f['start'] in (DISCARD, PEER)}
    if not (all(cies[f['cie']]['personality_slot'] == 0x64efa28 for f in frames.values())):
        raise AssertionError()
    negative(target, args.default, args.result)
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
