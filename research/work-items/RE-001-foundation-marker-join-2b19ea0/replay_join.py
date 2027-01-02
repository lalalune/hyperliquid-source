"""Follow the seven task operations of the #115 marker discard poll."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-foundation-discard-2b2b3f0')
import replay_discard as discard
from replay_discard import c, digest, eh_frame_records, rebuild, resolve, symbol, unwind
import check as spawn

TABLE, POLL, RELEASE = 0x644a140, 0x2b2b3f0, 0x2b19ea0
STAGE, CELL, FREE = 0x2aad5d0, 0x2aae3b0, 0x64df4a0
RESUME, CANCEL, FINISH = 0x63f0a50, 0x2b32cf0, 0x2b39820
GOT = {**spawn.TASK_GOT, 0x64e64c8: (0x5cee190, 'BlockingSchedule')}
LAST = [0x94cff5, 0x64c5f20, 0x64df730, FREE, RESUME]
SUBST = {spawn.STAGE: STAGE, 0x2aaf700: CELL}
SLOTS = [
    (POLL, 'poll', discard.ALT),
    (0x2b2d620, 'schedule', [0x64e64c8]),
    (0x2b2d3a0, 'dealloc', [CELL, FREE, FREE, RESUME]),
    (0x2b15f60, 'try_read_output', [SUBST.get(v, v) for v in spawn.EDGES[spawn.READ]]),
    (RELEASE, 'drop_join_handle_slow', [SUBST.get(v, v) for v in spawn.EDGES[spawn.RELEASE]]),
    (0x2b17330, 'drop_abort_handle', [CELL, FREE, *LAST]),
    (0x2b2dfd0, 'shutdown', [CANCEL, FINISH, CELL, FREE, *LAST]),
]


def task_table(t, obj, key):
    j, = [j for j, fields in obj.relocs.items()
          if obj.sections[j].name.startswith('.data.rel.ro.') and 0 in fields
          and symbol(obj, fields[0][1]) == key]
    data = obj.bytes(j)
    if not (len(data) == 80 and data[56:] == t.read(TABLE+56, 24) == struct.pack('<3Q', 88, 32, 48)):
        raise AssertionError()
    if not (sorted(obj.relocs[j]) == list(range(0, 56, 8))):
        raise AssertionError()
    for i, (va, role, edges) in enumerate(SLOTS):
        kind, sym, add = obj.relocs[j][i*8]
        name = symbol(obj, sym).removeprefix('unlikely.')
        if not ((kind, add) == (1, 0) and t.rel[TABLE+i*8] == va):
            raise AssertionError()
        if not ('::raw::'+role+'::' in c.demangle([name])[0]):
            raise AssertionError()
        yield va, name, edges


def fields(t, obj, fn, defs, va, edges, shared):
    code = t.read(va, t.fde[va]-va)
    rel, names = c.rows_for(fn), []
    for r, (i, k, sym, add), dest in zip(rel, fn[2], edges, strict=True):
        r.pop('symbol')
        key = symbol(obj, sym)
        name, = c.demangle([key])
        if dest < 0:
            if not (struct.unpack_from('<i', code, i)[0] == dest):
                raise AssertionError()
            if k == 22:
                if not (dest == -0x1130 and add == -4 and 'context::CONTEXT' in name):
                    raise AssertionError()
                r['relaxation'] = 'gottpoff-ie-le'
            else:
                if not (k == 23 and dest == -0x460+add and 'LOCAL_PANIC_COUNT' in name):
                    raise AssertionError()
                r['tls_offset'] = -0x460
        else:
            if not (add == -4 and resolve(va, code, i) == dest):
                raise AssertionError()
            if k == 2:
                name = spawn.data_label(t, obj, sym, defs, dest)
            elif k == 9:
                ptr, token = GOT[dest]
                if not (t.rel[dest] == ptr and token in name):
                    raise AssertionError()
                if not (ptr in t.fde or dest == 0x64dfe90):
                    raise AssertionError()
            elif dest == RESUME:
                if not (k == 4 and name == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not (k == 4 and key == shared[dest]):
                    raise AssertionError()
        names.append(name)
        print(hex(va+i), k, add, hex(dest), name)
    return rel, names


def controls(code, body, rel, edges, other):
    def valid(buf):
        if len(buf) != len(body):
            return False
        for r, expected in zip(rel, edges, strict=True):
            i = r['offset']
            actual = (struct.unpack_from('<i', buf, i)[0] if r['type'] in (22, 23)
                      else resolve(RELEASE, buf, i))
            if actual != expected:
                return False
        try:
            return c.byte_progress.compare(body, buf, rel)['relocation_qualified']
        except ValueError:
            return False

    if not (valid(code) and not valid(code[1:]) and not valid(code+b'\0')):
        raise AssertionError()
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (not valid(bad)):
            raise AssertionError()
    for want, alt in [(STAGE, 0x2aade80), (CELL, 0x2aaf040)]:
        i = rel[edges.index(want)]['offset']
        bad = bytearray(code)
        struct.pack_into('<i', bad, i, alt-RELEASE-i-4)
        if not (c.byte_progress.compare(body, bad, rel)['relocation_qualified'] and not valid(bad)):
            raise AssertionError()
        print('rejected', hex(RELEASE+i), hex(alt))
    if not (len(other) == len(code) and not valid(other)):
        raise AssertionError()
    # A different poll has the same release instruction sequence. Its
    # RIP-relative references have to be evaluated at the peer's own VA.
    peer = 0x2b1ba90
    if not (c.byte_progress.compare(body, other, rel)['relocation_qualified']):
        raise AssertionError()
    changes = []
    for r, expected in zip(rel, edges, strict=True):
        i = r['offset']
        observed = (struct.unpack_from('<i', other, i)[0] if r['type'] in (22, 23)
                    else resolve(peer, other, i))
        if observed != expected:
            changes.append((hex(i), hex(expected), hex(observed)))
    print('peer changes', changes)
    if not (changes == [('0xc8', '0x2aad5d0', '0x2aade80'),
                       ('0x159', '0x2aae3b0', '0x2aaf040'),
                       ('0x1a5', '0x2aad5d0', '0x2aade80')]):
        raise AssertionError()
    print('rejected 670 flips, short and long bodies, peer 0x2b1ba90')


def reader(t, target, frames, path):
    # Multiple codegen units can define the same symbol. Require the
    # destructor referenced and defined in the reader's own object.
    va, stage = 0x2b157b0, 0x2aade80
    if not (t.rel[0x6449740] == 0x2b27960 and t.rel[0x6449758] == va):
        raise AssertionError()
    if not (t.rel[0x644a158] == 0x2b15f60):
        raise AssertionError()
    funcs, defs = discard.objects(path.parent / 'read')
    o, fn = next((o, f) for k, (o, f) in funcs.items() if 'try_read_output' in k and len(f[1]) == 368)
    if not ('harness' in fn[0]):
        raise AssertionError()
    s, = [sym for _, k, sym, _ in fn[2] if k == 4 and 'Stage' in symbol(o, sym)]
    key = symbol(o, s)
    if not ('worker..make' in key and 'CoreStage' not in key):
        raise AssertionError()
    drop, = [f for f in o.funcs if f[0] == key]
    if not (drop[3] == s['st_shndx']):
        raise AssertionError()
    discard.poll.helper(target, drop, stage)
    fields(t, o, drop, defs, stage, spawn.EDGES[spawn.STAGE], {})
    edges = [stage if x == spawn.STAGE else x for x in spawn.EDGES[spawn.READ]]
    rel, labels = fields(t, o, fn, defs, va, edges, {stage: key})
    f, code, body = frames[va], target.body(va), fn[1]
    if not (len(body) == len(code) == f['end']-va):
        raise AssertionError()
    stats = c.byte_progress.compare(body, code, rel)
    if not (stats['relocation_qualified']):
        raise AssertionError()
    table = unwind(t, f, o, fn)
    print('reader', hex(va), stats)
    print('FDE', hex(f['fde']), 'LSDA', hex(f['lsda']), table)

    def valid(buf):
        if len(buf) != len(body):
            return False
        if [resolve(va, buf, r['offset']) for r in rel] != edges:
            return False
        return c.byte_progress.compare(body, buf, rel)['relocation_qualified']

    if not (valid(code) and not valid(code[1:]) and not valid(code+b'\0')):
        raise AssertionError()
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (not valid(bad)):
            raise AssertionError()
    i = rel[edges.index(stage)]['offset']
    changed = bytearray(code)
    struct.pack_into('<i', changed, i, STAGE-va-i-4)
    if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified'] and not valid(changed)):
        raise AssertionError()
    print('rejected 368 flips, short and long bodies and redirected Stage', hex(va+i), hex(STAGE))
    row = dict(start=va, end=f['end'], offset=0, component='foundation', dependency='vendored-crates',
               symbol='Marker result '+c.demangle([fn[0]])[0], body_sha256=digest(body),
               target_body_sha256=digest(code), relocations=rel, destinations=list(map(hex, edges)),
               names=labels, exception_table=table, **{k: f[k] for k in ('cie','fde','lsda')}, **stats)
    return row, body


def compare(t, target, frames, path):
    funcs, defs = discard.objects(path)
    key, = [s for s, (_, f) in funcs.items() if '4task3raw4poll' in s and len(f[1]) == 1262]
    obj, poll = funcs[key]
    if not (poll[1] == (Path(discard.__file__).parent / 'bodies.bin').read_bytes()):
        raise AssertionError()
    shared = {va: symbol(obj, s) for (_, _, s, _), va in zip(poll[2], discard.ALT, strict=True)
              if va in (STAGE, CELL, CANCEL, FINISH)}
    if not (len(shared) == 4 and target.plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    slots = []
    for va, key, edges in task_table(t, obj, key):
        o, fn = funcs[key]
        code, body = target.body(va), fn[1]
        if not (len(code) == len(body) == frames[va]['end']-va):
            raise AssertionError()
        print('slot', hex(va), key, len(body), digest(body))
        slots.append((va, key, digest(body)))
        if va == POLL:
            continue
        rel, labels = fields(t, o, fn, defs, va, edges, shared)
        stats = c.byte_progress.compare(body, code, rel)
        print(hex(va), stats)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        if va == RELEASE:
            f = frames[va]
            table = unwind(t, f, o, fn)
            print('FDE', hex(f['fde']), 'LSDA', hex(f['lsda']), table)
            controls(code, body, rel, edges, target.body(0x2b1ba90))
            row = dict(start=va, end=f['end'], offset=0, component='foundation', dependency='vendored-crates',
                       symbol='Marker discard '+c.demangle([key])[0], body_sha256=digest(body),
                       target_body_sha256=digest(code), relocations=rel, destinations=list(map(hex, edges)),
                       names=labels, exception_table=table, **{k: f[k] for k in ('cie','fde','lsda')}, **stats)
            result = body
    miss, = [f for k, (_, f) in funcs.items() if 'try_read_output' in k and len(f[1]) == 369]
    print('one-unit reader length miss', len(miss[1]), digest(miss[1]))
    read, read_body = reader(t, target, frames, path)
    row['offset'] = len(read_body)
    result = read_body + result
    doc = dict(target_sha256=c.SHA, task_table=TABLE, slot_identities=slots, windows_total=2,
               bytes_total=len(result), raw_equal_bytes=row['raw_equal_bytes'] + read['raw_equal_bytes'],
               windows=[read, row])
    return result, json.dumps(doc, indent=2).encode()+b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs}
    if not (cies[frames[RELEASE]['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    a, b = [compare(t, target, frames, d) for d in args.dirs]
    if not (a == b):
        raise AssertionError()
    for filename, buf in zip(('bodies.bin', 'census.json'), a):
        if args.write:
            (HERE/filename).write_bytes(buf)
        if not ((HERE/filename).read_bytes() == buf):
            raise AssertionError()
        print(filename, digest(buf))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
