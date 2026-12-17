"""RE-012. Bind the typed TCP report roots, line endings and complete framing functions."""
import argparse
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
JSON = runpy.run_path(str(HERE.parent/'RE-012-node115-report-json/proof.py'))
sys.path.insert(0, str(HERE.parent/'RE-012-node115-report-vectors'))
import check as vectors
from proof import (SHA256, FRAME, WRITERS, TOTAL, PEERS, TRAFFIC, RESUME, DEALLOC, Probe,
                   Units, compare, displacement, eh_frame_records, image, parse_lsda,
                   require, row, sections, sha, stable)
from byte_progress import summarize

STAMP, FLOATS, BLOCKS, INTEGER = 0x4779470, 0x47775c0, 0x4776de0, 0x4776000
IO_DROP, WRITE, GROW, APPEND = 0x4775060, 0x14c37f0, 0x4787e90, 0x14cac50
MALLOC, OOM, ZMIJ, COPY = 0x64df480, 0x64df498, 0x64e13d0, 0x64df508
MESSAGE, LOC, PANIC = 0x7e1596, 0x6496c18, 0x64df730
SYMBOLS = {
    STAMP: 'NaiveDateTime$GT$9serialize', FLOATS: 'Serializer11collect_seq',
    BLOCKS: 'Serializer11collect_seq', INTEGER: 'SerializeTuple$GT$17serialize_element',
    IO_DROP: 'drop_in_place$LT$std..io..error..Error$GT$', WRITE: 'RecordWriter12write_record',
    GROW: 'reserve21do_reserve_and_handle', APPEND: 'reserve21do_reserve_and_handle',
}
SLOTS = {MALLOC: ('_rjem_malloc', 0x6355830), DEALLOC: ('_rjem_sdallocx', 0x635de30),
         OOM: ('raw_vec12handle_error', 0x141e264), ZMIJ: ('write_to_zmij_buffer', 0x5d0e4c0),
         PANIC: ('panicking5panic', 0x1680e60)}
EXPECTED = {
    FRAME[w]: [MALLOC, STAMP, seq, DEALLOC, DEALLOC, IO_DROP, DEALLOC, WRITE, GROW, GROW,
               APPEND, OOM, DEALLOC, RESUME] for w, seq in [(TRAFFIC, FLOATS), (PEERS, BLOCKS)]
}
EXPECTED[FRAME[TOTAL]] = [
    MALLOC, STAMP, DEALLOC, INTEGER, INTEGER, ZMIJ, COPY, DEALLOC, IO_DROP, DEALLOC, WRITE,
    GROW, GROW, MESSAGE, LOC, PANIC, GROW, GROW, GROW, GROW, APPEND, GROW, OOM, DEALLOC, RESUME,
]


def typed(u):
    # Follow the three ordered fn pointers, including the one-instruction wrappers.
    roots, = [u.func(None, (n, '', 0, 0, 2)) for n in u.all
              if not n.startswith('.') and '4logs5roots17h' in n]
    fns = {}
    for w, off in zip(WRITERS, (20, 32, 44), strict=True):
        wrapper = u.child(roots, off, '4logs5write')
        require(wrapper[3] == b'\xe9\0\0\0\0', 'frame dispatch changed')
        fns[FRAME[w]] = u.child(wrapper, 1, '11write_frame')
    require(len({fn[1] for fn in fns.values()}) == 3, 'three different framers')
    return fns


def bind(im, rel, u, pc, fn, body, field, dest, children):
    off, kind, add, symbol = field
    name = stable(symbol[0])
    require(add == -4 and displacement(pc, body, off) == dest, 'wrong destination')
    result = dict(offset=off, destination=dest, symbol=name)
    if dest in SYMBOLS:
        require(kind == 4 and name.endswith(SYMBOLS[dest]), 'wrong direct symbol')
        child = u.func(fn[0], symbol)
        require(children.setdefault(dest, child) == child, 'non-shared target')
        result.update(target=im.exact_fde(dest), source_body_sha256=sha(child[3]))
    elif dest in SLOTS:
        suffix, target = SLOTS[dest]
        require(kind == 9 and name.endswith(suffix) and rel[dest] == target, 'GOT binding')
        result.update(target=im.exact_fde(target))
    elif dest == COPY:
        require(kind == 9 and name == im.imports[dest] == 'memcpy', 'copy binding')
    elif dest == RESUME:
        jump = im.read(dest, 6)
        slot = displacement(dest, jump, 2)
        require(kind == 4 and jump[:2] == b'\xff\x25' and
                im.imports[slot] == name == '_Unwind_Resume', 'unwind binding')
        result.update(import_slot=slot)
    elif dest == MESSAGE:
        obj, sec, pos = u.data(fn[0], symbol)
        msg = JSON['LITERALS'][MESSAGE]
        require(kind == 2 and obj.data[sec][pos:pos+len(msg)] == msg ==
                im.read(MESSAGE, len(msg)), 'unreachable message')
        result.update(literal=msg.hex())
    else:
        require(dest == LOC and kind == 2, 'unknown binding')
        source, line, col = JSON['locate'](u, fn, field)
        target, tl, tc = im.location(LOC, rel)
        require(source == 'serde_json-1.0.154/src/ser.rs' and target.endswith('/serde_json/src/ser.rs')
                and (line, col) == (tl, tc) == (510, 42), 'RawValue arm')
        result.update(source=source, target_suffix='serde_json/src/ser.rs', line=line, column=col)
    return result


def validate(im, rel, u, fn, info, children):
    pc = info['start']
    require(info['comparison']['relocation_qualified'], 'frame instruction mismatch')
    body = bytes.fromhex(info['target'])
    mask, refs = set(), []
    for field, dest in zip(fn[0].rela(fn[2]), EXPECTED[pc], strict=True):
        refs.append(bind(im, rel, u, pc, fn, body, field, dest, children))
        off = field[0]
        mask.update(range(off, off+4))
        mutation = bytearray(body)
        mutation[off] ^= 1
        require(compare(fn[3], mutation, info['relocations'])['relocation_qualified'], 'field mask')
        try:
            bind(im, rel, u, pc, fn, mutation, field, dest, children)
        except ValueError:
            continue
        raise ValueError('redirect accepted')
    for index in set(range(len(body))) - mask:
        mutation = bytearray(body)
        mutation[index] ^= 1
        require(not compare(fn[3], mutation, info['relocations'])['relocation_qualified'],
                'unmasked mutation accepted')
    info.update(bindings=refs, controls=dict(unmasked=len(body)-len(mask), redirects=len(refs)))


def tables(im, funcs):
    secs = sections(im.blob)
    found = []
    for fde in eh_frame_records(im.blob, secs)[1]:
        pc = fde['start']
        if pc not in funcs:
            continue
        fn = funcs[pc]
        sec = '.gcc_except_table.'+fn[1]
        size = 52 if pc == FRAME[TOTAL] else 40
        data = fn[0].data[sec]
        require(not list(fn[0].rela(sec)) and data == im.read(fde['lsda'], size), 'exception table')
        rows = [[entry['start']-pc, entry['end']-pc,
                 entry['landing'] and entry['landing']-pc, entry['action']]
                for entry in parse_lsda(im.blob, secs, fde)]
        write, reserve, landing = (701, 966, 1036) if pc == FRAME[TOTAL] else (363, 471, 507)
        for site in (write, reserve):
            require(any(a <= site < b and dst == landing and act == 0 for a, b, dst, act in rows),
                    'newline and write must share cleanup')
        found.append(dict(start=pc, address=fde['lsda'], rows=rows, bytes=data.hex()))
    require(len(found) == 3, 'missing unwind tables')
    return found


def linked_frames(cargo):
    tasks = runpy.run_path(str(HERE.parent/'RE-012-node115-report-timers/proof.py'))
    u = Units(cargo, 'json-reports')
    u.group = {obj for entries in u.all.values() for obj, *_ in entries}
    vt = tasks['vtables'](u)
    frames = {}
    for name, offset, w in [('TRAFFIC', 241, TRAFFIC), ('LZ4', 254, PEERS), ('LZ4', 297, TOTAL)]:
        poll = vt[tasks[name]][1]
        writer = u.child(poll, offset, '4logs5write')
        shifts = tuple(writer[3].count(b'\x48\xc1\xe6'+bytes([s])) for s in (4, 5))
        require(shifts == {TRAFFIC: (2, 0), PEERS: (0, 2), TOTAL: (0, 0)}[w], 'writer stride')
        frame = u.child(writer, 361 if w == TOTAL else 377, '11write_frame')
        calls = [stable(s[0]) for _, _, _, s in frame[0].rela(frame[2])]
        for edge in ('11collect_str', '5Liner6writer', '9FlushGate4tick', '5Liner5flush'):
            require(sum(s.endswith(edge) for s in calls) == 1, 'inlined record writer')
        frames[FRAME[w]] = frame
    return u, frames


def run(root, suffix):
    im = image()
    rel = im.relative()
    def build(kind):
        return root/(kind+'-'+suffix)

    # Recheck all three callers with their full bucket, rotation and drop paths.
    outer, _ = vectors.run(build('writers'))
    u = Probe(build('exact'))
    funcs = typed(u)
    report = dict(target_sha256=SHA256, archives=JSON['archives'](), records=[], supporting=[],
                  unmatched=[], variants=[], caller_build=[], linked=[],
                  caller_checks=outer['calls'], exception_tables=tables(im, funcs))
    raw = bytearray()
    children = {}

    def save(group, pc, fn, units=u):
        item = row(im, units, pc, fn, len(raw))
        report[group].append(item)
        raw.extend(fn[3])
        return item

    for w, site in zip(WRITERS, (0x476fa96, 0x476f616, 0x476f875), strict=True):
        pc = FRAME[w]
        native = im.read(site, 5)
        require(im.fde(site) == im.exact_fde(w) and native[0] == 0xe8 and
                displacement(site, native, 1) == pc, 'native frame call')
        caller, = [x for x in outer['records']+outer['supporting'] if x['start'] == w]
        require(caller['comparison']['relocation_qualified'] and
                any(b['destination'] == pc and w+b['offset'] == site+1 for b in caller['bindings']),
                'writer operand')
        report['caller_checks'].append(dict(site=site, instruction=native.hex(), source=w, destination=pc,
                                             writer_sha256=caller['source_body_sha256']))
        validate(im, rel, u, funcs[pc], save('records', pc, funcs[pc]), children)

    require(children[GROW] == children[APPEND] and children[FLOATS] != children[BLOCKS],
            'reserve and row specialization')
    for pc, child in children.items():
        if pc in (FLOATS, BLOCKS):
            calls = [stable(s[0]) for _, _, _, s in child[0].rela(child[2])]
            count = sum(x.endswith('17serialize_element') for x in calls)
            require(count == (2 if pc == FLOATS else 6), 'traffic and peer row arity')
        matched = pc in (GROW, APPEND, WRITE, INTEGER)
        info = save('supporting' if matched else 'unmatched', pc, child)
        require(bool((info['comparison'] or {}).get('relocation_qualified')) == matched,
                'changed child comparison')

    for name in ('cr', 'str'):
        control = Probe(build(name))
        for pc, fn in typed(control).items():
            info = save('variants', pc, fn, control)
            info.update(variant=name)
            if name == 'cr':
                at = 0x2a9 if pc == FRAME[TOTAL] else 0x159
                require(info['comparison']['non_relocation_difference_offsets'] == [at] and
                        fn[3][at] == 13 and im.read(pc+at, 1) == b'\n', 'CR control')
            else:
                require(info['comparison'] is None, 'string slice control')

    # Preserve whole functions from the two additional build contexts.
    callers = Probe(build('writers'))
    for w, writer in callers.writers().items():
        frame = callers.child(writer, 358 if w == TOTAL else 375, '11write_frame')
        save('caller_build', FRAME[w], frame, callers)
    linked, cargo = linked_frames(build('locked'))
    for pc, fn in cargo.items():
        save('linked', pc, fn, linked)
    report.update(summary=summarize([i['comparison'] for i in report['records']]))
    return report, raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('pass_name')
    parser.add_argument('--write', action='store_true')
    opts = parser.parse_args()
    results, raw = run(opts.root, opts.pass_name)
    for file, body in [('records.json', json.dumps(results, indent=2)+'\n'), ('rebuilt.hex', raw.hex()+'\n')]:
        if opts.write:
            (HERE/file).write_text(body)
        else:
            require((HERE/file).read_text() == body, file+' changed')
    print(SHA256, results['summary'])
    for group in ('records', 'supporting', 'unmatched', 'variants', 'caller_build', 'linked'):
        for item in results[group]:
            comp = item['comparison']
            print(group, item.get('variant', ''), hex(item['start']), item['end']-item['start'],
                  item['source_size'], (comp['raw_equal_bytes'], comp['non_relocation_bytes'],
                  comp['non_relocation_difference_offsets']) if comp else 'extent mismatch',
                  item.get('controls', ''))
    for table in results['exception_tables']:
        print('LSDA', hex(table['start']), len(table['rows']), len(bytes.fromhex(table['bytes'])))
