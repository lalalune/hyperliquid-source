"""RE-012. Check the TCP vector writers and all three cleanup tables against #115."""
import argparse
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
LINES = HERE.parent/'RE-012-node115-report-lines'
sys.path.insert(0, str(LINES))
import proof as lines
from proof import (SHA256, Probe, TRAFFIC, PEERS, TOTAL, WRITERS, FRAME, OPEN, RELEASE, ROTATE,
                   FLAG, WRITER, FLUSH, ERROR, DEALLOC, RESUME, Units, image, require, row, sha,
                   displacement, sections, eh_frame_records, parse_lsda)


def tables(im, writers, prior):
    secs = sections(im.blob)
    expected = {record['start']: record for record in prior['exception_tables']}
    found = []
    for fde in eh_frame_records(im.blob, secs)[1]:
        pc = fde['start']
        if pc not in writers:
            continue
        fn = writers[pc]
        sec = '.gcc_except_table.'+fn[1]
        data = fn[0].data[sec]
        length = 24 if pc == TOTAL else 36
        require(not list(fn[0].rela(sec)) and len(data) == length, 'unmasked table')
        old = expected[pc]
        require(fde['lsda'] == old['lsda'] and
                data == bytes.fromhex(old['target']) == im.read(fde['lsda'], length), 'LSDA bytes')
        entries = parse_lsda(im.blob, secs, fde)
        rows = [[e['start']-pc, e['end']-pc, e['landing'] and e['landing']-pc, e['action']]
                for e in entries]
        require(rows == old['rows'], 'protected regions')
        if pc != TOTAL:
            require(not old['equal'] and rows == [
                [26, 32, 566, 0], [80, 258, 583, 0], [258, 266, 512, 0],
                [366, 464, 583, 0], [464, 621, None, 0]], 'move and replacement cleanups')
        found.append(dict(start=pc, address=fde['lsda'], rows=rows, bytes=data.hex()))
    require(len(found) == 3, 'three tables')
    return found


def callers(im):
    calls = []
    for site, owner, dest in [(0x4781d12, 0x4781880, TRAFFIC),
                              (0x4785346, 0x4784e90, PEERS), (0x47853bd, 0x4784e90, TOTAL)]:
        op = im.read(site, 5)
        require(im.fde(site) == im.exact_fde(owner) and op[0] == 0xe8 and
                displacement(site, op, 1) == dest, 'reporter edge')
        calls.append(dict(site=site, instruction=op.hex(), destination=im.exact_fde(dest)))
    return calls


def linked(cargo):
    tasks = runpy.run_path(str(HERE.parent/'RE-012-node115-report-timers/proof.py'))
    u = Units(cargo, 'json-reports')
    u.group = {obj for entries in u.all.values() for obj, *_ in entries}
    vtables = tasks['vtables'](u)
    for name, off, pc in [('TRAFFIC', 241, TRAFFIC), ('LZ4', 254, PEERS), ('LZ4', 297, TOTAL)]:
        poll = vtables[tasks[name]][1]
        writer = u.child(poll, off, '4logs5write')
        (frame_off,) = [o for o, _, _, sym in writer[0].rela(writer[2]) if '11write_frame' in sym[0]]
        frame = u.child(writer, frame_off, '11write_frame')
        shifts = tuple(writer[3].count(b'\x48\xc1\xe6'+bytes([s])) for s in (4, 5))
        require(shifts == {TRAFFIC: (2, 0), PEERS: (0, 2), TOTAL: (0, 0)}[pc], 'payload')
        print('linked', hex(pc), 'poll', off, 'writer', len(writer[3]), sha(writer[3]),
              'frame', frame_off, len(frame[3]), sha(frame[3]))


def run(directory):
    im, u = image(), Probe(directory)
    rel = im.relative()
    previous = json.loads((LINES/'records.json').read_text(encoding="utf-8"))
    require(previous['target_sha256'] == SHA256, 'prior target')
    known = {r['start']: r for r in previous['records'] + previous['supporting']}
    writers = u.writers()
    expected = {TRAFFIC: 4, PEERS: 5}
    for pc, shift in expected.items():
        lines.DIRECT[FRAME[pc]] = '11write_frame'
        lines.REFS[pc] = [0x64e0990, 0x64e0f80, DEALLOC, 0x64e0020, RELEASE,
                          FRAME[pc], FLAG, WRITER, FLUSH, ERROR, DEALLOC, DEALLOC, RESUME]
        require(im.read(pc+399, 10) == bytes.fromhex('4180beaa000000007437'), 'flush byte')
        for off in (479, 601):
            require(im.read(pc+off, 4) == b'\x48\xc1\xe6'+bytes([shift]), 'row stride')
    result = dict(target_sha256=SHA256, calls=callers(im), exception_tables=tables(im, writers, previous),
                  records=[], supporting=[], other=[])
    raw = bytearray()

    def save(pc, fn, group):
        info = row(im, u, pc, fn, len(raw))
        raw.extend(fn[3])
        if pc in WRITERS:
            lines.qualified(im, rel, u, pc, fn, info)
        if group == 'supporting':
            require(info['comparison']['relocation_qualified'] and
                    info['source_body_sha256'] == known[pc]['source_body_sha256'], 'prior match')
        result[group].append(info)

    for pc in WRITERS:
        save(pc, writers[pc], 'supporting' if pc == TOTAL else 'records')
    children = {}
    for pc, fn in writers.items():
        offsets = (38, 114, 231, 239, 358, 415, 423, 440) if pc == TOTAL else (
            28, 98, 254, 262, 375, 432, 440, 460)
        for target, off, fragment in zip(
            (0x1629690, ROTATE, OPEN, RELEASE, FRAME[pc], WRITER, FLUSH, ERROR), offsets,
            ('Utc3now', 'select_bucket', '4open', 'RecordWriter', '11write_frame',
             '6writer', 'flush_buf', 'Error'), strict=True
        ):
            child = u.child(fn, off, fragment)
            require(children.setdefault(target, child) == child, 'shared callee')
    for pc, fn in children.items():
        save(pc, fn, 'supporting' if pc in known else 'other')
    return result, raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('probe', type=Path)
    parser.add_argument('cargo', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.probe)
    linked(args.cargo)
    for name, content in [('records.json', json.dumps(report, indent=2)+'\n'),
                          ('rebuilt.hex', raw.hex()+'\n')]:
        if args.write:
            (HERE/name).write_text(content, encoding="utf-8")
        else:
            require((HERE/name).read_text(encoding="utf-8") == content, name+' changed')
    print(SHA256)
    for group in ('records', 'supporting', 'other'):
        for item in report[group]:
            c = item['comparison']
            print(group, hex(item['start']), item['end']-item['start'], item['source_size'],
                  (c['raw_equal_bytes'], c['non_relocation_bytes'],
                   len(c['non_relocation_difference_offsets'])) if c else 'extent mismatch',
                  item.get('controls', ''))
    for t in report['exception_tables']:
        print('LSDA', hex(t['start']), len(t['rows']), len(bytes.fromhex(t['bytes'])))
