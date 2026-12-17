"""RE-012. Node #115 TCP line ownership, bucket selection, flush and replacement."""
import argparse
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent/'RE-012-node115-report-timestamps'
sys.path.insert(0, str(HERE.parent/'RE-012-node115-registry-keys'))
from replay import SHA256, Object, Units, compare, displacement, image, require, row, sha, stable
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from elf_index import sections as elf_sections

TRAFFIC, PEERS, TOTAL = 0x476f920, 0x476f4a0, 0x476f710
RELEASE, OPTIONAL = 0x4770570, 0x4770030
WRITERS = (TRAFFIC, PEERS, TOTAL)
FRAME = {TRAFFIC: 0x47742b0, PEERS: 0x4774080, TOTAL: 0x4774800}
ROTATE, OPEN, WRITER, FLUSH, ERROR = 0x1546570, 0x14c3b30, 0x14c3950, 0x1533e80, 0x14c4d00
BUFFER, RESUME, CLOSE, DEALLOC, PANIC = 0x4779700, 0x63f0a50, 0x64dfe78, 0x64df4a0, 0x64df4c0
GOT = {0x64e0990: ('Utc3now', 0x1629690), 0x64e0f80: ('13select_bucket', ROTATE),
       DEALLOC: ('_rjem_sdallocx', 0x635de30), 0x64e0020: ('RecordWriter4open', OPEN),
       PANIC: ('panic_in_cleanup', 0x1680cab)}
DIRECT = {RELEASE: 'stream..record_writer..RecordWriter$GT$', FRAME[TOTAL]: '11write_frame',
          WRITER: '5Liner6writer', FLUSH: '9flush_buf', ERROR: 'std..io..error..Error$GT$',
          BUFFER: 'ops..drop..Drop$GT$4drop', OPTIONAL: 'BufWriter$LT$std..fs..File$GT$$GT$'}
FLAG = 0x64e0f88
REFS = {
    TOTAL: [0x64e0990, 0x64e0f80, DEALLOC, 0x64e0020, RELEASE, FRAME[TOTAL], FLAG,
            WRITER, FLUSH, ERROR, RESUME],
    RELEASE: [WRITER, FLUSH, ERROR, BUFFER, DEALLOC, CLOSE, DEALLOC, DEALLOC, CLOSE,
              OPTIONAL, DEALLOC, RESUME, PANIC],
    OPTIONAL: [BUFFER, DEALLOC, CLOSE, DEALLOC, CLOSE, RESUME],
}


class Probe(Units):
    def __init__(self, directory):
        self.binary = 'line'
        self.all, self.flags = {}, []
        for path in sorted(directory.glob('line.*.o')):
            obj = Object(path)
            for name, sec, pos, size, kind in obj.symbols:
                if sec and name:
                    self.all.setdefault(name, []).append((obj, sec, pos, size, kind))
                    if 'EXTRA_FLUSH' in name and kind == 1:
                        hdr, = (h for h in elf_sections(path.read_bytes()) if h['name'] == sec)
                        require((hdr['type'], hdr['size'], hdr['flags'] & 3, pos, size) ==
                                (8, 1, 3, 0, 1), 'one writable zero-initialized flag')
                        self.flags.append((obj, sec, pos))

    def writers(self):
        items = {}
        for n, defs in self.all.items():
            if n.startswith('.') or '4logs5write17h' not in n:
                continue
            fn = self.func(None, (n, '', 0, 0, 2))
            shifts = [fn[3].count(b'\x48\xc1\xe6'+bytes([s])) for s in [4, 5]]
            pc = {(0, 0): TOTAL, (2, 0): TRAFFIC, (0, 2): PEERS}[tuple(shifts)]
            require(pc not in items, 'unique payload specialization')
            items[pc] = fn
        require(set(items) == set(WRITERS), 'missing writer')
        return items


def bind(im, rel, u, pc, fn, body, field, dest):
    off, k, a, sym = field
    name = stable(sym[0])
    require(a == -4 and displacement(pc, body, off) == dest, 'wrong operand')
    out = dict(offset=off, symbol=name, destination=dest)
    if dest in DIRECT:
        require(k == 4 and DIRECT[dest] in name, 'direct callee')
        out['target'] = im.exact_fde(dest)
        child = u.func(fn[0], sym)
        out.update(child_size=len(child[3]), child_sha256=sha(child[3]))
    elif dest in GOT:
        label, target = GOT[dest]
        require(k == 9 and label in name and rel[dest] == target, 'GOT target')
        out['target'] = im.exact_fde(target)
    elif dest == FLAG:
        start = im.named['.bss']['address']
        require(k == 9 and '11EXTRA_FLUSH' in name and rel[dest] == 0x64ffe50
                and start <= rel[dest] < start+im.named['.bss']['size']
                and u.flags == [u.data(fn[0], sym)], 'global flag')
        out['storage'] = rel[dest]
    elif dest == CLOSE:
        require(k == 9 and im.imports[dest] == name == 'close', 'close import')
    else:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(dest == RESUME and k == 4 and stub[:2] == b'\xff\x25' and
                im.imports[slot] == name == '_Unwind_Resume', 'unwind import')
        out['import_slot'] = slot
    return out


def qualified(im, rel, u, pc, fn, record):
    require(record['comparison']['relocation_qualified'], 'non-relocation difference')
    body = bytes.fromhex(record['target'])
    refs, mask = [], set()
    for field, dest in zip(fn[0].rela(fn[2]), REFS[pc], strict=True):
        refs.append(bind(im, rel, u, pc, fn, body, field, dest))
        off = field[0]
        mask.update(range(off, off+4))
        changed = bytearray(body)
        changed[off] ^= 1
        require(compare(fn[3], changed, record['relocations'])['relocation_qualified'], 'mask')
        try:
            bind(im, rel, u, pc, fn, changed, field, dest)
        except ValueError:
            continue
        raise ValueError('redirected reference accepted')
    for i in set(range(len(body))) - mask:
        changed = bytearray(body)
        changed[i] ^= 1
        require(not compare(fn[3], changed, record['relocations'])['relocation_qualified'],
                'instruction control')
    record.update(bindings=refs, controls=dict(unmasked=len(body)-len(mask), redirects=len(refs)))


def exception_tables(im, funcs):
    secs = sections(im.blob)
    result = []
    for fde in eh_frame_records(im.blob, secs)[1]:
        pc = fde['start']
        if pc not in funcs:
            continue
        fn = funcs[pc]
        sec = '.gcc_except_table.'+fn[1]
        raw = fn[0].data[sec]
        require(not list(fn[0].rela(sec)), 'LSDA must have no masked bytes')
        entries = parse_lsda(im.blob, secs, fde)
        size = {TOTAL: 24, RELEASE: 32, OPTIONAL: 12, TRAFFIC: 36, PEERS: 36}[pc]
        target = im.read(fde['lsda'], size)
        normalized = [(e['start']-pc, e['end']-pc, e['landing'] and e['landing']-pc, e['action'])
                      for e in entries]
        if pc in (TRAFFIC, PEERS):
            # Three throw paths share the moved-vector release in the target.
            require(raw != target and normalized == [
                (26, 32, 566, 0), (80, 258, 583, 0), (258, 266, 512, 0),
                (366, 464, 583, 0), (464, 621, None, 0)], 'vector unwind')
        else:
            require(raw == target, f'LSDA {pc:#x}')
        result.append(dict(start=pc, lsda=fde['lsda'], target=target.hex(), source=raw.hex(),
                           rows=normalized, equal=raw == target))
    require(len(result) == len(funcs), 'missing exception table')
    return result


def integration(im, u, writers):
    earlier = runpy.run_path(str(PRIOR/'proof.py'))
    tasks = runpy.run_path(str(earlier['TASKS']/'proof.py'))
    tables = tasks['vtables'](u)
    traffic, peers = (tables[tasks[name]][1] for name in ('TRAFFIC', 'LZ4'))
    paths = {pc: u.child(poll, offset, '4logs5write') for pc, poll, offset in
             zip(WRITERS, (traffic, peers, peers), (241, 254, 297), strict=True)}
    require(len({f[1] for f in paths.values()}) == 3, 'three report bodies')
    result = {}
    for pc, fn in paths.items():
        aggregate = pc == TOTAL
        frame = u.child(fn, 361 if aggregate else 377, '11write_frame')
        bucket = u.child(fn, 116 if aggregate else 100, '13select_bucket')
        require(frame[3] == writers[FRAME[pc]][3], 'integrated frame differs')
        require(bucket[3] == writers[ROTATE][3], 'integrated rotation differs')
        result[pc] = fn
    result.update({0x4781880: traffic, 0x4784e90: peers})
    return result


def run(directory, cargo):
    im, u = image(), Probe(directory)
    rel = im.relative()
    writers = u.writers()
    total = writers[TOTAL]
    release = u.child(total, 239, 'RecordWriter')
    optional = u.child(release, 175, 'Option')
    require(u.child(optional, 23, '4drop') == u.child(release, 61, '4drop'), 'buffer cleanup')
    for a, b in ((415, 13), (423, 21), (440, 41)):
        require(u.child(total, a, '') == u.child(release, b, ''), 'flush path differs')
    funcs = {TOTAL: total, RELEASE: release, OPTIONAL: optional}
    tables = exception_tables(im, {**funcs, **writers})
    earlier = runpy.run_path(str(PRIOR/'proof.py'))
    inherited = json.loads((PRIOR/'records.json').read_text())
    require(inherited['target_sha256'] == SHA256 and
            json.loads(json.dumps(earlier['native'](im))) == inherited['native'], 'caller proof')
    result = dict(target_sha256=SHA256, timestamp_proof=sha((PRIOR/'records.json').read_bytes()),
                  exception_tables=tables, records=[], supporting=[], unmatched=[], integrated=[])
    raw = bytearray()

    def save(pc, fn, group, units=u):
        info = row(im, units, pc, fn, len(raw))
        if group == 'records':
            qualified(im, rel, units, pc, fn, info)
        elif group == 'supporting':
            require(info['comparison']['relocation_qualified'], f'prior body {pc:#x}')
        else:
            require(not (info['comparison'] or {}).get('relocation_qualified'), 'reassess negative')
        raw.extend(fn[3])
        result[group].append(info)

    for pc, fn in funcs.items():
        save(pc, fn, 'records')
    known = {ROTATE: u.child(total, 114, 'select_bucket'), WRITER: u.child(total, 415, '6writer'),
             ERROR: u.child(total, 440, 'Error'), BUFFER: u.child(release, 61, '4drop')}
    for pc, fn in known.items():
        save(pc, fn, 'supporting')
    gaps = {TRAFFIC: writers[TRAFFIC], PEERS: writers[PEERS], OPEN: u.child(total, 231, '4open'),
            FLUSH: u.child(total, 423, 'flush_buf'), 0x1629690: u.child(total, 38, 'Utc3now')}
    for pc in WRITERS:
        fn = writers[pc]
        frame = u.child(fn, 358 if pc == TOTAL else 375, '11write_frame')
        require(u.child(fn, 239 if pc == TOTAL else 262, 'RecordWriter') == release, 'one release')
        require(u.child(fn, 114 if pc == TOTAL else 98, 'select_bucket') == known[ROTATE], 'one bucket')
        gaps[FRAME[pc]] = frame
    for pc, fn in gaps.items():
        save(pc, fn, 'unmatched')
    actual = Units(cargo, 'tcp-reports')
    for pc, fn in integration(im, actual, {**known, **gaps}).items():
        save(pc, fn, 'integrated', actual)
    return result, raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('cargo', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, raw = run(args.directory, args.cargo)
    for name, content in [('records.json', json.dumps(result, indent=2)+'\n'),
                          ('rebuilt.hex', raw.hex()+'\n')]:
        path = HERE/name
        if args.write:
            path.write_text(content)
        require(path.read_text() == content, name)
    for r in result['records']:
        print(hex(r['start']), r['source_size'], r['comparison'], r['controls'])
    for g in ('supporting', 'unmatched', 'integrated'):
        print(g, [(hex(r['start']), r['end']-r['start'], r['source_size']) for r in result[g]])
    print('exception tables', [(hex(f['start']), f['equal']) for f in result['exception_tables']])
