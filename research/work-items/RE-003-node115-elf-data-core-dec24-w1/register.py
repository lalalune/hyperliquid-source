#!/usr/bin/env python3
"""records.tsv, data.bin, links.json, summary.json and the data-window shard, from the results of rebuild.py.

  register.py --all             take the results of every harness, work/elf-data-core-dec24-w1/INDEX.json
  register.py --add             keep the committed records and add those of the harnesses that builds.tsv does not
                                list yet
  register.py --refresh-owners  no builds: take the owners again from the registered .text windows, and drop records
                                whose bytes another shard covers by now

Records that are already published keep their order, so their data.bin offsets do not move; new ones follow by address.
"""
import bisect
from collections import Counter
import json
import sys

import rebuild
from match import HERE, INDEX, ROOT, SHARD, Node, place, unwind
from rebuild import sha

PACKET = 'research/work-items/' + HERE.name
HEADER = 'kind\taddress\tbytes\tfunction\tfield\tharness\tcomponent\tdependency\tdetail'
PINNED = ('records.tsv', 'data.bin', 'links.json')
WORDS = {'lsda': 'exception table', 'jump': 'jump table', 'literal': 'merged literal', 'section': 'data section'}
KIND = {'lsda': 'Offline harness object: exception table as compiled',
        'jump': 'Offline harness object: jump table, compiled case offsets placed at the #115 table and function addresses',
        'literal': 'Offline harness object: mergeable .rodata entry as compiled',
        'section': 'Offline harness object: data section as compiled; pointer words are recorded R_X86_64_RELATIVE slots'}
BASIS = {'lsda': 'Complete exception table named by the FDE of a registered function',
         'jump': 'Complete .rodata input section of the compiled function that addresses it',
         'literal': 'Complete entry of a mergeable input section',
         'section': 'Complete input section, reached from a registered function'}


def frozen(value):
    """JSON lists as tuples."""
    return tuple(map(frozen, value)) if isinstance(value, list) else value


def detail_text(kind, extra):
    if kind == 'jump':
        return ';'.join(f'{start:x}:' + ','.join(f'{c:x}' for c in cases) for start, cases in extra)
    return ','.join(f'{at:x}:{to:x}' for at, to in extra) or '-'


def detail_value(kind, text):
    if text == '-':
        return ()
    if kind == 'jump':
        parts = [part.split(':') for part in text.split(';')]
        return tuple((int(start, 16), tuple(int(c, 16) for c in cases.split(','))) for start, cases in parts)
    return tuple(tuple(int(v, 16) for v in pair.split(':')) for pair in text.split(','))


def records():
    """Committed records: (address, kind, bytes, function, field, harness, (component, dependency), detail)."""
    blob, at, out = (HERE / 'data.bin').read_bytes(), 0, []
    for line in (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        kind, address, size, function, field, harness, component, dependency, detail = line.split('\t')
        size = int(size)
        out.append((int(address, 16), kind, blob[at:at + size], int(function, 16), None if field == '-' else int(field),
                    int(harness), (component, None if dependency == '-' else dependency), detail_value(kind, detail)))
        at += size
    unwind.require(at == len(blob), 'data.bin length')
    return out


def check_record(node, row):
    """One record against the node: function, reference, extent, link fields and bytes."""
    address, kind, blob, function, field, _, _, detail = row
    what = f'{kind} {address:#x}'
    unwind.require(function in node.windows and node.windows[function][0] == node.fdes[function]['end'],
                   f'{what}: .text window of {function:#x}')
    size = node.fdes[function]['end'] - function
    unwind.require(len(blob) and node.read(address, len(blob))[1] == blob, f'{what}: bytes differ from the node')
    if kind == 'lsda':
        unwind.require(node.fdes[function]['lsda'] == address, f'{what}: not the table of {function:#x}')
        parsed = unwind.parse_lsda(blob, 0, len(blob), lambda at, raw: raw or None)
        unwind.require(len(parsed['raw']) == len(blob) and not any(parsed['types']), f'{what}: extent or type entry')
        unwind.require(all(a + n <= size and pad < size for a, n, pad, _ in parsed['sites']), f'{what}: call sites')
        return
    unwind.require(0 <= field <= size - 4, f'{what}: reference field')
    if kind == 'jump':
        code, to = node.code(function), node.reference(function, field)
        unwind.require(code[field - 3] in (0x48, 0x4c) and code[field - 2] == 0x8d and code[field - 1] & 0xc7 == 5
                       and address <= to < address + len(blob), f'{what}: the lea of {function:#x} does not reach it')
        unwind.require([s for s, _ in detail] == node.table_starts(function, address, len(blob)), f'{what}: table starts')
        unwind.require(all(c < size for _, cases in detail for c in cases) and place(address, function, detail) == blob,
                       f'{what}: case offsets')
    elif kind == 'section':
        slots = {at: node.slots[address + at] for at in range(len(blob)) if address + at in node.slots}
        unwind.require(slots == {at: (8, to) for at, to in detail}, f'{what}: pointer slots')
        unwind.require(all(blob[at:at + 8] == bytes(8) for at, _ in detail), f'{what}: filled pointer slot')
    else:
        unwind.require(kind == 'literal' and not any(address + at in node.slots for at in range(len(blob))), f'{what}: slot')


def windows(rows):
    """One window per record; directly adjacent exception tables of one owner form one window."""
    out, at = [], 0
    for address, kind, blob, function, _, _, owner, detail in rows:
        last = out[-1] if out else None
        if last and kind == last['kind'] == 'lsda' and last['end'] == address and last['owner'] == owner:
            last['end'] += len(blob)
            last['count'] += 1
        else:
            out.append(dict(kind=kind, address=address, end=address + len(blob), owner=owner, function=function, at=at,
                            count=1, detail=detail))
        at += len(blob)
    return out


def dump(value):
    return json.dumps(value, separators=(',', ':'))


def outputs(node, rows):
    """Texts of the generated files and the window entries."""
    blob, entries, links = b''.join(r[2] for r in rows), [], []
    for w in windows(rows):
        size, (component, dependency) = w['end'] - w['address'], w['owner']
        section, target = node.read(w['address'], size)
        link = None
        if w['kind'] == 'section' and w['detail']:
            link = dict(path=f'{PACKET}/links.json', pointer=['data', len(links), 'relocations'])
            links.append(dict(address=w['address'], relocations=[dict(offset=at, width=8, kind=8, addend=to)
                                                                 for at, to in w['detail']]))
        entries.append(dict(
            id=f'elf-data-core-dec24-w1-{w["kind"]}-{w["address"]:x}', target='node115', component=component,
            **({'dependency': dependency} if dependency else {}), section=section, address=w['address'], size=size,
            target_body_sha256=sha(target), source_kind=KIND[w['kind']],
            label=f'{WORDS[w["kind"]]} of {w["function"]:#x}' + (f' and {w["count"] - 1} more' if w['count'] > 1 else ''),
            boundary_basis=BASIS[w['kind']], evidence=f'{PACKET}/records.tsv', relocations=link,
            source=dict(path=f'{PACKET}/data.bin', encoding='binary', offset=w['at'], length=size,
                        body_sha256=sha(blob[w['at']:w['at'] + size]))))
    lines = [HEADER] + ['\t'.join((k, f'{a:x}', str(len(b)), f'{f:x}', '-' if p is None else str(p), str(h), o[0], o[1] or '-',
                                   detail_text(k, d))) for a, k, b, f, p, h, o, d in rows]
    count, size, owner = Counter(), Counter(), Counter()
    for _, kind, b, _, _, _, o, _ in rows:
        count[kind] += 1
        size[kind] += len(b)
        owner[f'{o[0]}/{o[1] or "-"}'] += len(b)
    slots = sum(8 * len(r[7]) for r in rows if r[1] == 'section')
    summary = dict(target_sha256=unwind.SHA256, records=len(rows), windows=len(entries), bytes=len(blob),
                   records_by_kind=dict(count), bytes_by_kind=dict(size), pointer_slot_bytes=slots,
                   bytes_by_owner=dict(owner.most_common()))
    return {'records.tsv': '\n'.join(lines) + '\n', 'data.bin': blob,
            'links.json': '{"data":[\n' + ',\n'.join(map(dump, links)) + '\n]}\n',
            'summary.json': json.dumps(summary, indent=1) + '\n'}, entries


def shard_text(entries):
    return '{"schema_version":1,"windows":[],"data_windows":[\n' + ',\n'.join(map(dump, entries)) + '\n]}\n'


def encoded(value):
    return value if isinstance(value, bytes) else value.encode()


def write(node, rows):
    files, entries = outputs(node, rows)
    for name, value in files.items():
        (HERE / name).write_bytes(encoded(value))
    (ROOT / SHARD).write_text(shard_text(entries), encoding="utf-8")
    index = json.loads((ROOT / INDEX).read_text(encoding="utf-8"))
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in PINNED:
        index['evidence_sha256'][f'{PACKET}/{name}'] = sha(encoded(files[name]))
    (ROOT / INDEX).write_text(json.dumps(index, indent=2) + '\n', encoding="utf-8")
    print(files['summary.json'])


def published():
    """Position of each range in the present records.tsv."""
    lines = (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]
    return {(int(line.split('\t')[1], 16), int(line.split('\t')[2])): n for n, line in enumerate(lines)}


def current(node):
    """Committed records with the present owners, without those whose bytes another shard covers by now."""
    return [(*r[:6], node.windows[r[3]][1:], r[7]) for r in records()
            if r[3] in node.windows and node.free(r[0], r[0] + len(r[2]))]


def add(node, rows, lines):
    """The given records plus the results of the harnesses that the builds.tsv lines lack.

    Records stay disjoint. The given ones win, then the longer range, then the first harness.
    """
    used = sorted((r[0], r[0] + len(r[2])) for r in rows)
    begins, fresh = [u[0] for u in used], []
    for index, (crate, units) in enumerate(rebuild.harnesses()):
        if index < len(lines) - 1:
            unwind.require(lines[index + 1].split('\t')[1:3] == [crate, units], 'harnesses.tsv and builds.tsv differ')
            continue
        doc = json.loads((rebuild.WORK / f'{index}.json').read_text(encoding="utf-8"))
        unwind.require([doc['crate'], doc['units']] == [crate, units], 'stale build record')
        lines.append(f'{index}\t{crate}\t{units}\t{doc["objects"]}\t{doc["objects_sha256"]}\t{doc["bound"]}'
                     f'\t{doc["call_fields"]}\t{len(doc["found"])}')
        for address, kind, blob, function, field, extra in doc['found']:
            blob = bytes.fromhex(blob)
            if node.windows.get(function, ())[1:] == ('storage', None):
                continue  # data of first-party storage functions has its own packets
            i = bisect.bisect_right(begins, address + len(blob) - 1) - 1
            if (i < 0 or used[i][1] <= address) and function in node.windows and node.free(address, address + len(blob)):
                fresh.append((address, kind, blob, function, field, index, node.windows[function][1:], frozen(extra)))
    end = 0
    for row in sorted(fresh, key=lambda r: (r[0], -len(r[2]), r[5])):
        if end <= row[0]:
            check_record(node, row)
            rows.append(row)
            end = row[0] + len(row[2])
    (HERE / 'builds.tsv').write_text('\n'.join(lines) + '\n', encoding="utf-8")
    order = published()
    return sorted(rows, key=lambda r: (order.get((r[0], len(r[2])), len(order)), r[0]))


if __name__ == '__main__':
    unwind.require(sys.argv[1:] in (['--all'], ['--add'], ['--refresh-owners']), __doc__)
    NODE, BUILDS = Node(), (HERE / 'builds.tsv').read_text(encoding="utf-8").splitlines()
    if sys.argv[1] == '--all':
        write(NODE, add(NODE, [], BUILDS[:1]))
    else:
        write(NODE, add(NODE, current(NODE), BUILDS) if sys.argv[1] == '--add' else current(NODE))
