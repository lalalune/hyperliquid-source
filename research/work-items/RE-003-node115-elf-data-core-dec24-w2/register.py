#!/usr/bin/env python3
"""records.tsv, fde.bin, summary.json and the data-window shard, from the results of frames.py.

  register.py --add             keep the committed records and add those of all results in WORK/frames
  register.py --refresh-owners  take the owners again; drop records whose bytes another shard covers by now

Published records keep their order, so their fde.bin offsets do not move; new ones follow by address.
"""
from collections import Counter
import json
import sys

import frames
from frames import HERE, ROOT, SHARD, Node, blanked, filled, unwind
from match import INDEX
from rebuild import sha

PACKET = 'research/work-items/' + HERE.name
HEADER = 'address\tbytes\tfunction\tcie\ttable\tharness\tcomponent\tdependency'
PINNED = ('records.tsv', 'fde.bin')


def records():
    """Committed records: (address, bytes, function, CIE address, table address, harness, (component, dependency))."""
    if not (HERE / 'records.tsv').exists():
        return []
    blob, at, out = (HERE / 'fde.bin').read_bytes(), 0, []
    for line in (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        address, size, function, cie, table, harness, component, dependency = line.split('\t')
        out.append((int(address, 16), blob[at:at + int(size)], int(function, 16), int(cie, 16),
                    None if table == '-' else int(table, 16), int(harness), (component, None if dependency == '-' else dependency)))
        at += int(size)
    unwind.require(at == len(blob), 'fde.bin length')
    return out


def check_record(node, row):
    """One record against the node: owner window, place, the three link fields computed again, and all bytes."""
    address, blob, function, cie, table, _, _ = row
    what = f'FDE {address:#x}'
    fde = node.fdes.get(function)
    unwind.require(fde and function in node.windows and node.windows[function][0] == fde['end'], f'{what}: .text window')
    unwind.require(fde['fde'] == address and fde['lsda'] == table, f'{what}: not the FDE of {function:#x}')
    unwind.require(cie in node.cies, f'{what}: no CIE at {cie:#x}')
    unwind.require(blob == filled(blanked(blob, table), address, function, cie, table), f'{what}: link fields')
    unwind.require(int.from_bytes(blob[:4], 'little') == len(blob) - 4, f'{what}: length')
    unwind.require(int.from_bytes(blob[12:16], 'little') == fde['end'] - function, f'{what}: range')
    unwind.require(blob == node.record(function), f'{what}: bytes differ from the node')


def outputs(rows):
    """Texts of the generated files and the window entries; adjacent records of one owner form one window."""
    blob, groups, at = b''.join(r[1] for r in rows), [], 0
    for address, b, function, _, _, _, owner in rows:
        last = groups[-1] if groups else None
        if last and last['end'] == address and last['owner'] == owner:
            last['end'] += len(b)
            last['count'] += 1
        else:
            groups.append(dict(address=address, end=address + len(b), owner=owner, function=function, at=at, count=1))
        at += len(b)
    entries = []
    for g in groups:
        size, (component, dependency) = g['end'] - g['address'], g['owner']
        digest = sha(blob[g['at']:g['at'] + size])
        entries.append(dict(
            id=f'elf-data-core-dec24-w2-fde-{g["address"]:x}', target='node115', component=component,
            **({'dependency': dependency} if dependency else {}), section='.eh_frame', address=g['address'], size=size,
            target_body_sha256=digest, source_kind='Rebuilt unwind records, link fields computed',
            label=f'{g["count"]} FDEs from function {g["function"]:#x}', boundary_basis='Adjacent rebuilt records of one owner',
            evidence=f'{PACKET}/records.tsv', relocations=None,
            source=dict(path=f'{PACKET}/fde.bin', encoding='binary', offset=g['at'], length=size, body_sha256=digest)))
    lines = [HEADER] + ['\t'.join((f'{a:x}', str(len(b)), f'{f:x}', f'{c:x}', '-' if t is None else f'{t:x}', str(h), o[0], o[1] or '-'))
                        for a, b, f, c, t, h, o in rows]
    owner, harness = Counter(), Counter()
    for _, b, _, _, _, h, o in rows:
        owner[f'{o[0]}/{o[1] or "-"}'] += len(b)
        harness[h] += len(b)
    fields = sum(8 if r[4] is None else 12 for r in rows)
    summary = dict(target_sha256=unwind.SHA256, records=len(rows), windows=len(entries), bytes=len(blob),
                   computed_link_field_bytes=fields, compiled_bytes=len(blob) - fields,
                   records_with_exception_table=sum(r[4] is not None for r in rows),
                   bytes_by_owner=dict(owner.most_common()), bytes_by_harness=dict(sorted(harness.items())))
    return {'records.tsv': '\n'.join(lines) + '\n', 'fde.bin': blob, 'summary.json': json.dumps(summary, indent=1) + '\n'}, entries


def shard_text(entries):
    return '{"schema_version":1,"windows":[],"data_windows":[\n' + \
        ',\n'.join(json.dumps(e, separators=(',', ':')) for e in entries) + '\n]}\n'


def encoded(value):
    return value if isinstance(value, bytes) else value.encode()


def write(rows):
    files, entries = outputs(rows)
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


def results():
    """(harness, results) of frames.py by harness."""
    for path in sorted(frames.RESULTS.glob('*.json'), key=lambda p: int(p.stem)):
        yield int(path.stem), json.loads(path.read_text(encoding="utf-8"))


def main(mode):
    node = Node()
    rows = [(*r[:6], node.windows[r[2]][1:]) for r in records() if r[2] in node.windows and node.open(r[2])]
    if mode == '--add':
        have, fresh = {r[2] for r in rows}, []
        for index, doc in results():
            for start, blob, cie in doc['found']:
                if start in have or start not in node.windows or not node.open(start):
                    continue
                have.add(start)
                at, table = node.fdes[start]['fde'], node.fdes[start]['lsda']
                row = at, filled(bytes.fromhex(blob), at, start, cie, table), start, cie, table, index, node.windows[start][1:]
                check_record(node, row)
                fresh.append(row)
        rows += sorted(fresh)
    write(rows)


if __name__ == '__main__':
    unwind.require(sys.argv[1:] in (['--add'], ['--refresh-owners']), __doc__)
    main(sys.argv[1])
