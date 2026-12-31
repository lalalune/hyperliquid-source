#!/usr/bin/env python3
"""RE-012 #3927: jump tables of compared node-runtime functions, from the case offsets that the packets of the functions took from
their compiled objects. The captured binary is read as data and never run.

  tables.py --collect MISC WIRE  read the case offsets from the packets and from two builds, write records.json and placed.bin
  tables.py --verify             recheck both files against the packets and against #115
  tables.py --register           register one data window per table

A cell of a table is the address of its case less the address of the table. The compiler gives the case as an offset into the
function. #115 gives the two addresses: that of the function by its window, that of the table by the operand of the lea.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
REL = str(HERE.relative_to(ROOT))
SHARD = 'research/data-windows/fp-node-runtime-jump-tables.json'
MISC = {0x14aaab0: 'RE-008-alt-state-type-decoders'}
WIRE = {0x5aaa810: 'RE-005-node115-m-serialization-a', 0x5aaac40: 'RE-005-node115-m-serialization-a'}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


templates = load('format_templates', 'RE-012-i3927-format-templates/templates.py')
base, sha = templates.base, templates.base.sha


def packet(name, file='records.json'):
    return json.loads((ITEMS / name / file).read_text())


def recorded():
    """(packet, function, offset of the operand, case offsets) of every table whose cases a packet has recorded."""
    for name in ('RE-012-i3927-node-runtime-dec24-wave39', 'RE-012-i3927-node-runtime-dec24-wave41'):
        for r in packet(name)['records']:
            yield from ((name, r['start'], s['offset'], s['cases']) for s in r['sites'] if 'cases' in s)
    name = 'RE-012-i3912-node-port-accept'
    doc = packet(name)
    yield from ((name, doc['start'], f['offset'], f['table']) for f in doc['fields'] if 'table' in f)
    name = 'RE-012-node115-evm-kvs-page-loop'
    for r in packet(name)['records']:
        yield from ((name, r['start'], f['offset'], f['jump_table']) for f in r['bindings'] if 'jump_table' in f)
    name = 'RE-008-node115-artifact-map-readers'
    for m in packet(name)['models']:
        yield from ((name, int(m['address'], 16), f['offset'], f['table']) for f in m['fields'] if isinstance(f.get('table'), list))
    name = 'RE-012-node115-node-runtime-rejection-poll'
    yield from ((name, 0x5a645e0, f['offset'], f['table']) for f in packet(name, 'compiled.json')['poll']['relocations'] if 'table' in f)


def built(starts, folder):
    """The same from the one compiled function that equals #115 outside its relocation fields."""
    tool = load('jumptables', 'RE-012-node115-node-runtime-jump-tables/jumptables.py')
    node = tool.Image(tool.NODE.read_bytes())
    for start, name in starts.items():
        window, found = tool.registered(start), {}
        size = window['end'] - window['start']
        at = tool.node_offset(node, start)
        for path in sorted(folder.rglob('*.o')):
            if 'no-opt' in path.name:
                continue
            for symbol, (_, _, body, rows) in tool.extract.functions(str(path)).items():
                fields = {a + i for a, _, _, _ in rows for i in range(4)}
                if len(body) == size and all(body[i] == node.data[at + i] for i in range(size) if i not in fields):
                    found.setdefault(sha(body), (str(path), symbol))
        (path, symbol), = found.values()
        for t in tool.tables_of(path, symbol):
            if [o for o, _ in t['cells']] != list(range(0, 4 * len(t['cells']), 4)):
                raise ValueError('%#x: cells' % start)
            yield name, start, t['field'], [arm for _, arm in t['cells']]


def place(image, rows):
    """The tables at their addresses in #115. A table ends where the next table of its function starts."""
    out, blob = [], b''
    at = {(start, field): start + field + 4 + struct.unpack('<i', image.read(start + field, 4))[0] for _, start, field, _ in rows}
    for name, start, field, cases in sorted(rows, key=lambda r: at[r[1], r[2]]):
        table = at[start, field]
        later = [t for (s, _), t in at.items() if s == start and t > table]
        n = min([len(cases)] + [(t - table) // 4 for t in later])
        raw = b''.join(struct.pack('<i', start + c - table) for c in cases[:n])
        if image.read(table, 4 * n) != raw:
            raise ValueError('%#x: table %#x differs' % (start, table))
        lea = image.read(start + field - 3, 3)
        if lea[0] & 0xfb != 0x48 or lea[1] != 0x8d or lea[2] & 0xc7 != 5 or not all(0 <= c < sum(image.fde[start]) for c in cases[:n]):
            raise ValueError('%#x+%d: no lea, or a case outside the function' % (start, field))
        out.append(dict(table=hex(table), cells=n, function=hex(start), operand=field, packet=name, cases=cases[:n],
                        source_offset=len(blob), sha256=sha(raw)))
        blob += raw
    if len({r['table'] for r in out}) != len(out):
        raise ValueError('one table twice')
    return out, blob


def collect(image, misc, wire):
    rows = list(recorded()) + list(built(MISC, misc)) + list(built(WIRE, wire))
    out, blob = place(image, rows)
    (HERE / 'placed.bin').write_bytes(blob)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=base.SHA256, tables=out), indent=1, sort_keys=True) + '\n')
    print(len(out), 'tables,', len(blob), 'B')


def verify(image):
    doc, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'placed.bin').read_bytes()
    rows = [(r['packet'], int(r['function'], 16), r['operand'], r['cases']) for r in doc['tables']]
    if place(image, rows) != (doc['tables'], blob):
        raise SystemExit('FAIL: records.json or placed.bin')
    mine = {(name, start, field): cases for name, start, field, cases in rows}
    theirs = {(name, start, field): cases for name, start, field, cases in recorded()}
    wrong = [k for k, cases in theirs.items() if cases[:len(mine[k])] != mine[k]]
    if wrong or {k[1] for k in mine.keys() - theirs.keys()} != MISC.keys() | WIRE.keys():
        raise SystemExit('FAIL: not the cases of the packets: %s' % wrong)
    refused = 0
    for i, (name, start, field, cases) in enumerate(rows):
        for c in range(len(cases)):
            other = cases[:c] + [cases[c] + 1] + cases[c + 1:]
            try:
                place(image, rows[:i] + [(name, start, field, other)] + rows[i + 1:])
            except ValueError:
                refused += 1
    if refused != sum(len(r[3]) for r in rows):
        raise SystemExit('FAIL: a moved case was not noticed')
    print('%d tables of %d functions equal, %d B; %d of %d moved cases refused; %d tables have their cases from a packet, %d from a build'
          % (len(rows), len({r[1] for r in rows}), len(blob), refused, refused, len(theirs), len(rows) - len(theirs)))
    return len(rows), len(blob)


def register():
    windows = []
    for r in json.loads((HERE / 'records.json').read_text())['tables']:
        size = 4 * r['cells']
        windows.append(dict(
            id='node115-node-runtime-jump-table-' + r['table'][2:], target='node115', component='node-runtime',
            label='jump table of %s, %d cases (%s)' % (r['function'], r['cells'], r['table']), section='.rodata',
            address=int(r['table'], 16), size=size, target_body_sha256=r['sha256'],
            source=dict(path=REL + '/placed.bin', encoding='binary', offset=r['source_offset'], length=size, body_sha256=r['sha256']),
            source_kind='Case offsets of the compiled function (rustc 1.95.0), placed at the #115 addresses',
            boundary_basis='Starts where the lea of the function points; as many cells as the compiled table, or up to the next table of the function',
            evidence=REL + '/records.json', relocations=None))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(',', ':'), sort_keys=True) + '\n')
    path = ROOT / 'research/data-windows.json'
    index = json.loads(path.read_text())
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('placed.bin', 'records.json'):
        index['evidence_sha256'][REL + '/' + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, indent=2, sort_keys=True) + '\n')
    print('registered', len(windows), 'data windows', sum(w['size'] for w in windows), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--collect', nargs=2, type=Path)
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = parser.parse_args()
    if args.register:
        register()
    elif args.collect:
        collect(templates.load(), *args.collect)
    else:
        verify(templates.load())


if __name__ == '__main__':
    main()
