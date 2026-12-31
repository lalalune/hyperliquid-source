#!/usr/bin/env python3
"""Recompute every Storage ARGUMENTS edge and the bounded publication model."""
import argparse
from collections import Counter
import csv
import io
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
parser.add_argument('--objects', type=Path, help='directory produced by build.sh')
parser.add_argument('--sources', action='store_true', help='verify all revision-specific build inputs')
parser.add_argument('--record', action='store_true', help='regenerate reports using --objects')
parser.add_argument('--self-test', action='store_true')
args = parser.parse_args()
root = args.root.resolve()
work = root / 'research/work-items'
sys.path.insert(0, str(work / 'RE-009-i3910-arguments-proof'))
import checks  # noqa: E402
from machine import TARGET, Image, check, digest  # noqa: E402
import protocol  # noqa: E402
import release  # noqa: E402
import sites  # noqa: E402
import source  # noqa: E402
import transition  # noqa: E402


def table(rows):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0]), delimiter='\t', lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def save(name, text):
    out = HERE / name
    if args.record:
        out.write_text(text)
    check(text == out.read_text(), 'changed result ' + name)


def comparable(value):
    """Preserve the stored graph and all fixed bytes in a differently placed active link."""
    result = json.loads(json.dumps(value, sort_keys=True))
    gate = result['gate']
    # source.shared_gate follows these addresses in the fresh ELF. Only
    # the active link's absolute addresses may move with the build root.
    del gate['base'], gate['callback']
    check(gate['read']['table'] == gate['discard']['table'], 'different active vtables')
    for role in ('read', 'discard'):
        edge = gate[role]
        start = int(edge.pop('start'), 16)
        del edge['table']
        for key in ('cell', 'state', 'call'):
            edge[key] = int(edge[key], 16) - start
    for row in gate['bodies'].values():
        del row['start']
        row['raw'] = source.masked(bytes.fromhex(row['raw']), row['fields']).hex()
    return result


def check_placement_control():
    original = json.loads((HERE / 'compiler.json').read_bytes())
    expected = comparable(original)
    for mutation in ('fixed byte', 'field', 'edge offset'):
        record = json.loads(json.dumps(original, sort_keys=True))
        gate = record['gate']
        row = gate['bodies'][hex(source.GETTER)]
        if mutation == 'fixed byte':
            raw = bytearray.fromhex(row['raw'])
            raw[0] ^= 1
            row['raw'] = raw.hex()
        elif mutation == 'field':
            row['fields'][0][0] += 1
        else:
            edge = gate['read']
            edge['call'] = hex(int(edge['call'], 16) + 1)
        check(comparable(record) != expected, 'accepted changed ' + mutation)
    print('PASS rejected integrated fixed byte, relocation offset and call offset')


def main():
    check(not args.record or args.objects, '--record requires --objects')
    data = (root / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(data) == TARGET, 'incorrect target')
    print('TARGET', TARGET)
    if args.sources:
        pinned = (HERE / 'INPUTS.sha256').read_text().splitlines()
        check(len(pinned) == 529 and
              any(line.endswith('  src/node115-db/rocksdb-checkpoint/retry.rs') for line in pinned),
              'incomplete sparse input list')
        for line in pinned:
            want, path = line.split('  ', 1)
            check(digest((root / path).read_bytes()) == want, 'source changed ' + path)
        print('PASS source pins', len(pinned))
    img = Image(data)
    scope = sites.inputs(work / 'RE-009-i3910-storage-integration/cells.tsv')
    owners, guards, calls = sites.collect(img, scope)
    print('PASS', len(owners), 'FDEs', sum(int(r['end'], 16) - int(r['start'], 16) for r in owners),
          'bytes', sum(r['instructions'] for r in owners), 'instructions', sum(r['fields'] for r in owners), 'operands')
    print('PASS', sum(r['loads'] for r in owners), 'loads', len(guards), 'tests', len(calls), 'Once calls')
    print('REJOIN', dict(Counter(r['rejoin'].split(':')[0] for r in calls)),
          'precomputed captures', sum(r['carried'] != '-' for r in calls))
    print('UNWIND', dict(Counter('no landing' if c['unwind'] == '-/0' else 'cleanup' for c in calls)))
    excluded = sites.separate(img, scope, calls)
    transition.binding(img)
    transition.once(img)
    transition.closure(img)
    transition.result(img)
    release.target_paths(img)
    print('PASS Once receiver, String stores, trailing-slash panic, poison, waiter wake, directory release')
    states, edges = protocol.explore(img)
    print('PASS abstraction', len(states), 'states', len(edges), 'changing edges, reachable words',
          sorted({s.word for s in states}))
    if args.objects:
        evidence = source.extract(args.objects)
        if args.record:
            save('compiler.json', json.dumps(evidence, sort_keys=True, indent=2) + '\n')
        registered = json.loads((HERE / 'compiler.json').read_bytes())
        check(comparable(evidence) == comparable(registered), 'changed linked result')
        print('PASS fresh linked Rust comparisons, raw records identical', evidence == registered)
        if evidence != registered:
            print('Fresh integrated link')
            source.compare(img, evidence)
            print('Historical records')
    source.compare(img, json.loads((HERE / 'compiler.json').read_bytes()))
    for name, rows in [('owners', owners), ('guards', guards), ('calls', calls), ('other-once', excluded), ('protocol', edges)]:
        save(name + '.tsv', table(rows))
    if args.self_test:
        checks.reject(img, scope, calls)
        check_placement_control()


if __name__ == '__main__':
    main()
