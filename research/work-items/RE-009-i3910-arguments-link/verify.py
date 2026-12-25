#!/usr/bin/env python3
"""Authenticate node #115 and compare the linked Rust evidence without executing it."""
import argparse
from collections import Counter
from copy import copy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
parser.add_argument('--objects', type=Path, help='fresh four-library directory produced by run.sh')
parser.add_argument('--self-test', action='store_true')
parser.add_argument('--record', action='store_true', help='write compiler records from --objects')
args = parser.parse_args()
ROOT = args.root.resolve()
WORK = ROOT / 'research/work-items'
sys.path[:0] = [str(WORK / ('RE-009-i3910-arguments-' + k)) for k in ('force', 'proof')]
from machine import (INIT, MUT, ONCE, SHIM, TARGET, Image, check, digest, extent, lsda, relative)  # noqa: E402
import linked  # noqa: E402
import placement  # noqa: E402
import registration  # noqa: E402
from registration import ARC, CTOR, GLUE1, GLUE2, SLOW  # noqa: E402
import release  # noqa: E402
import source  # noqa: E402
import transition  # noqa: E402

VARIANTS = ('historical', 'behavior', 'standard', 'layout')
GOOD = {source.GETTER, ONCE, MUT, SHIM, source.POISON}
POSITIVE = {'historical': GOOD, 'behavior': GOOD | {CTOR},
            'standard': GOOD | {CTOR, ARC, SLOW, GLUE1, GLUE2},
            'layout': GOOD | {CTOR, ARC, SLOW, GLUE1, GLUE2, INIT}}


def body(img, a, row, pins):
    raw = bytes.fromhex(row['raw'])
    check(len(raw) == row['size'] and digest(source.masked(raw, row['fields'])) == row['masked'],
          'compiler record corrupted')
    target = img.read(a, extent(img, a))
    same_layout = (len(raw) == len(target) and row['fields'] == [[off, k] for off, k, _ in pins])
    same_fixed = same_layout and source.masked(raw, row['fields']) == source.masked(target, row['fields'])
    same_placed = same_layout and placement.placed(row, a, pins) == target
    target_unwind = linked.unwind(img, a)
    if 'personality' in target_unwind:
        check(target_unwind['personality'] == '0x5cad7b0', 'target personality')
    same_unwind = (linked.normalize_unwind(row['unwind']) == linked.normalize_unwind(target_unwind)
                   and source.pcs(img, a) == row['sites'])
    return same_fixed, same_placed, same_unwind


def validate(img, anchors, records):
    for mode in VARIANTS:
        rec = records[mode]
        inline = mode in ('layout', 'standard')
        check(rec['refs'] == (19 if inline else 10) and rec['scan'] == [0x158b, 0x1596, 0x15e3], 'force callers')
        check(set(rec['bodies']) == {hex(a) for a in anchors if inline or a not in (GLUE1, GLUE2)},
              'missing compiler record')
        print('LINK', mode, rec['sha256'], 'direct PC32 cell fields', rec['refs'], 'scan calls', rec['scan'])
        print('  file locations [instruction, line, column]', rec['lines'])
        totals = Counter()
        for a, pins in anchors.items():
            if hex(a) not in rec['bodies']:
                continue
            row = rec['bodies'][hex(a)]
            raw = bytes.fromhex(row['raw'])
            result = body(img, a, row, pins)
            check(all(result) == (a in POSITIVE[mode]), 'changed comparison ' + mode + ' ' + hex(a))
            if mode != 'layout' and a not in GOOD:
                print('  CONTROL', hex(a), 'source', len(raw), 'target', extent(img, a), 'fields',
                      len(row['fields']), 'fixed/placed/unwind', result)
            if mode != 'layout':
                continue
            for (off, kind, d), (_, _, link) in zip(pins, placement.offsets(int(row['start'], 16), raw, row['fields'])):
                check(rec['bindings'][hex(d)][0] == hex(link), 'stored role mismatch')
            count = sum(l == r for l, r in zip(raw, img.read(a, len(raw))))
            fixed = len(raw) - 4 * len(pins)
            size = len(bytes.fromhex(row['unwind']['lsda']))
            totals.update(raw=count, fixed=fixed, size=len(raw), fields=len(pins), rows=len(row['sites']), lsda=size)
            print('  MATCH', hex(a), 'bytes', len(raw), 'raw equal', count, 'fields', len(pins), 'fixed equal',
                  fixed, 'placed equal', len(raw), 'CFI exact, LSDA', size, 'bytes', len(row['sites']), 'rows')
        if mode == 'layout':
            check(len(rec['bindings']) == 58 and (totals['size'], totals['fields'], totals['fixed'], totals['rows'])
                  == (5272, 156, 4648, 31), 'layout totals')
            print('PASS layout 11 windows 58 destinations', dict(totals))
    check([[records[k]['bodies'][hex(a)]['size'] for a in (INIT, CTOR, ARC, SLOW)] for k in VARIANTS]
          == [[2444, 1401, 160, 209], [2444, 1401, 160, 209], [1468, 1401, 231, 286], [2364, 1401, 231, 286]],
          'negative size matrix')


def comparable(records):
    """Permit fresh placements. Keep the exact fields, all fixed bytes and normalized unwind data."""
    return {mode: dict(refs=rec['refs'], scan=rec['scan'], lines=rec['lines'], roles={k: v[1] for k, v in rec['bindings'].items()},
                       rows={k: [r['size'], r['fields'], source.masked(bytes.fromhex(r['raw']), r['fields']),
                                 linked.normalize_unwind(r['unwind']), r['sites']]
                             for k, r in rec['bodies'].items()}) for mode, rec in records.items()}


def changed(img, pos):
    """Private one-bit overlay on the already authenticated read view."""
    view = copy(img)

    def read(addr, size):
        raw = img.read(addr, size)
        if addr <= pos < addr + size:
            data = bytearray(raw)
            data[pos - addr] ^= 1
            return bytes(data)
        return raw

    view.read = read
    return view


def controls(img, anchors, layout):
    totals = Counter()

    def must_fail(group, function, *values):
        try:
            function(*values)
        except (ValueError, KeyError):
            totals[group] += 1
            return
        raise ValueError('accepted control ' + group)

    def positive(view, a, row):
        check(all(body(view, a, row, anchors[a])), 'altered comparison')

    for a, pins in anchors.items():
        row = layout['bodies'][hex(a)]
        for off, _, _ in pins:
            # A field-only change MUST survive the fixed comparison but fail the placed comparison.
            mutated = changed(img, a + off)
            check(body(mutated, a, row, pins) == (True, False, True), 'field discriminator')
            totals['field'] += 1
        must_fail('fixed', positive, changed(img, a), a, row)
        must_fail('CFI', positive, changed(img, img.frames[a] + 17 + img.frame(img.frames[a])[16]), a, row)
        addr, _ = lsda(img, a)
        if addr:
            must_fail('LSDA', positive, changed(img, addr), a, row)
        altered = dict(row, fields=[[row['fields'][0][0]+1, row['fields'][0][1]]] + row['fields'][1:])
        must_fail('mask', positive, img, a, altered)
        must_fail('source binding', placement.placed, row, a,
                  [(pins[0][0], pins[0][1]+1, pins[0][2])] + pins[1:])
    for addr in (0x64e11e0, 0x64e10a0, 0x64e2100):
        view = copy(img)
        view.dynamic = dict(img.dynamic)
        view.dynamic[addr] = (8, relative(img, addr) + 16, '')
        must_fail('slot', registration.target_graph, view)
    for addr in (0x440f14, 0x1560e57, 0x1560ebe, 0x1560b4e, 0x1560c24, 0x1570c54, 0x1560ece,
                 0x1570c78, CTOR+0x21b, CTOR+0x220, CTOR+0x1e5, CTOR+0x2aa, CTOR+0x54e, 0x2433e51,
                 SLOW+0x55, SLOW+0xd6, SLOW+0x102):
        must_fail('registration', registration.target_graph, changed(img, addr))
    print('PASS rejected', sum(totals.values()), 'controls', dict(totals))


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(data) == TARGET, 'wrong target')
    print('TARGET', TARGET)
    img = Image(data)
    for test in (transition.binding, transition.once, transition.closure, transition.result,
                 release.target_paths, placement.check_target, registration.target_graph):
        test(img)
    print('PASS one Once, shared strict/fallback/removal tree, 88-byte stack and heap copies, two release paths')
    anchors = placement.anchors(WORK)
    path = HERE / 'records.json'
    check(not args.record or args.objects, 'recording requires objects')
    if args.objects:
        fresh = {k: linked.extract(args.objects / (k + '.so'), k, anchors, img) for k in VARIANTS}
        validate(img, anchors, fresh)
        if args.record:
            path.write_text(json.dumps(fresh, sort_keys=True, indent=2) + '\n')
    saved = json.loads(path.read_bytes())
    if args.objects:
        check(comparable(fresh) == comparable(saved), 'changed fresh build')
        print('PASS fresh links, byte-for-byte records identical', fresh == saved)
    if not args.objects or fresh != saved:
        validate(img, anchors, saved)
    if args.self_test:
        controls(img, anchors, saved['layout'])


if __name__ == '__main__':
    main()
