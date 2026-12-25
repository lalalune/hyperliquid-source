#!/usr/bin/env python3
"""Reconcile the two serialization function inventories of node #115 (RE-005, #3929).

  reconcile.py           compare with reconcile.tsv and print the tally and the registry check
  reconcile.py --write   rewrite reconcile.tsv

Inputs are the committed inventories only:
  mapped   RE-005-node115-serialization-mapped-inventory/inventory.tsv (scope column; 209 'serialization')
  closure  RE-005-node115-serialization-codec-closure/inventory.tsv (owner column; 192 'serialization')
Every function that either one counts as serialization gets one row and one reason.

The registry check (printed, not part of the comparison, because the registry keeps changing) lists the
node115 windows with component 'serialization' and no dependency tag that are not one of the 192.
"""
import csv
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
MAPPED = ROOT / 'research/work-items/RE-005-node115-serialization-mapped-inventory/inventory.tsv'
CLOSURE = ROOT / 'research/work-items/RE-005-node115-serialization-codec-closure/inventory.tsv'
HEAD = ['start', 'bytes', 'mapped_scope', 'closure_owner', 'closure_role', 'reason']


def table(path):
    return list(csv.DictReader(path.open(), delimiter='\t'))


def reason(m, c):
    if m == 'serialization' and c == 'serialization':
        return 'both'
    if c == 'serialization':
        return 'closure only: coder-argument edge, %s' % ('not an FDE of the mapped inventory' if m == '-'
                                                          else 'mapped scope ' + m)
    if c.startswith('dependency:'):
        return 'mapped only: closure owner is library code (%s)' % c.split(':', 1)[1]
    if c != '-':
        return 'mapped only: closure owner %s' % c
    return 'mapped only: not a fork codec (no coder-argument edge)'


def rows():
    mapped = dict((r['start_va'], r) for r in table(MAPPED))
    closure = dict((r['start'], r) for r in table(CLOSURE))
    keys = [k for k in mapped if mapped[k]['scope'] == 'serialization']
    keys += [k for k, r in closure.items() if r['owner'] == 'serialization' and k not in keys]
    out = []
    for k in sorted(keys, key=lambda a: int(a, 16)):
        m, c = mapped.get(k), closure.get(k)
        size = int(m['size']) if m else int(c['bytes'])
        if m and c:
            assert int(m['size']) == int(c['bytes']), k
        ms, co = (m['scope'] if m else '-'), (c['owner'] if c else '-')
        out.append(dict(start=k, bytes=size, mapped_scope=ms, closure_owner=co,
                        closure_role=c['role'] if c else '-', reason=reason(ms, co)))
    return out


def registry_check(own):
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress as bp
    out = [w for w in bp.load_registry(ROOT)['windows']
           if w.get('target') == 'node115' and w.get('component') == 'serialization'
           and not w.get('dependency') and hex(w['start']) not in own]
    print('registry: first-party serialization windows outside the 192: %d' % len(out))
    for w in out:
        print('  %s %s' % (hex(w['start']), w['id']))


def main(argv):
    got = [{k: str(v) for k, v in r.items()} for r in rows()]
    path = PACKET / 'reconcile.tsv'
    if '--write' in argv:
        with path.open('w', newline='') as f:
            w = csv.DictWriter(f, HEAD, delimiter='\t', lineterminator='\n')
            w.writeheader()
            w.writerows(got)
    tally = {}
    for r in got:
        n, b = tally.get(r['reason'], (0, 0))
        tally[r['reason']] = (n + 1, b + int(r['bytes']))
    for k in sorted(tally):
        print('%4d %7d B  %s' % (tally[k][0], tally[k][1], k))
    mapped = sum(r['mapped_scope'] == 'serialization' for r in got)
    closure = sum(r['closure_owner'] == 'serialization' for r in got)
    print('rows %d; mapped serialization %d; closure serialization %d' % (len(got), mapped, closure))
    want = table(path)
    print('reconcile.tsv: %s' % ('agrees' if got == want else 'DISAGREES'))
    if '--no-registry' not in argv:
        registry_check({r['start'] for r in got if r['closure_owner'] == 'serialization'})
    return 0 if got == want else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
