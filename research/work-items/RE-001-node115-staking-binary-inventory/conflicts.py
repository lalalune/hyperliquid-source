#!/usr/bin/env python3
"""Compare this list with the inventories of the other components. See README.md, "Other inventories disagree".

  conflicts.py --write    conflicts.tsv (counted functions that another inventory gives to another component or leaves undecided), weak-state.tsv (the
                          counted functions without a proved owner) and conflicts.json (digest of every inventory that was read)
  conflicts.py --check    compare again. An inventory that changed since is named and left out, because its owner may change it at any time

A row says only that two packets answer differently. It decides nothing. New code, MIT.
"""
import csv
import hashlib
import json
import sys

import inventory as I

ITEMS = I.ROOT / 'research/work-items'
SELF = 'RE-001-node115-staking-binary-inventory'
CONFLICTS = ['start', 'bytes', 'decision_here', 'strength_here', 'inventory', 'decision_there', 'rule_there', 'strength_there', 'evidence_there']
STATE = ['start', 'bytes', 'compare_state', 'claimed_by_another_component', 'named_in']


def others():
    return {p.parent.name: p for p in sorted(ITEMS.glob('*-binary-inventory/inventory.tsv')) if p.parent.name != SELF}


def load(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def compare():
    """-> conflicts, weak-state, digests"""
    mine = {r['start']: r for r in I.read('inventory.tsv') if I.counted(r)}
    found, digests, seen = [], {}, {a: [] for a, r in mine.items() if r['decision'] == 'undecided'}
    for name, path in others().items():
        digests[name], rows = hashlib.sha256(path.read_bytes()).hexdigest(), load(path)
        me = name.split('node115-')[-1].removesuffix('-binary-inventory').removeprefix('RE-011-i3917-')
        if not rows or not {'start', 'decision', 'evidence'} <= set(rows[0]):
            raise SystemExit('FAIL  another table form: ' + name)
        for r in rows:
            if r['start'] not in mine:
                continue
            said = r['decision']
            agrees = said in (I.ME, 'other:' + I.ME)
            if r['start'] in seen:
                seen[r['start']].append((me, said))
            if not agrees and not said.startswith('library'):
                m = mine[r['start']]
                found.append([r['start'], m['bytes'], m['decision'], m['strength'], name, said, r.get('rule') or '-', r.get('strength') or '-', r['evidence']])
    state = [[a, mine[a]['bytes'], mine[a]['compare_state'], ' '.join(me for me, s in v if s not in (I.ME, 'other:' + I.ME, 'undecided') and not s.startswith('library')) or 'no',
              '; '.join('%s: %s' % x for x in v) or '-'] for a, v in seen.items()]
    return sorted(found, key=lambda r: (int(r[0], 16), r[4])), state, digests


def main():
    found, state, digests = compare()
    if '--write' in sys.argv:
        (I.HERE / 'conflicts.tsv').write_text(I.text(CONFLICTS, found))
        (I.HERE / 'weak-state.tsv').write_text(I.text(STATE, state))
        (I.HERE / 'conflicts.json').write_text(json.dumps(digests, indent=1) + '\n')
    old = json.loads((I.HERE / 'conflicts.json').read_text())
    same = {n for n in old if digests.get(n) == old[n]}
    for n in sorted(set(old) | set(digests)):
        if n not in same:
            print('note  %s changed since; its rows are not compared' % n)
    saved = [list(r.values()) for r in load(I.HERE / 'conflicts.tsv')]
    saved_same = [r for r in saved if r[4] in same]
    found_same = [r for r in found if r[4] in same]
    if saved_same != found_same:
        raise SystemExit('FAIL  conflicts.tsv is not what the inventories give')
    if {r['start'] for r in I.read('weak-state.tsv')} != {r['start'] for r in I.read('weak.tsv')}:
        raise SystemExit('FAIL  weak-state.tsv and weak.tsv list different functions')
    if saved_same and saved_same[1:] == found_same:
        raise SystemExit('FAIL  control: a dropped row is not noticed')
    print('ok    %d answers of other inventories differ, on %d functions; %d of %d inventories unchanged' % (len(saved), len({r[0] for r in saved}), len(same), len(old)))


if __name__ == '__main__':
    if sys.argv[1:] not in (['--write'], ['--check']):
        raise SystemExit(__doc__)
    main()
