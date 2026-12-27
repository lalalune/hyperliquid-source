#!/usr/bin/env python3
"""The operand audit of RE-001-node115-five-operand-audit for abci and action-dispatch. See README.md.

  run.py --collect   contents that packets recorded about their own objects, compared with #115 -> evidence.json.xz, findings.tsv.xz, notable.tsv, reuse.tsv, counts.json
  run.py --check     judge the stored contents again, compare every table, controls

The scripts of that packet do the work. Here they get the components, the functions that the two binary inventories count, and this folder. New code, MIT."""
import csv, json, os, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
FIVE = ITEMS / 'RE-001-node115-five-operand-audit'
LISTS = {'abci': ITEMS / 'RE-009-node115-abci-binary-inventory', 'action-dispatch': ITEMS / 'RE-010-node115-action-dispatch-binary-inventory'}
sys.dont_write_bytecode = True
sys.path[:0] = [str(FIVE)]
os.environ['CAPS'] = str(HERE / 'none')
import origin  # noqa: E402
origin.COMP = tuple(LISTS)


def owned():
    out = {}
    for c, folder in LISTS.items():
        with (folder / 'inventory.tsv').open() as f:
            for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
                if r['decision'] == c or r['decision'] == 'undecided' and r['owner_on_main'] == c:
                    assert out.setdefault(int(r['start'], 16), c) == c, r['start']
    return out


def windows():
    """Every row of node #115, one shard at a time."""
    root = ITEMS.parents[1]
    top = json.loads((root / 'research/byte-windows.json').read_text())
    shards = [s if isinstance(s, str) else s['path'] for s in top['shards']]
    yield from top['windows']
    for s in shards:
        yield from json.loads((root / s).read_text()).get('windows', ())


def rows():
    """The matched rows of the counted functions, and every row reduced to what the reuse table needs."""
    own, full, slim = owned(), [], []
    for w in windows():
        if w.get('target') != 'node115':
            continue
        slim.append({**{k: w[k] for k in origin.KEEP if k in w}, 'oldest': origin.origin(w)[2]})
        if w['start'] in own and w.get('comparison_mode') != 'extent-mismatch':
            tagged = w['component'] == own[w['start']] and not w.get('dependency')
            full.append({**w, 'component': own[w['start']], 'scope': 'registered' if tagged else 'inventory'})
    return full, slim


origin.owned, origin.rows = owned, rows
import records, reuse, audit  # noqa: E402,E401
for module in (records, reuse, audit):
    for name, value in (('rows', rows), ('COMP', origin.COMP), ('owned', owned)):
        if hasattr(module, name):
            setattr(module, name, value)
audit.__file__ = str(HERE / 'audit.py')

if __name__ == '__main__':
    if sys.argv[1:] == ['--collect']:
        audit.collect(pack=HERE)
    elif sys.argv[1:] == ['--check']:
        audit.check()
    else:
        raise SystemExit(__doc__)
