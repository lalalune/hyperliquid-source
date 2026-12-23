#!/usr/bin/env python3
"""Score the owner rules on functions that had no window when the table was built and were registered later.

  python3 blind.py            write blind.tsv
  python3 blind.py --check    rebuild and compare

The table (owners.tsv.gz with owners-patch.tsv) was built from the registry in summary.json. LATER is a newer registry. A function counts
when no window touched it at the first commit and a window covers exactly its extent at the second. The hold-out in summary.json reuses
windows the rules were tuned on; these windows did not exist then. A worker may still have read the table before choosing a component.
"""
import collections, csv, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import labels, owners  # noqa: E402

LATER = '5be57a1ab6f7e466f173a2a94281028e237e83cb'


def later_owner(window):
    if not window.get('dependency'):
        return 'component:' + window['component']
    owner = labels.dependency_owner(window)[0]
    return owners.FOLD.get(owner, owner)


def rebuild():
    windows = {w['start']: w for w in owners.Registry(LATER).windows}
    read = lambda patched: list(csv.DictReader(owners.stored('owners.tsv', patched).splitlines(), delimiter='\t'))
    before = {r['start_va']: r for r in read(False)}
    score, promoted = collections.defaultdict(collections.Counter), []
    for r in read(True):
        w = windows.get(int(r['start_va'], 16))
        if r['compared'] != '0' or not r['owner']:
            continue
        s = score[r['class'], r['rule']]
        s['open'] += 1
        now = later_owner(w) if w and w['end'] == int(r['end_va'], 16) else None
        if now:
            s['registered'] += 1
            s['owner'] += owners.family(now) == owners.family(r['owner'])
            s['side'] += owners.side(now) == owners.side(r['owner'])
        if r['class'] == 'proved' and before[r['start_va']]['class'] != 'proved':
            promoted.append((r['start_va'], r['size'], r['owner'], r['rule'], now or '', w['label'][:120].replace('\t', ' ') if now else ''))
    rows = [(c, rule, s['open'], s['registered'], s['owner'], s['side']) for c, rules in (('proved', owners.PROVED), ('lead', owners.LEADS))
            for rule in rules for s in [score[c, rule]] if s['open']]
    return {'blind.tsv': owners.tsv(('class', 'rule', 'functions_without_window', 'registered_since', 'same_owner', 'same_side'), rows),
            'blind-promoted.tsv': owners.tsv(('start_va', 'size', 'owner', 'rule', 'owner_since', 'label_since'), promoted)}


if __name__ == '__main__':
    for name, text in rebuild().items():
        if '--check' in sys.argv:
            if (PACKET / name).read_text() != text:
                raise SystemExit(f'{name}: the rebuilt table differs')
        else:
            (PACKET / name).write_text(text)
        print(name, text.count('\n') - 1, 'rows')
