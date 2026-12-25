"""Windows whose registered owner this packet changed, and a way to replay packets that were built before the change.

Some packets choose their inputs from the live registry by component. `restore` gives them the owners they were built with.
"""
import csv
from pathlib import Path

TABLE = Path(__file__).resolve().parent / 'moved-windows.tsv'


def restore(windows):
    """The same windows in the same order, with the moved ones under their old component, dependency tag and label."""
    with TABLE.open() as fh:
        moved = {r['window_id']: r for r in csv.DictReader(fh, delimiter='\t')}
    out = []
    for w in windows:
        r = moved.get(w['id'])
        if r and (w['component'], w.get('dependency', '')) == (r['new_component'], r['new_dependency']):
            w = {k: v for k, v in w.items() if k != 'dependency'} | {'component': r['old_component']}
            if r['old_dependency']:
                w['dependency'] = r['old_dependency']
            if r['old_label']:
                w['label'] = r['old_label']
            if w['evidence'].endswith('-relocations-final/comparison.json'):  # the row under a filled row had the same owner
                w['prior_candidate'], = restore([w['prior_candidate']])
        out.append(w)
    return out
