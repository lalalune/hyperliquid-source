"""Windows whose registered owner this packet changed, and a way to replay packets that were built before the change.

Some packets choose their inputs from the live registry by component. `restore` gives them the owners they were built with.
"""
import csv
from pathlib import Path

TABLE = Path(__file__).resolve().parent / 'moved-windows.tsv'


def restore(windows, table=TABLE):
    """The same windows in the same order, with those that `table` moved under their old component, dependency tag and label."""
    with table.open() as fh:
        moved = {}
        for r in csv.DictReader(fh, delimiter='\t'):
            moved.setdefault(r['window_id'], []).insert(0, r)  # a window can move twice: undo the last move first
    return _restore(windows, moved)


def _restore(windows, moved):
    """Reuse this call’s move history for nested candidates."""
    out = []
    for w in windows:
        for r in moved.get(w.get('id'), ()):
            if (w['component'], w.get('dependency', '')) == (r['new_component'], r['new_dependency']):
                w = {k: v for k, v in w.items() if k != 'dependency'} | {'component': r['old_component']}
                if r['old_dependency']:
                    w['dependency'] = r['old_dependency']
                if r['old_label']:
                    w['label'] = r['old_label']
            if w['evidence'].endswith('-relocations-final/comparison.json') and isinstance(w.get('prior_candidate'), dict) and 'id' in w['prior_candidate']:  # the row under a filled row had the same owner
                w['prior_candidate'], = _restore([w['prior_candidate']], moved)
        out.append(w)
    return out
