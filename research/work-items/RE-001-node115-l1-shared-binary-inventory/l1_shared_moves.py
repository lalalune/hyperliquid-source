"""Undo the owner moves of moved.tsv, for packets and tests that recompute what was true before them. New code, MIT."""
import csv
from pathlib import Path


def _undo(w, r):
    """The row with the old owner; the earlier versions of it under prior_candidate moved with it and go back too."""
    if not isinstance(w, dict) or 'component' not in w or '/'.join(filter(None, (w['component'], w.get('dependency')))) != r['new_owner']:
        return w
    component, _, tag = r['old_owner'].partition('/')
    out = {}
    for k, v in w.items():
        if k != 'dependency':
            out[k] = component if k == 'component' else _undo(v, r) if k == 'prior_candidate' else v
        if k == 'component' and tag:
            out['dependency'] = tag
    return out


def before(windows, _old={}):
    """The same windows in the same order; a window with the exact new owner of its row carries the old owner again, all others are unchanged."""
    if not _old:
        with (Path(__file__).resolve().parent / 'moved.tsv').open() as f:
            for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
                _old.setdefault(r['window_id'], []).append(r)  # a window can move twice: undo the last move first
    out = []
    for w in windows:
        for r in reversed(_old.get(w.get('id'), ())):
            w = _undo(w, r)
        out.append(w)
    return out
