"""Undo the owner moves of moved.tsv, for packets and tests that recompute what was true before them. New code, MIT."""
import csv
from pathlib import Path


def before(windows, _old={}):
    """The same windows in the same order; a window with the exact new owner of its row carries the old owner again, all others are unchanged."""
    if not _old:
        with (Path(__file__).resolve().parent / 'moved.tsv').open() as f:
            _old.update((r['window_id'], r) for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))
    out = []
    for w in windows:
        r = _old.get(w['id'])
        if r and '/'.join(filter(None, (w['component'], w.get('dependency')))) == r['new_owner']:
            component, _, tag = r['old_owner'].partition('/')
            w = {k: v for k, v in w.items() if k != 'dependency'} | {'component': component} | ({'dependency': tag} if tag else {})
        out.append(w)
    return out
