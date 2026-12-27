"""Undo the owner moves of moved.tsv, for packets and tests that recompute what was true before them. New code, MIT."""
import csv
from pathlib import Path


def undo(w, r):
    """The window under its old owner, with every earlier row that it replaced; anything under another owner is unchanged."""
    if '/'.join(filter(None, (w.get('component'), w.get('dependency')))) == r['new_owner']:
        component, _, tag = r['old_owner'].partition('/')
        w = {k: v for k, v in w.items() if k != 'dependency'} | {'component': component} | ({'dependency': tag} if tag else {})
    if isinstance(w.get('prior_candidate'), dict):
        w = w | {'prior_candidate': undo(w['prior_candidate'], r)}
    return w


def before(windows, _old={}):
    """The same windows in the same order; a window with the exact new owner of its row carries the old owner again, all others are unchanged."""
    if not _old:
        with (Path(__file__).resolve().parent / 'moved.tsv').open() as f:
            _old.update((r['window_id'], r) for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))
    return [undo(w, _old[w['id']]) if w.get('id') in _old else w for w in windows]
