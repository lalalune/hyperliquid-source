"""Placement for windows whose fields were so far only read from #115. Every lookup reads the blinded image.

Placer joins two earlier rule sets without changing them: units.py (raw-equal wave 8) and place.py (own-window-placement).
Family adds one rule, `local`: of several equal copies of a callee or constant, take one only if two guesses agree,
  the copy nearest to the window, and the copy that the nearest other user takes.
Its error rate is measured on the other functions of the program (Family.score), not on the windows.
"""
import importlib.util
from pathlib import Path
import sys

import numpy as np

WI = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave8'))
import units  # noqa: E402

spec = importlib.util.spec_from_file_location(
    'own_window_place', WI / 'RE-006-i3911-transport-dec24-own-window-placement/place.py')
own = importlib.util.module_from_spec(spec)
spec.loader.exec_module(own)
placer, deep, uc = units.placer, units.deep, units.placer.uc
THREAD_LOCAL = (own.GOTTPOFF, own.TPOFF32)
# Rules whose value is kept. near, near-ref, named, follow and unanimous guess among copies: they go through `local`.
KEPT = ('content', 'witness', 'sibling', 'range', 'beside', 'piece', 'run', 'group', 'sole', 'library', 'tls', 'local')
SAMPLE = 120


class Placer(units.Placer, own.Placer):
    pass


class Family:
    def __init__(self, node, copies):
        starts = np.array(sorted(node.target.fdes))
        ends = np.array([node.target.fdes[s]['end'] for s in starts])
        self.copies, use = np.array(sorted(copies)), {}
        for copy, places in node.references([int(c) for c in self.copies]).items():
            for place in places:
                i = int(np.searchsorted(starts, place, 'right')) - 1
                if i >= 0 and place < ends[i]:
                    use.setdefault(int(starts[i]), set()).add(copy)
        single = sorted(u for u, seen in use.items() if len(seen) == 1)
        self.at = np.array(single, np.int64)
        self.to = np.array([next(iter(use[u])) for u in single], np.int64)

    def agree(self, start):
        """The copy that both guesses give for the function at start, or None."""
        i = int(np.searchsorted(self.at, start))
        around = [j for j in (i - 1, i, i + 1) if 0 <= j < len(self.at) and self.at[j] != start]
        if not around:
            return None
        user = int(self.to[min(around, key=lambda j: abs(int(self.at[j]) - start))])
        return user if user == int(self.copies[np.argmin(np.abs(self.copies - start))]) else None

    def score(self):
        """[right, given] of the rule for up to SAMPLE other users, evenly spread."""
        n, out = len(self.at), [0, 0]
        for j in sorted({round(k * (n - 1) / max(1, SAMPLE - 1)) for k in range(SAMPLE)}) if n else ():
            copy = self.agree(int(self.at[j]))
            if copy is not None:
                out[0] += copy == int(self.to[j])
                out[1] += 1
        return out


def place(node, engine, tls, obj, sec, offset, size, start, families):
    """[offset, kind, symbol, rule, value, copies] of every field; rule '' if no kept rule gives a value."""
    fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
    out = []
    for at, kind, symbol, rule, value, copies in engine.place(obj, sec, offset, size, start):
        index, add = fields[at]
        name, chosen = units.raw_equal.plain(symbol), []
        if kind in THREAD_LOCAL and not rule:
            seen = set(tls.get(own.plain(symbol), {}).values())
            if len(seen) == 1:
                rule, value = 'tls', seen.pop() + (add if kind == own.TPOFF32 else 0)
        elif rule in ('near', 'near-ref', 'named', 'follow') or rule == 'unanimous' or \
                rule == 'witness' and (kind == placer.GOTPCREL or len(copies) > 1):
            some = set(engine.values(obj, kind, index, add))
            if rule in ('named', 'follow'):
                some |= {v for v in copies if isinstance(v, int)}
            if len(some) > 1:
                chosen = sorted(v + 4 for v in some)
                family = families.get(tuple(chosen)) or Family(node, chosen)
                families[tuple(chosen)] = family
                copy = family.agree(start)
                rule, value = ('local', copy - 4) if copy is not None else ('', None)
        if rule not in KEPT or value is None:
            rule, value, chosen = '', None, []
        out.append([at, kind, name, rule, value, chosen])
    return out
