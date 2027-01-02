#!/usr/bin/env python3
"""Print the caller chain from each JSON writer up to its first non-foundation registered window.

Reads hl-node #115 as data through RE-001-node115-fde-component-ownership. Run from the repository root.
"""
import glob
import json
import sys

sys.path.insert(0, 'research/work-items/RE-001-node115-fde-component-ownership')
import ownership as O

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



STARTS = [0x3c136f0, 0x5481690, 0x5482640, 0x2d20c50, 0x3672b10, 0x5a03950, 0x2d20ef0, 0x3672870,
          0x5a03bf0, 0x2bb39d0, 0x3692600, 0x548df30, 0x2bbb580, 0x537f290, 0x3695530]
img, fd, rows = O.graph(4)
ext = dict(fd)
W = {}
for p in sorted(glob.glob('research/byte-windows/*.json')):
    for w in json.load(open(p), object_pairs_hook=_strict_object_pairs_265_0004).get('windows', []):
        if w['target'] == 'node115' and w['start'] not in STARTS:
            W[w['start']] = (w['component'], w.get('dependency'), w['label'][:60])
callers = {}
for r in rows:
    for t in r[1] | r[2]:
        callers.setdefault(t, set()).add(r[0])


def first_party(w):
    return w is not None and not w[1] and w[0] != 'foundation'


def show(s, depth, seen):
    if depth > 5:
        return
    for c in sorted(callers.get(s, ())):
        if c in seen:
            continue
        seen.add(c)
        w = W.get(c)
        print('  ' * depth + '%s %d %s' % (hex(c), ext[c] - c, w if w else '-'))
        if not first_party(w):
            show(c, depth + 1, seen)


for s in STARTS:
    print('==', hex(s), ext[s] - s)
    show(s, 1, set())
