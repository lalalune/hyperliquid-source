#!/usr/bin/env python3
"""Callers of the shared order-row renderers that were registered as info-api (issue 3921, owner review).

Static reading of node 115 only. Direct call index: every E8/E9 rel32 in .text whose target is an FDE
start and whose site lies inside an FDE. The walk goes up from each target through unregistered callers
and stops at the first registered window on each path (registry: research/byte-windows.json windows plus
research/byte-windows/*.json shards). The targets themselves and STOP_THROUGH are walked through.
Usage: owners.py [--write]   (without --write, compares with observations.json)
"""
import hashlib, json, sys
from collections import defaultdict
from pathlib import Path
import numpy as np

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
from elf_index import sections
HERE = Path(__file__).resolve().parent
BIN = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = [0x23db9b0, 0x23dbe90, 0x23de9f0, 0x23de360, 0x23ddd90, 0x234e5f0, 0x236a2e0, 0x2427800, 0x2427470, 0x58ec4f0]
CONTEXT = [0x514d080, 0x29ec3c0, 0x29ef330, 0x2aae850, 0x2df6730, 0x2dfd080]
STOP_THROUGH = set(TARGETS)
DEPTH = 8

def call_index(raw):
    f = fde_extents(raw)[1]
    starts = np.array(sorted(x['start'] for x in f), dtype=np.int64)
    ends = dict((x['start'], x['end']) for x in f)
    t = [s for s in sections(raw) if s['name'] == '.text'][0]
    b = np.frombuffer(raw, dtype=np.uint8, count=t['size'], offset=t['offset'])
    pos = np.nonzero((b == 0xE8) | (b == 0xE9))[0]
    pos = pos[pos + 5 <= len(b)]
    rel = b[pos + 1].astype(np.int64) | (b[pos + 2].astype(np.int64) << 8) | (b[pos + 3].astype(np.int64) << 16) | (b[pos + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 2 ** 31, rel - 2 ** 32, rel)
    va = pos + t['address']; tgt = va + 5 + rel
    i = np.searchsorted(starts, tgt)
    ok = (i < len(starts)) & (starts[np.minimum(i, len(starts) - 1)] == tgt)
    va, tgt = va[ok], tgt[ok]
    caller = starts[np.searchsorted(starts, va, side='right') - 1]
    up = defaultdict(set)
    for s, t2, c in zip(va.tolist(), tgt.tolist(), caller.tolist()):
        if s < ends[c]:
            up[t2].add(c)
    return up

def registry():
    comp = {}
    ws = json.loads((ROOT / 'research/byte-windows.json').read_text(), object_pairs_hook=_strict_object_pairs_267_0104).get('windows', [])
    for p in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        d = json.loads(p.read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
        ws += d if isinstance(d, list) else d.get('windows', [])
    for w in ws:
        s = w.get('start')
        if w.get('target', 'node115') == 'node115' and isinstance(s, int):
            comp[s] = w.get('component')
    return comp

def main():
    raw = BIN.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA, 'pinned node 115 ELF'
    up = call_index(raw); comp = registry()
    out = dict(target_sha256=SHA, depth=DEPTH, targets=[])
    for a in TARGETS + CONTEXT:
        seen = set([a]); frontier = [a]; anchors = defaultdict(set); depth = 0
        while frontier and depth < DEPTH:
            nxt = []
            for x in frontier:
                for c in sorted(up[x]):
                    if c in seen:
                        continue
                    seen.add(c)
                    if c in comp and c not in STOP_THROUGH:
                        anchors[comp[c]].add(c)
                    else:
                        nxt.append(c)
            frontier = nxt; depth += 1
        out['targets'].append(dict(start=hex(a), registered_as=comp.get(a),
            direct_callers=[[hex(c), comp.get(c)] for c in sorted(up[a])],
            anchors=dict((k, sorted(hex(v) for v in vs)) for k, vs in sorted(anchors.items())),
            open_frontier=len(frontier)))
    text = json.dumps(out, indent=1) + chr(10)
    if '--write' in sys.argv:
        (HERE / 'observations.json').write_text(text)
    print(text, end='')
    return out

if __name__ == '__main__':
    main()
