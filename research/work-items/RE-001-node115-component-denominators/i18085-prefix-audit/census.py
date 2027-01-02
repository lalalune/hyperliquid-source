"""Static RE-001 audit on the stated base. No writes to catalogue inputs."""
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json

import byte_progress
import catalogue
from fde_extents import fde_extents

root = Path.cwd()
data = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(data).hexdigest()
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
summary, frames, _ = fde_extents(data)
fde = {f['start']: f['end'] for f in frames}
if not (len(fde) == len(frames) == 135313):
    raise AssertionError()
print('node115', digest, 'FDEs', len(fde))
components = json.loads(Path('research/catalogue/components.json').read_bytes())['components']
owners = {c['id'] for c in components}
paths = sorted(root.glob('research/work-items/*-inventory/inventory.tsv'))
hidden = {k for p in paths for k in catalogue._replaced_packets(root, p)}
rows = set()
for p in paths:
    m = catalogue.INVENTORY_PACKET.fullmatch(p.parent.name)
    if not m or m[1] not in owners or p.parent.name in hidden:
        continue
    for s, n, owner in catalogue._inventory_entries(root, p):
        if not owner.startswith(catalogue.NOT_OWNED):
            rows.add((m[1], s, s+n))
print('eligible component intervals', len(rows), 'distinct ranges', len({(s,e) for _,s,e in rows}))
print('inventory vs FDE', Counter('exact' if fde.get(s)==e else 'different' for _,s,e in sorted(rows)))

def classify(s, e, end):
    if end is None:
        return 'absent'
    return 'prefix' if end < e else 'exact' if end == e else 'overrun'

if not ([classify(0x2888ab0, fde[0x2888ab0], end)
        for end in (0x2888ab6, 0x2888ad2, 0x2888ad3)] == ['prefix','exact','overrun']):
    raise AssertionError()
coverage = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())
registry = byte_progress.load_registry(root)
if not (registry['targets']['node115']['sha256'] == digest):
    raise AssertionError()
unbound = [(w['id'],w['evidence']) for w in registry['windows']
           if w['evidence'] not in registry['evidence_sha256']]
print('unpinned evidence', sorted(unbound))
views = []
for name, view in [('generated',coverage), ('registry',registry)]:
    windows = [w for w in view['windows'] if w['target']=='node115'
               and w.get('comparison_mode')!='extent-mismatch']
    ends = {w['start']:w['end'] for w in windows}
    starts = sorted(ends)
    if not (len(ends)==len(windows)):
        raise AssertionError()
    if not (all(ends[a]<=b for a,b in zip(starts,starts[1:]))):
        raise AssertionError()
    for w in windows:
        s,e = w['start'],w['end']
        if not (s<e and w.get('bytes',e-s)==e-s):
            raise AssertionError()
        if not (sha256(data[s-0x1000:e-0x1000]).hexdigest()==w['target_body_sha256']):
            raise AssertionError(w['id'])
    print(name, 'target bodies verified', len(windows))
    views.append({(w['id'],w['start'],w['end']) for w in windows})
    for label, intervals in [('inventory',sorted(rows)),('FDE',[(None,s,e) for s,e in fde.items()])]:
        counts = Counter()
        for _,s,e in intervals:
            kind = classify(s,e,ends.get(s))
            i = bisect_left(starts,s)
            if kind=='absent' and ((i and ends[starts[i-1]]>s) or (i<len(starts) and starts[i]<e)):
                kind='other_overlap'
            counts[kind]+=1
        print(label,dict(sorted(counts.items())))
        if not (not counts['prefix'] and not counts['overrun']):
            raise AssertionError()
print('generated only',len(views[0]-views[1]),'registry only',len(views[1]-views[0]))
