"""Rerun the unchanged reference audit against the six router starts."""
from pathlib import Path
import hashlib
import json
import sys

sys.path.insert(0,'research/work-items/RE-009-i3910-storage-reference-check')
from verify import check, summary, refs

routes = [0x3d4c7c0,0x3d4cbe0,0x3d4d000,0x57c58d0,0x57c5cf0,0x57c6110]
target = refs.Target()
rows = refs.windows(Path(sys.argv[1]), target, routes, refs.placer.library())
for r in rows:
    r.pop('body')
    r['harness'] = 'router-reference'
assert len(rows) == 24
# Several monomorphizations have identical code before placement. Pick each
# by the drop shape from disjoint consumers, never by the target operand.
here = Path(__file__).resolve().parent
models = json.loads((here/'compiler.json').read_bytes())['trees']
widths = json.loads((here/'comparison.json').read_bytes())['proof']['widths']
best = []
for pc in routes:
    model = models[str(widths[str(pc)])]
    expected = hashlib.sha256(bytes.fromhex(model['body'])).hexdigest()
    row, = (r for r in rows if r['start'] == hex(pc) and
            any(f['offset'] == 1038 and f['compiled'].get('sha256') == expected for f in r['fields']))
    best.append(row)
assert best == refs.best(rows)  # diagnostic only
print(summary(best))
for r in best:
    check(target, r)
    print(r['start'], ' '.join(f"{f['offset']:#x}={f['class']}" for f in r['fields']
           if f['class'] not in refs.SAME+('cell',) or f['offset'] in (220,597,616,927,1038)))
assert len(best) == 6
raw = ('[\n'+',\n'.join(json.dumps(r, separators=(',',':'), sort_keys=True) for r in best)+'\n]\n').encode()
print(hashlib.sha256(raw).hexdigest(), 'review.json')
Path(sys.argv[2]).write_bytes(raw)
