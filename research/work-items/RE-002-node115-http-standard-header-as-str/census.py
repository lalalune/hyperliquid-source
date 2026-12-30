"""#11355 item 5 census: unregistered node #115 FDEs grouped into repeated shapes. Static; writes work/shapes.json.

A shape is the size, the bytes with rel32 and RIP-relative disp32 fields zeroed, and the field positions and kinds
(equiv.Image.refs of RE-001-node115-exact-copy-registration). Only complete .text FDEs of at least 12 bytes that no
registered window (other than an extent mismatch) overlaps take part; a repeated shape has at least two of them.
"""
from bisect import bisect_left
from collections import defaultdict
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-exact-copy-registration'))
sys.path.insert(0, str(ROOT / 'tools'))
from equiv import Image  # noqa: E402
from byte_progress import load_registry  # noqa: E402

im = Image()
ws = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
spans = sorted((w['start'], w['end']) for w in ws if w.get('comparison_mode') != 'extent-mismatch')
starts = [a for a, _ in spans]


def covered(s, e):
    i = bisect_left(starts, e)
    return i > 0 and spans[i - 1][1] > s


cl = defaultdict(list)
for s, e in im.frames.items():
    if e - s >= 12 and not covered(s, e):
        r = im.refs(s)
        cl[(r[0], tuple(x[:2] for x in r[1]))].append(s)
rep = sorted(((len(k[0]), v) for k, v in cl.items() if len(v) >= 2), key=lambda x: (-x[0] * len(x[1]), x[1][0]))
print('unregistered FDEs', sum(len(v) for v in cl.values()), 'repeated shapes', len(rep),
      'bytes', sum(n * len(v) for n, v in rep), 'distinct', sum(n for n, v in rep))
(ROOT / 'work').mkdir(exist_ok=True)
(ROOT / 'work/shapes.json').write_text(json.dumps([[n, v] for n, v in rep]) + '\n', encoding="utf-8")
for n, v in rep[:int(sys.argv[1]) if len(sys.argv) > 1 else 20]:
    print(n, len(v), n * len(v), ' '.join(hex(x) for x in v[:6]))
