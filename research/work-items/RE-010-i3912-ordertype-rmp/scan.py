"""List other complete #115 FDEs equal to the packet window outside its relocation fields."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
ends = dict((r['start'], r['end']) for r in eh_frame_records(data)[1])
text = [s for s in sections(data) if s['name'] == '.text'][0]


def body(a, n):
    o = text['offset'] + a - text['address']
    return data[o:o + n]


for w in json.loads((HERE / 'census.json').read_text())['windows']:
    n = w['end'] - w['start']
    mask = set(i for r in w['references'] for i in range(r['offset'], r['offset'] + 4))
    ref = body(w['start'], n)
    same = [a for a, e in sorted(ends.items()) if e - a == n and a != w['start']
            and all(body(a, n)[i] == ref[i] for i in range(n) if i not in mask)]
    print('%#x: %d FDEs of %d bytes, %d equal outside %d fields: %s' % (
        w['start'], sum(1 for a, e in ends.items() if e - a == n), n, len(same), len(w['references']),
        ' '.join('%#x' % a for a in same) or 'none'))
