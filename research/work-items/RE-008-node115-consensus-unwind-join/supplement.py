#!/usr/bin/env python3
"""Print supplement.tsv rows from the ledger that compare.py --build left in work/unwind-comparison; --write rewrites it."""
import csv, pickle, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
rows, harnesses, seen = pickle.loads((ROOT / 'work/unwind-comparison/ledger.pickle').read_bytes())
out = ['start\tsize\tbefore\tunwind\tcompiled_record\tharness\tsymbol\tliteral_bytes']
for r in csv.DictReader(open(PACKET / 'join.tsv'), delimiter='\t'):
    if r['unwind'] == 'equal':
        continue
    for ident, (why, h, sym, lit) in sorted(rows.get(int(r['start'], 16), {}).items()):
        out.append('\t'.join([r['start'], r['size'], r['unwind'], why, ident[:16], harnesses[h]['name'], sym, str(lit)]))
text = '\n'.join(out) + '\n'
print(text, end='')
if '--write' in sys.argv[1:]:
    (PACKET / 'supplement.tsv').write_text(text)
