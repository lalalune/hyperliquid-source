#!/usr/bin/env python3
"""Keep only the census windows listed in plan.json 'select' and rebuild bodies.bin to match.

census.py --write records every unregistered function of the build that is equal outside relocations. This
packet credits only the two reviewed shapes; the other functions (drop glue, core/alloc generics) are left out
because their harness type names were not checked against #115.
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
doc = json.loads((HERE / 'census.json').read_text())
pool = (HERE / 'bodies.bin').read_bytes()
sel = {int(a, 16) for v in json.loads((HERE / 'plan.json').read_text())['select'].values() for a in v}
new, where, kept = bytearray(), {}, []
for w in doc['windows']:
    if w['start'] not in sel:
        continue
    body = pool[w['offset']:w['offset'] + w['end'] - w['start']]
    assert hashlib.sha256(body).hexdigest() == w['body_sha256']
    if body not in where:
        where[body] = len(new)
        new += body
    w['offset'] = where[body]
    kept.append(w)
assert len(kept) == len(sel), (len(kept), len(sel))
doc['not_selected']['outside plan select (not reviewed here)'] = len(doc['windows']) - len(kept)
doc.update(windows=kept, windows_total=len(kept), bytes_total=sum(w['end'] - w['start'] for w in kept),
           raw_equal_bytes=sum(w['raw_equal_bytes'] for w in kept), unique_bodies=len(where))
(HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
(HERE / 'bodies.bin').write_bytes(new)
print('kept', len(kept), 'bytes', doc['bytes_total'], 'raw equal', doc['raw_equal_bytes'],
      'unique bodies', len(where), 'dropped', doc['not_selected'])
