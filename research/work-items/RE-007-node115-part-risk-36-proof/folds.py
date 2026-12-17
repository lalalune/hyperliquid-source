"""Isolate the pre-existing LLVM anonymous label drift in the two left folds."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-007-alt-margin-table-compare')
import rebuild

built = rebuild.build(Path('work/r36/rebuild'))
fresh = rebuild.measure(built, rebuild.NODE.read_bytes())
saved = json.loads((rebuild.HERE / 'comparison.json').read_text())
for new, old in zip(fresh['records'], saved['records'], strict=True):
    for a, b in zip(new['linked'], old['linked'], strict=True):
        if a['symbol'] != b['symbol']:
            if not all('anon.' in field['symbol'] for field in (a, b)):
                raise ValueError('non-anonymous symbol changed')
            print(hex(new['start']), a['offset'], b['symbol'], '->', a['symbol'])
            a['symbol'] = b['symbol']
if fresh != saved or b''.join(body for body, _ in built) != (rebuild.HERE / 'bodies.bin').read_bytes():
    raise ValueError('rebuilt fold content changed')
print('Both 481-byte compiler bodies equal saved objects. Target relocation checks passed.')
