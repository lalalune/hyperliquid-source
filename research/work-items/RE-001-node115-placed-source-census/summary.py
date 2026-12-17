#!/usr/bin/env python3
"""Print the per-component table and the withdrawal arithmetic from census.json."""
import json
from pathlib import Path

r = json.loads(Path(__file__).with_name('census.json').read_text())['rows']


def merged(prefix):
    t = {}
    for m in ('placed', 'linked'):
        for k, v in r.get(prefix + '|' + m, {}).items():
            t[k] = t.get(k, 0) + v
    return t


cols = ('windows', 'bytes', 'raw_equal_bytes', 'no_unplaced_fallback_windows', 'no_unplaced_fallback_bytes',
        'fallback_verified_windows', 'fallback_verified_current_raw_equal_bytes', 'fallback_raw_equal_bytes')
print('scope', *cols, 'unplaced_bytes')
for p in ['total', 'first-party', 'dependency'] + sorted({k.split('|')[0] for k in r if k.startswith('component:')}):
    t = merged(p)
    print(p, *(t.get(c, 0) for c in cols), r.get(p + '|unplaced', {}).get('bytes', 0))
for p in ('total', 'first-party', 'dependency'):
    t = merged(p)
    loss = t['raw_equal_bytes'] - t.get('fallback_raw_equal_bytes', 0)
    print(p, 'raw-equal bytes that depend on placement (current minus unplaced fallback):', loss,
          'of which in windows without fallback:', t['raw_equal_bytes'] - t.get('fallback_verified_current_raw_equal_bytes', 0)
          - t.get('fallback_unverifiable_current_raw_equal_bytes', 0))
