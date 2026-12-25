"""Field-by-field comparison of the stored compiled record of 0x44ae810 with #115, and its registry import.

Run from the repository root. Static parsing only.
"""
import sys, json
from pathlib import Path
sys.path.insert(0, 'tools')
import unwind_compare_115 as u
import unwind_registry
t = u.load_target(); f = t.frame(0x44ae810)
r = json.loads(open('research/work-items/RE-002-i11364-unwind-sweep-vaults-deposit-core/records.jsonl').readline())['compiled']
c = bytes.fromhex(r['cfa'])
print('target   cfa', len(f['cfa']), 'B', f['cfa'].hex())
print('compiled cfa', len(c), 'B', c.hex())
print('cfa equal after trimming trailing DW_CFA_nop:', u.trimmed(c) == u.trimmed(f['cfa']))
for k in ('cie', 'lsda'):
    print(k, 'equal:', bytes.fromhex(r[k]) == f[k], len(f[k]), 'B')
print('personality equal:', r['personality'] == f['personality'], '| range equal:', r['range'] == f['range'])
rec = unwind_registry.import_ledgers(t, Path('.')).get(0x44ae810)
print('registry import 0x44ae810:', rec['result'], rec['evidence'])
