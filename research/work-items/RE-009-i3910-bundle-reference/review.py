"""Run the existing #3910 referent classifier on just the core guard, without updating the index."""
from pathlib import Path
import sys
import json
import hashlib

BASE = Path('research/work-items/RE-009-i3910-storage-reference-check')
sys.path.insert(0, str(BASE))
import refs
from verify import check, summary

target = refs.Target()
library = refs.placer.library()
rows = refs.windows(Path(sys.argv[1]), target, [0x5a007c0], library)
row, = rows
row.pop('body')
row['harness'] = 'bundle-reference'
check(target, row)
print('reference-check classifier', summary([row]))
for field in row['fields']:
    if field['class'] not in refs.SAME or field['offset'] in (90,149,258,323,457,703,710):
        print(hex(field['offset']),field['class'],field['to'])
raw = (json.dumps(row, indent=2, sort_keys=True)+'\n').encode()
print(hashlib.sha256(raw).hexdigest(), 'review.json')
Path(sys.argv[2]).write_bytes(raw)
