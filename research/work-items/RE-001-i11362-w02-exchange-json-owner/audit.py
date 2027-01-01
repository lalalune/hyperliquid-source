#!/usr/bin/env python3
"""MIT. Read-only audit of recorded origin/main; no networking or checkout changes."""
import hashlib,json,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
REV='73554a0fc5dfef8d45202e6e06b6f009c626c443'
RANGES={0x1d7f620:0x1d9243f,0x1f2bd40:0x1f2f2ae,0x2baba10:0x2bac577}
def show(path):return subprocess.check_output(['git','show',REV+':'+path],cwd=ROOT)
r=json.loads(show('research/byte-windows.json'))
rows=list(r['windows']); hashes={}
for path in ['research/byte-windows.json']+r['shards']:
    raw=show(path); hashes[path]=hashlib.sha256(raw).hexdigest()
    if path!='research/byte-windows.json':
        d=json.loads(raw);rows.extend(d if isinstance(d,list) else d['windows'])
hits={hex(st):[] for st in RANGES}
for row in rows:
    if row.get('target')!='node115':continue
    for st,en in RANGES.items():
        if row['start']<en and st<row['end']:
            hits[hex(st)].append({k:row[k] for k in ['id','component','start','end','dependency'] if k in row})
result={'reference_commit':REV,'registry_file_hashes':hashes,'registry_windows_scanned':len(rows),'overlapping_windows':hits}
out=json.dumps(result,indent=2,sort_keys=True)+'\n'
if '--write' in sys.argv:(HERE/'registry-audit.json').write_text(out)
else:assert (HERE/'registry-audit.json').read_text()==out
print(json.dumps({'status':'PASS','revision':REV,'overlapping_windows':hits}, sort_keys=True))
