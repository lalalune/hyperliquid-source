"""Read-only check of the locally fetched main; does not fetch or write files."""
import json, subprocess
revision=subprocess.check_output(['git','rev-parse','origin/main'],text=True).strip()
windows=[];seen=set()
def load(p):
    assert p not in seen;seen.add(p)
    d=json.loads(subprocess.check_output(['git','show',revision+':'+p]))
    windows.extend(d['windows'])
    for s in d.get('shards',[]):load(s)
load('research/byte-windows.json')
rows=[]
for start,length in [(0x4de4a60,1594),(0x4ca3ca0,2267),(0x4ca3a30,313),(0x5b9b710,673),(0x51e06d0,938),(0x4dfc890,171)]:
    rows.append({'start':hex(start),'end':hex(start+length),'overlaps':[w['id'] for w in windows if w.get('target')=='node115' and w['start']<start+length and start<w['end']]})
print(json.dumps({'revision':revision,'registry_files':len(seen),'windows':len(windows),'ranges':rows},indent=2))
assert not rows[0]['overlaps'],rows[0]
