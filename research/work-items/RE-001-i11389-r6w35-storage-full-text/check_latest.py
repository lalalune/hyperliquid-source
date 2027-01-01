#!/usr/bin/env python3
"""MIT. Read-only registry and changed-packet overlap check at a pinned Git commit."""
import pathlib,subprocess,json,sys,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[3]; HERE=pathlib.Path(__file__).resolve().parent
BASE='9228a69fadf2d3badc918016d2f1c26ffce01662'
REV='64564708bab3fe3c5bb8cc6cc329f8e61086ec6f'
def git(*a): return subprocess.check_output(['git',*a],cwd=ROOT)
def doc(p): return json.loads(git('show',REV+':'+p))
d=doc('research/byte-windows.json'); rows=d['windows']; hashes={}
for p in d.get('shards',[]):
 b=git('show',REV+':'+p); hashes[p]=hashlib.sha256(b).hexdigest(); rows+=json.loads(b)['windows']
hits=[{'id':r['id'],'start':r['start'],'end':r['end']} for r in rows if r.get('target')=='node115' and r['start']<0x16a22d7 and r['end']>0x16a22c0]
changed=git('diff','--name-only',BASE,REV,'--','research/work-items').decode().splitlines()
prior=[]
for p in changed:
 if not p.endswith('.json'): continue
 try: v=doc(p)
 except subprocess.CalledProcessError: continue
 def scan(v,path=''):
  if isinstance(v,dict):
   if v.get('start',v.get('start_va')) in (0x16a22c0,'0x16a22c0') and v.get('source_body_sha256'): prior.append([p,path])
   for k,w in v.items():scan(w,path+'/'+k)
  elif isinstance(v,list):
   for i,w in enumerate(v):scan(w,path+'/'+str(i))
 scan(v)
result={'base':BASE,'reviewed_origin_main':REV,'registry_windows':len(rows),'registry_shard_hashes':hashes,'new_thunk_registry_overlaps':hits,'changed_packet_source_comparisons':prior}
# Preserve positive occupancy findings; they reject incremental credit.
if '--write' in sys.argv:(HERE/'latest-main.json').write_text(json.dumps(result,indent=2, sort_keys=True)+'\n')
else: assert result==json.loads((HERE/'latest-main.json').read_text())
print(json.dumps({k:v for k,v in result.items() if k!='registry_shard_hashes'},indent=2, sort_keys=True))
