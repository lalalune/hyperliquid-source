import sys,hashlib,runpy,collections,pathlib,json
from pathlib import Path
sys.path.insert(0,'tools')
import byte_progress
reg = byte_progress.load_registry(Path.cwd())
pins=reg['evidence_sha256']
cache={}
def load(path):
 if path not in cache:
  data=Path(path).read_bytes()
  assert pins[path]==hashlib.sha256(data).hexdigest(),path
  cache[path]=json.loads(data)
 return cache[path]
from elf_index import sections
from fde_extents import eh_frame_records
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=Path('artifacts/node/115/hl-node').read_bytes()
assert sha(blob)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('Linux x86-64 node 115',sha(blob))
secs=sections(blob)
sec=next(s for s in secs if s['name']=='.text')
shift=sec['offset']-sec['address']
fdes={e['start']:e for e in eh_frame_records(blob,secs)[1]}
seen={}
def check(w,r,doc):
 a=w['start'];b=w['end'];s=w['source'];p=Path(s["path"]);sb=p.read_bytes()
 assert sha(sb)==pins[str(p)]
 body=sb[s["offset"]:s["offset"]+b-a]
 target=blob[a+shift:b+shift]
 assert fdes[a]["end"]==b
 assert sha(target)==w["target_body_sha256"]
 assert sha(body)==s["body_sha256"]==doc["source_body_sha256"]
 assert b-a==len(body)==len(target)
 slots=set()
 for f in doc[r["pointer"][-1]]:
  i=f["offset"];assert f["width"]==4 and 0<=i<=len(body)-4 and slots.isdisjoint(range(i,i+4))
  slots.update(range(i,i+4))
 assert all(i in slots or x==y for i,(x,y) in enumerate(zip(body,target)))
 if a not in seen:
  bad=bytearray(target);bad[next(i for i in range(len(body)) if i not in slots)]^=1
  assert any(i not in slots and x!=y for i,(x,y) in enumerate(zip(body,bad)))
  seen[a]=(b-a,len(slots)//4,sum(x==y for x,y in zip(body,target)))
  print(hex(a),hex(b),r["pointer"],"raw",seen[a][2],"fields",len(slots)//4,"outside",len(body)-len(slots),"bitflip rejected")
for packet in sys.argv[1:]:
 env=runpy.run_path(packet+'/rebuild.py'); n=collections.Counter()
 for w in reg['windows']:
  if w.get('comparison_mode','offset-aligned')!='offset-aligned':continue
  orig=env['unwrap_original_census_window'](w);ev=orig.get('evidence','')
  r=orig.get('relocations')
  if not r or ev.split('/')[-2:-1]==[] or ev.split('/')[-2] not in env['ELIGIBLE_CENSUS_NAMES'] or ev==r['path']:continue
  doc=load(r['path'])
  for key in r['pointer'][:-1]:doc=doc[key]
  rr=doc[r['pointer'][-1]]
  if not rr:continue
  check(orig,r,doc)
  n[ev,r['path']]+=1

 print(packet,len(n),sum(n.values()))
 for paths,count in n.most_common(8):print(count,*paths)
print("Distinct FDEs",len(seen),"bytes fields raw",list(map(sum,zip(*seen.values()))))
