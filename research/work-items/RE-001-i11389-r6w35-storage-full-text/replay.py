#!/usr/bin/env python3
"""MIT. Static full-.text rematch of retained storage harness compiler bodies."""
import sys, pathlib, importlib.util, json, hashlib, collections, subprocess, struct
sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[3]
HERE = pathlib.Path(__file__).resolve().parent
BASE = ROOT/'research/work-items/RE-009-i3910-storage-residual-rebuilds'
sys.path.insert(0,str(ROOT/'tools'))
from byte_progress import load_registry, compare
spec=importlib.util.spec_from_file_location('storage_census',BASE/'census.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
sha=lambda b:hashlib.sha256(b).hexdigest()
data=(ROOT/m.TARGET).read_bytes(); assert sha(data)==m.TARGET_SHA256
old=json.loads((BASE/'census.json').read_text(encoding="utf-8")); bodies=(BASE/'bodies.bin').read_bytes()
assert sha(bodies)==old['bodies_sha256']
text,locations,fdes,ends=m.load_node115_elf(data)
BASE_REV='9228a69fadf2d3badc918016d2f1c26ffce01662'
def pinned_registry(_):
 def read(p): return json.loads(subprocess.check_output(['git','show',BASE_REV+':'+p],cwd=ROOT))
 d=read('research/byte-windows.json')
 for p in d.get('shards',[]): d['windows'].extend(read(p)['windows'])
 return d
pinned=pinned_registry(ROOT)
m.load_registry=lambda _: pinned
registry=pinned['windows']
occupied=sorted((r['start'],r['end']) for r in registry if r.get('target')=='node115')
merged=[]
for s,e in occupied:
 if merged and s<=merged[-1][1]: merged[-1]=(merged[-1][0],max(e,merged[-1][1]))
 else: merged.append((s,e))
got=m.got_targets(data); labels=m.registered_labels()
bylen=collections.defaultdict(list)
for s,e in sorted(ends.items()): bylen[e-s].append((s,e))
rows=[]; counts=collections.Counter(); controls=[]; seen=set(); rejected_small=[]
for r in old['records']:
 b=bodies[r['source_offset']:r['source_offset']+r['source_body_len']]
 assert sha(b)==r['source_body_sha256']
 # Avoid duplicate source bodies (the two io::Error thunks are identical).
 if sha(b) in seen: continue
 seen.add(sha(b))
 rels=r['relocations']
 for s,e in bylen[len(b)]:
  counts['same_extent_pairs']+=1
  off=text['offset']+s-text['address']; target=data[off:off+len(b)]
  adj=m.resolve_relocations(b,target,rels)
  if adj is None: counts['relaxation_reject']+=1; continue
  result=compare(b,target,adj)
  if not result['relocation_qualified']: counts['byte_reject']+=1; continue
  locs=m.check_location_proof(data,text,locations,s,adj)
  if locs is None: counts['location_reject']+=1; continue
  bindings=[]; bound=True
  for rel in adj:
   original=next((q for q in r['bindings'] if q['offset']==rel['offset']),None)
   if original is None: bound=False; continue
   dest=m.binding_destination(data,text,s,rel)
   label=m.label_bound(original['symbol'],dest,got,labels)
   bindings.append({'offset':rel['offset'],'symbol':original['symbol'],'destination':dest,'resolved_destination':got.get(dest,dest),'matching_label':label})
   if label is None: bound=False
  if len(b)<48 and not bound:
   counts['small_binding_reject']+=1
   if len(rejected_small)<6: rejected_small.append({'start':s,'source_id':r['id'],'bindings':bindings})
   continue
  status='registered_overlap' if m.overlaps_any(merged,s,e) else 'unregistered'
  counts[status]+=1
  row={'start':s,'end':e,'bytes':len(b),'status':status,'source_id':r['id'],'source_symbol':r['source_symbol'],'source_body_sha256':sha(b),'target_body_sha256':sha(target),'raw_equal_bytes':result['raw_equal_bytes'],'raw_equal':result['raw_equal'],'relocations':adj,'bindings':bindings,'locations':locs}
  rows.append(row)
  if status=='unregistered':
   # Exercise each byte not covered by an object relocation. These mutations are
   # comparator controls only, never written into a reconstructed object.
   masked={i for q in adj for i in range(q['offset'],q['offset']+q['width'])}
   checks=0
   for i in range(len(b)):
    if i in masked: continue
    corrupt=bytearray(target); corrupt[i]^=1
    if not compare(b,bytes(corrupt),adj)['relocation_qualified']: checks+=1
   # Exact-extent and wrong-callee controls for the newly found small thunk.
   if len(b)<48:
    try: compare(b,target[:-1],adj)
    except (ValueError,AssertionError): extent_rejected=True
    else: extent_rejected=False
    assert extent_rejected
    wrong=bytearray(target)
    q=adj[0]
    struct.pack_into('<i',wrong,q['offset'],0)
    assert compare(b,bytes(wrong),adj)['relocation_qualified']
    wrong_dest=s+q['offset']-q['addend']
    assert m.label_bound(bindings[0]['symbol'],wrong_dest,got,labels) is None
   controls.append({'start':s,'source_body_sha256':sha(b),'unmasked_single_byte_rejected':checks,'unmasked_single_byte_tested':len(b)-len(masked),'exact_extent_and_wrong_callee_controls':len(b)<48})
# Check compiled comparisons in other packets; a disassembly-only callee is
# evidence of discovery, not a previous source comparison.
prior=[]
baseline_paths=subprocess.check_output(['git','ls-tree','-r','--name-only',BASE_REV,'--','research/work-items'],cwd=ROOT,text=True).splitlines()
changed_paths=set(subprocess.check_output(['git','diff','--name-only',BASE_REV,'--','research/work-items'],cwd=ROOT,text=True).splitlines())
for name in baseline_paths:
 if not name.endswith('.json') or len(pathlib.Path(name).parts)!=4: continue
 p=ROOT/name
 raw=(subprocess.check_output(['git','show',BASE_REV+':'+name],cwd=ROOT,text=True) if name in changed_paths or not p.exists() else p.read_text(encoding="utf-8"))
 pending=[r for r in rows if r['status']=='unregistered']
 if not any(str(r['start']) in raw or hex(r['start']) in raw for r in pending): continue
 try: doc=json.loads(raw)
 except ValueError: continue
 def visit(v,path=''):
  if isinstance(v,dict):
   for r in pending:
    if v.get('start',v.get('start_va')) in (r['start'],hex(r['start'])) and v.get('end',v.get('end_va')) in (r['end'],hex(r['end'])) and v.get('source_body_sha256'):
     prior.append({'start':r['start'],'packet':str(p.relative_to(ROOT)),'record':path,'source_body_sha256':v['source_body_sha256']})
   for k,w in v.items(): visit(w,path+'/'+k)
  elif isinstance(v,list):
   for i,w in enumerate(v): visit(w,path+'/'+str(i))
 visit(doc)
for r in rows:
 if r['status']=='unregistered' and any(p['start']==r['start'] for p in prior):
  r['status']='prior_packet_comparison'; counts['unregistered']-=1; counts['prior_packet_comparison']+=1
summary={'target_sha256':sha(data),'baseline_commit':BASE_REV,'source_census_sha256':sha((BASE/'census.json').read_bytes()),'source_bodies_sha256':sha(bodies),'text':text,'text_fdes':len(ends),'counts':dict(counts),'new_windows':sum(x['status']=='unregistered' for x in rows),'new_bytes':sum(x['bytes'] for x in rows if x['status']=='unregistered'),'unique_retained_templates':len(seen),'records':rows,'controls':controls,'prior_comparisons':prior,'rejected_small_examples':rejected_small}
if '--write' in sys.argv:
 (HERE/'measurements.json').write_text(json.dumps(summary,indent=2)+'\n', encoding="utf-8")
else:
 expected=json.loads((HERE/'measurements.json').read_text(encoding="utf-8"))
 summary['baseline_commit']=expected['baseline_commit']
 assert summary==expected,'measurements differ'
print(json.dumps({k:v for k,v in summary.items() if k not in ('records','controls','text','prior_comparisons','rejected_small_examples')},indent=2))
for r in rows:
 if r['status']=='unregistered': print(hex(r['start']),r['bytes'],r['source_symbol'])

subprocess.run([sys.executable,'-B',str(HERE/'check_latest.py')],cwd=ROOT,check=True)
