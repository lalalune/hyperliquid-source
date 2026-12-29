#!/usr/bin/env python3
"""MIT. Offline static full-FDE peer and independently compiled candidate audit."""
import argparse,hashlib,importlib.util,json,sys,subprocess
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
P=Path(__file__).resolve().parent; R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from fde_extents import eh_frame_records
from elf_index import sections
from byte_progress import load_registry
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b):return hashlib.sha256(b).hexdigest()
def load():
 d=(R/'artifacts/node/115/hl-node').read_bytes();assert sha(d)==SHA
 ss=sections(d);text=next(s for s in ss if s['name']=='.text')
 _,fs=eh_frame_records(d,ss)
 fs={f['start']:f for f in fs if text['address']<=f['start']<f['end']<=text['address']+text['size']}
 def body(a):
  f=fs[a];o=text['offset']+a-text['address'];return d[o:o+f['end']-a]
 return d,fs,body
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def norm(b,a):
 ins=list(md.disasm(b,a));assert sum(i.size for i in ins)==len(b)
 n=bytearray(b);refs=[];boundaries={i.address for i in ins}
 for i in ins:
  off=i.address-a
  for op in i.operands:
   if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
    o=off+i.disp_offset;z=i.disp_size
    refs.append({'offset':o,'size':z,'instruction':off,'kind':'rip-memory','target':hex(i.address+i.size+op.mem.disp)})
    n[o:o+z]=bytes(z)
   elif op.type==X86_OP_IMM and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)):
    if a<=op.imm<a+len(b):assert op.imm in boundaries
    else:
     o=off+i.imm_offset;z=i.imm_size
     refs.append({'offset':o,'size':z,'instruction':off,'kind':'external-control','target':hex(op.imm)})
     n[o:o+z]=bytes(z)
 return bytes(n),refs,len(ins)
def measure():
 d,fs,body=load(); reg=load_registry(R)
 occupied=[(w['start'],w['end']) for w in reg['windows'] if w.get('target')=='node115']
 anchors=[0x2608420,0x2558880,0x252d310];groups=[]
 for anchor in anchors:
  b=body(anchor);n,ref,count=norm(b,anchor);matches=[];denom=0
  for a,f in fs.items():
   if f['end']-a!=len(b):continue
   denom+=1;v=body(a);nn,rr,cc=norm(v,a)
   if nn==n:
    assert [(r['offset'],r['size'],r['kind']) for r in ref]==[(r['offset'],r['size'],r['kind']) for r in rr]
    matches.append({'start':hex(a),'end':hex(f['end']),'fde':hex(f['fde']),'sha256':sha(v),'raw_equal_bytes':sum(x==y for x,y in zip(b,v)), 'instruction_count':cc,'overlaps_registry':any(x<f['end'] and a<y for x,y in occupied),'references':rr})
  # Changed non-address opcode must never survive normalization.
  bad=bytearray(b);bad[0]^=1;assert norm(bytes(bad),anchor)[0]!=n
  try: norm(b[:-1],anchor)
  except AssertionError: pass
  else: raise AssertionError('truncated final instruction accepted')
  groups.append({'anchor':hex(anchor),'length':len(b),'same_length_fde_denominator':denom,'normalized_sha256':sha(n),'matches':sorted(matches,key=lambda r:int(r['start'],16))})
 candidates=json.loads((P/'candidates.json').read_text(encoding="utf-8"));out=[]
 for row in candidates:
  b=bytes.fromhex(row['hex']);mask={i for off,kind,add in row['relocations'] for i in range(off,off+4)}
  assert all(kind in (2,4,9,41,42) for off,kind,add in row['relocations'])
  best=None;matches=[];denom=0
  for a,f in fs.items():
   if f['end']-a!=len(b):continue
   denom+=1;v=body(a)
   diff=sum(x!=y for i,(x,y) in enumerate(zip(b,v)) if i not in mask)
   if best is None or diff<best['differences']:best={'start':hex(a),'differences':diff}
   if diff==0:matches.append(hex(a))
  out.append({'symbol':row['symbol'],'length':len(b),'sha256':sha(b),'same_length_fde_denominator':denom,'best':best,'matches':matches})
 return {'target_sha256':SHA,'groups':groups,'candidate_results':out,'controls':{'changed_first_opcode_rejected':3,'short_extent_rejected':3},'source_match_count':sum(len(x['matches']) for x in out)}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
 result=measure();s=json.dumps(result,indent=2)+'\n'
 if args.write:(P/'measurements.json').write_text(s, encoding="utf-8")
 else:assert json.loads((P/'measurements.json').read_text(encoding="utf-8"))==result
 print(json.dumps({'peer_counts':[len(g['matches']) for g in result['groups']],'source_match_count':result['source_match_count'],'controls':result['controls']},sort_keys=True))
if __name__=='__main__':main()
