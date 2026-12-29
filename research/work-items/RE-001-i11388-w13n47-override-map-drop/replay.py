#!/usr/bin/env python3
"""MIT. Read-only target interpretation and offline independently authored Rust."""
import hashlib,io,json,subprocess,sys,tempfile,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from x86_115 import Image,Machine,HEAP_BASE,RDI,RSI,RDX,Halt,EvidenceError
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A=0x2e8ac00; E=0x2e8afb9
sha=lambda b:hashlib.sha256(b).hexdigest()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def read(im,a,n):return im.blob[im.offset(a):im.offset(a)+n]
def object_body(path):
 elf=ELFFile(io.BytesIO(path.read_bytes()));sy=elf.get_section_by_name('.symtab')
 ss=[s for s in sy.iter_symbols() if 'drop_in_place' in s.name and 'BTreeMap' in s.name and s['st_size']]
 require(len(ss)==1,'one candidate');s=ss[0];idx=s['st_shndx'];a=s['st_value'];n=s['st_size'];rels=[]
 for sec in elf.iter_sections():
  if sec['sh_type']=='SHT_RELA' and sec['sh_info']==idx:
   table=elf.get_section(sec['sh_link'])
   for r in sec.iter_relocations():
    if a<=r['r_offset']<a+n:rels.append(dict(offset=r['r_offset']-a,type=r['r_info_type'],addend=r['r_addend'],symbol=table.get_symbol(r['r_info_sym']).name))
 return elf.get_section(idx).data()[a:a+n],rels

def fixture(shape,cap_mode):
 # Shape is (number of keys, children); only coherent balanced trees supplied.
 cursor=HEAP_BASE+0x1000; blocks=[]; tokens=[int(shape is not None)];total=0
 def node(s,parent=0,index=0):
  nonlocal cursor,total
  n,children=s;h=0 if not children else height(s);addr=cursor;cursor+=0x1000
  buf=bytearray(632 if h==0 else 728);struct.pack_into('<Q',buf,0x160,parent);struct.pack_into('<HH',buf,0x270,index,n)
  tokens.extend([addr,h,n]);total+=n
  for k in range(n):
   # Zero-capacity key is only used in a one-key fixture.
   cap=0 if cap_mode==0 else (1 if cap_mode==1 else [7,31,256,4096][(total+k)%4])
   ptr=cursor;cursor+=0x2000
   struct.pack_into('<QQQ',buf,0x168+24*k,cap,ptr,0 if cap==0 else 1)
   tokens.extend([cap,ptr])
  for k,ch in enumerate(children):struct.pack_into('<Q',buf,0x278+8*k,node(ch,addr,k))
  blocks.append((addr,buf));return addr
 def height(s):return 0 if not s[1] else 1+height(s[1][0])
 root=node(shape) if shape else 0;h=height(shape) if shape else 0
 return blocks,struct.pack('<QQQ',root,h,total),' '.join(map(str,tokens))

def trace(im,fx,patches=None):
 blocks,header,_=fx;m=Machine(im,patches);events=[];freed=set()
 m.memory.put_bytes(HEAP_BASE,header)
 for p,b in blocks:m.memory.put_bytes(p,b)
 def release(mm):
  row=(mm.regs[RDI],mm.regs[RSI],mm.regs[RDX]);require(row[0] not in freed,'double release');freed.add(row[0]);events.append(row)
 m.slots[0x64df4a0]=release
 # Register-held function pointers load this synthetic hook identity from the GOT.
 m.memory.statics[0x64df4a0]=0x64df4a0
 m.run(A,{RDI:HEAP_BASE})
 return events,sorted(m.seen)

class ObjectImage:
 """Ordinary x86 ELF relocation of independently compiled bytes for interpretation."""
 base=0x10000000
 def __init__(self,body,rel):
  self.blob=bytearray(body);self.slots={};self.bindings=[]
  for i,r in enumerate(rel):
   require(r['type'] in (2,9) and r['addend']==-4,'object relocation')
   address=0x20000000+8*i
   if r['type']==9:self.slots[address]=r['symbol']
   struct.pack_into('<i',self.blob,r['offset'],address+r['addend']-(self.base+r['offset']))
   self.bindings.append(dict(offset=r['offset'],address=hex(address),symbol=r['symbol'],type=r['type']))
 def offset(self,va):
  if not self.base<=va<self.base+len(self.blob):raise EvidenceError('outside candidate object')
  return va-self.base

def candidate_trace(obj,fx):
 blocks,header,_=fx;m=Machine(obj);events=[];m.memory.put_bytes(HEAP_BASE,header)
 for p,b in blocks:m.memory.put_bytes(p,b)
 def release(mm):events.append((mm.regs[RDI],mm.regs[RSI],mm.regs[RDX]))
 def panic(mm):raise Halt('candidate unwrap panic')
 for slot,name in obj.slots.items():
  m.memory.statics[slot]=slot
  m.slots[slot]=release if name=='release' else panic
 m.run(obj.base,{RDI:HEAP_BASE})
 return events

def main():
 inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
 for name,digest in inputs['files'].items():require(sha((ROOT/name).read_bytes())==digest,'input '+name)
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(sha(blob)==SHA,'target digest');im=Image(blob)
 require(im.exact_fde(A)==(A,E),'full FDE');body=read(im,A,E-A)
 require(sha(body)==inputs['body_sha256'],'body')
 cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True;ins=list(cs.disasm(body,A));require(sum(i.size for i in ins)==len(body),'complete decode')
 # Fresh binding of the private config cleanup to this previously unresolved callee.
 call=read(im,0x2e8a292,5);require(call[0]==0xe8 and 0x2e8a297+struct.unpack('<i',call[1:])[0]==A,'private cleanup call')
 require(im.relative()[0x64dfd80]==0x2e8a280,'private cleanup GOT')
 require(im.relative()[0x64e1408]==0x2e7c100,'private selector GOT')
 require(im.location(0x645a110,im.relative())==('z_forks/hyper-fork/src/client/connect/http.rs',494,21),'fork Location')
 require(read(im,0x2e7c141,4).hex()=='83792001','private config tag')
 for row in inputs['ownership_anchors']:
  require(read(im,int(row['va'],16),len(bytes.fromhex(row['hex']))).hex()==row['hex'],'ownership anchor '+row['va'])
 for row in inputs['fde_records']:
  require(im.exact_fde(int(row[0],16))==tuple(int(v,16) for v in row),'ownership FDE')
 version=subprocess.check_output(['rustc','--version'],text=True).strip();require(version=='rustc 1.95.0 (59807616e 2026-04-14)','compiler')
 result={'target_sha256':SHA,'fde':[hex(A),hex(E)],'tools':{'rustc':version},'target_hex':body.hex(),'target_disassembly':[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins]}
 with tempfile.TemporaryDirectory(prefix='w47-',dir=P) as temp:
  d=Path(temp);objects=[]
  for i in range(2):
   o=d/f'candidate{i}.o'
   subprocess.run(['rustc','--crate-name','override_map','--edition=2021','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','llvm-args=--inline-threshold=600',str(P/'model.rs'),'-o',str(o)],check=True)
   objects.append(object_body(o))
  require(objects[0]==objects[1],'two builds')
  candidate,rel=objects[0];obj=ObjectImage(candidate,rel);result['candidate_link_bindings']=obj.bindings;require(len(candidate)!=len(body),'retain negative full-extent result')
  result['comparison']={'mode':'extent-mismatch','target_length':len(body),'candidate_length':len(candidate),'candidate_hex':candidate.hex(),'relocations':rel,'masks':[],'equal':False}
  subprocess.run(['rustc','--edition=2021','-C','opt-level=2',str(P/'oracle.rs'),'-o',str(d/'oracle')],check=True)
  leaf=lambda n:(n,[])
  cases=[('null',None,1),('allocated_empty',leaf(0),1),('zero_capacity_key',leaf(1),0)]
  cases += [(f'leaf_{n}_cap{c}',leaf(n),c) for n in [1,2,5,6,10,11] for c in [1,2]]
  cases += [(f'height1_{n}_cap{c}',(n,[leaf(5+k%7) for k in range(n+1)]),c) for n in [1,2,5,11] for c in [1,2]]
  cases += [('height2',(1,[(5,[leaf(5) for _ in range(6)]),(5,[leaf(6) for _ in range(6)])]),2)]
  rows=[];seen=set();fixtures=[]
  for name,shape,cap in cases:
   fx=fixture(shape,cap);fixtures.append(fx)
   expected=[tuple(map(int,line.split())) for line in subprocess.check_output([str(d/'oracle')],input=fx[2],text=True).splitlines()]
   actual,vis=trace(im,fx);require(sorted(actual)==expected,'allocation ownership '+name);require(candidate_trace(obj,fx)==actual,'Rust vs target ordered trace '+name);seen.update(vis)
   rows.append({'name':name,'input':fx[2],'events':actual,'steps_visited':len(vis),'compiled_rust_trace_equal':True})
  result['cases']=rows;result['visited_instructions']=len(seen);result['decoded_instructions']=len(ins)
  controls=[]
  for at,value,label in [(0x2e8ac66,0x70,'key_capacity_offset'),(0x2e8ac7d,16,'key_pointer_offset'),(0x2e8af59,0x79,'leaf_allocation_size'),(0x2e8af28,0xd9,'internal_allocation_size'),(0x2e8ac95,0xc3,'remaining_count_direction')]:
   caught=False
   for fx,row in zip(fixtures,rows):
    try:actual,_=trace(im,fx,{at:value});caught=sorted(actual)!=sorted(map(tuple,row['events']))
    except (ValueError,Halt,EvidenceError,NotImplementedError,IndexError):caught=True
    if caught:break
   require(caught,'control '+label);controls.append({'address':hex(at),'replacement':value,'name':label,'rejected':True})
  require(sha(body[:-1])!=inputs['body_sha256'] and sha(body+b'\xcc')!=inputs['body_sha256'],'extent controls')
  bad=(P/'model.rs').read_text(encoding="utf-8").replace('BTreeMap<String,SocketAddr>','BTreeMap<String,[u8;16]>')
  (d/'wrong.rs').write_text(bad, encoding="utf-8")
  subprocess.run(['rustc','--crate-name','wrong_map','--edition=2021','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','llvm-args=--inline-threshold=600',str(d/'wrong.rs'),'-o',str(d/'wrong.o')],check=True,capture_output=True)
  wrong,wr=object_body(d/'wrong.o');wrong_obj=ObjectImage(wrong,wr);caught=False
  for fx,row in zip(fixtures,rows):
   try:caught=candidate_trace(wrong_obj,fx)!=list(map(tuple,row['events']))
   except (ValueError,Halt,EvidenceError,NotImplementedError,IndexError):caught=True
   if caught:break
  require(caught,'wrong Rust value layout')
  result['wrong_rust_candidate']={'body_hex':wrong.hex(),'length':len(wrong),'rejected':caught,'relocations':wr}
  result['controls']=controls+['shortened_body_rejected','extended_body_rejected','wrong_Rust_value_layout_rejected']
 result=json.loads(json.dumps(result))
 if (P/'observations.json').exists():require(json.loads((P/'observations.json').read_text(encoding="utf-8"))==result,'saved observations')
 else:(P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
 print(f'PASS {len(result["cases"])} ownership fixtures; {len(result["controls"])} corruption controls; two identical builds; complete candidate mismatch {len(body)} vs {len(candidate)} bytes')
if __name__=='__main__':main()
