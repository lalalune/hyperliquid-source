#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""No-argument, offline static interpretation and fresh Rust wrapper comparison."""
import hashlib,io,json,subprocess,sys,tempfile,struct
from pathlib import Path
sys.dont_write_bytecode=True
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import x86_115 as X
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
START,END=0x232b9b0,0x232ba98
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
B=X.HEAP_BASE; OUT,VAL,DATA,OTHER=B+0x100,B+0x200,B+0x400,B+0x600
PAYLOAD=[0x1122334455667788,0x8877665544332211,0xfedcba9876543210]
def sha(b):return hashlib.sha256(b).hexdigest()
def command(args,**kw):
 p=subprocess.run(list(map(str,args)),capture_output=True,text=True,check=True,**kw);return p.stdout
class Boundary(Exception):pass

def interpret(image,case,patches=None):
 mode,a,b,c,d=case; m=X.Machine(image,patches=patches); events=[]; m.real=frozenset([0x2cd8270]);m.memory.put_bytes(VAL,bytes([a,b]));m.memory.put_bytes(OUT,b'\xa5'*32)
 def alloc(q):
  n=q.regs[X.RDI];events.append(f'alloc:{n}');assert n==3;q.regs[X.RAX]=0 if mode==4 else DATA
 def oom(q):
  events.append(f'oom:{q.regs[X.RDI]}:{q.regs[X.RSI]}');raise Boundary()
 def free(q):
  ptr,n,al=(q.regs[r] for r in [X.RDI,X.RSI,X.RDX]);events.append(f'free:{1 if ptr==DATA else 2 if ptr==OTHER else 0}:{n}:{al}')
 def writer(q):
  dest,ref,enc=(q.regs[r] for r in [X.RDI,X.RSI,X.RDX]);value=q.memory.read(ref,8)
  assert q.memory.bytes_at(value,2)==bytes([a,b]);assert q.memory.read(enc+24,8)==DATA
  events.append(f'write:{a}:{b}:{q.memory.read(enc,8)}:{q.memory.read(enc+8,8)}:{q.memory.read(enc+16,8)}:{q.memory.read(enc+32,8)}')
  if mode==3:q.memory.write(enc+16,8,11);q.memory.write(enc+24,8,OTHER)
  if mode==5:q.memory.write(enc+16,8,0)
  if mode==2:
   # A real unwinder is excluded. Validate cleanup separately from its landing-pad entry.
   raise Boundary()
  q.memory.put_bytes(dest,struct.pack('<QQQQ',a%8,*PAYLOAD));q.regs[X.RAX]=dest
 # Actual child for normal operation; record its arguments at direct call boundary
 if mode==0:
  class Actual(X.Machine):
   def step(self,row):
    if row.va==0x232ba08:
     enc=self.regs[X.RDX];events.append(f'write:{a}:{b}:{self.memory.read(enc,8)}:{self.memory.read(enc+8,8)}:{self.memory.read(enc+16,8)}:{self.memory.read(enc+32,8)}')
    return super().step(row)
  m=Actual(image,patches=patches);m.real=frozenset([0x2cd8270]);m.memory.put_bytes(VAL,bytes([a,b]));m.memory.put_bytes(OUT,b'\xa5'*32)
 else:m.real=frozenset();m.calls[0x2cd8270]=writer
 for slot,fn in [(0x64df480,alloc),(0x64df498,oom),(0x64df4a0,free)]:m.memory.statics[slot]=image.relative()[slot];m.slots[image.relative()[slot]]=fn
 try:m.run(START,{X.RDI:OUT,X.RSI:VAL,X.RDX:c,X.RCX:d})
 except Boundary:
  if mode==2:
   # Snapshot is at the throwing call, where RSP equals the wrapper's frame base.
   rsp=m.regs[X.RSP]+8
   m.regs[X.RSP]=rsp
   m.calls[0x63f0a50]=lambda q: (_ for _ in ()).throw(Boundary())
   try:
    m.regs[X.RAX]=0x123456;pc=0x232ba76
    for _ in range(100):
     row=X.decode(m.read_code,pc);m.seen.add(pc);pc=m.step(row)
    raise AssertionError("cleanup did not reach unwind boundary")
   except Boundary:pass
  return 'panic|'+','.join(events)
 if mode==0:
  tag,cap,ptr,n=[m.memory.read(OUT+8*i,8) for i in range(4)];assert tag==8 and ptr==DATA
  result=f'ok:{cap}:{n}:{m.memory.bytes_at(ptr,n).hex()}'
 else:
  tag,*p=struct.unpack('<QQQQ',m.memory.bytes_at(OUT,32));result=f'err:{tag}:{p[0]:x}:{p[1]:x}:{p[2]:x}'
 return result+'|'+','.join(events)

def main():
 pins=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
 for name,digest in pins['files'].items():assert sha((ROOT/name).read_bytes())==digest,name
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==SHA
 image=X.Image(blob);assert image.exact_fde(START)==(START,END)
 target=blob[image.offset(START):image.offset(START)+END-START]
 records=json.loads((P/'static.json').read_text(encoding="utf-8"))
 for r in records['bodies']:
  a,e=int(r['start'],16),int(r['end'],16);assert image.exact_fde(a)==(a,e);assert sha(blob[image.offset(a):image.offset(a)+e-a])==r['sha256']
 for s,v in records['slots'].items():assert image.relative()[int(s,16)]==int(v,16)
 for r in records['callers']:
  a,e=int(r['start'],16),int(r['end'],16);assert image.exact_fde(a)==(a,e)
  decoded=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(blob[image.offset(a):image.offset(a)+e-a],a))
  ins=next(i for i in decoded if i.address==int(r['site'],16));assert ins.mnemonic=='call' and ins.op_str==hex(START)
 cases=[(0,a,b,c,d) for a in range(256) for b in [0,1] for c,d in [(0,0),(1,1000)]]
 cases += [(mode,tag,1,7,0xffffffffffffffff) for mode in [1,2,3,5] for tag in range(8)]
 cases += [(4,0,0,0,0)]
 expected=[interpret(image,c) for c in cases]
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='greeting-wrapper-',dir=ROOT/'work') as tmp:
  tmp=Path(tmp);comparisons=[]
  for opt in [0,3]:
   exe=tmp/f'check{opt}'
   command(['rustc','+1.95.0','--edition=2021',f'-Copt-level={opt}','-Coverflow-checks=yes',P/'driver.rs','-o',exe])
   actual=command([exe],input=''.join(' '.join(map(str,c))+'\n' for c in cases)).splitlines()
   assert len(actual)==len(expected)
   for case,a,e in zip(cases,actual,expected):assert a==e,(case,a,e)
   print(f'PASS opt{opt}: {len(cases)} native-instruction/Rust boundary comparisons')
  for i in range(2):
   obj=tmp/f'wrapper{i}.o';command(['rustc','+1.95.0','--edition=2021','--crate-name=candidate','--crate-type=lib','--emit=obj','-Copt-level=3','-Coverflow-checks=yes',P/'candidate.rs','-o',obj])
   elf=ELFFile(io.BytesIO(obj.read_bytes()));sec=elf.get_section_by_name('.text.greeting_owned');body=sec.data();relsec=elf.get_section_by_name('.rela.text.greeting_owned');symbols=elf.get_section(relsec['sh_link']);rels=[];mask=set()
   for r in relsec.iter_relocations():
    sym=symbols.get_symbol(r['r_info_sym']);name=sym.name or elf.get_section(sym['st_shndx']).name
    rels.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=name));mask.update(range(r['r_offset'],r['r_offset']+4))
   comparisons.append(dict(body=body.hex(),relocations=rels,unmasked_differences=[n for n,(a,b) in enumerate(zip(body,target)) if a!=b and n not in mask],length=len(body)))
  assert comparisons[0]==comparisons[1]
  frozen=json.loads((P/'comparison.json').read_text(encoding="utf-8"));assert comparisons[0]==frozen
  print(f"Compiler: complete {len(target)}-byte FDE / {len(body)}-byte Rust body; {len(frozen['unmasked_differences'])} non-relocation differences retained")
  source=(P/'candidate.rs').read_text(encoding="utf-8")
  mutations=[('allocation-size','allocate(3)','allocate(4)'),('release-predicate','self.capacity != 0','self.capacity == 0'),('error-payload','Err(e) => Err(e)','Err(_) => Err(Error::E0([0;3]))')]
  for name,old,new in mutations:
   assert source.count(old)==1
   directory=tmp/name;directory.mkdir()
   (directory/'candidate.rs').write_text(source.replace(old,new), encoding="utf-8")
   (directory/'driver.rs').write_bytes((P/'driver.rs').read_bytes())
   exe=directory/'check'
   command(['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes',directory/'driver.rs','-o',exe])
   actual=command([exe],input=''.join(' '.join(map(str,c))+'\n' for c in cases)).splitlines()
   assert len(actual)==len(expected) and actual!=expected,name
  print(f'PASS {len(mutations)} compiled wrapper corruption controls')
 # Mutations to executed instructions, not merely evidence digests.
 mutants=[('capacity',0x232b9c8,b'\x04',(0,1,1,0,0)),('success-tag',0x232ba2b,b'\x09',(0,1,0,0,0)),('skip-free',0x232ba4a,b'\xeb',(1,2,0,0,0)),('oom-size',0x232ba6c,b'\x04',(4,0,0,0,0))]
 for name,addr,new,case in mutants:
  baseline=interpret(image,case)
  try:mutant=interpret(image,case,{addr:new[0]})
  except (AssertionError,X.Halt,X.EvidenceError):mutant='rejected'
  assert mutant!=baseline,name
 print(f'PASS {len(mutants)} interpreted instruction corruption controls')
 print('PASS focused input hashes, FDEs, allocator bindings, caller instruction boundaries, repeated object builds')
 digest=sha(('\n'.join(expected)+'\n').encode());assert digest=='3b61deff94227025d23d20757c479df7a8dce225879e8bba0019f49fc9365193'
 print('Rows SHA256 '+digest)
if __name__=='__main__':main()
