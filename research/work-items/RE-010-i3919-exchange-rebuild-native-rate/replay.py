#!/usr/bin/env python3
"""No required arguments. Never executes the captured artifact."""
import hashlib,json,pathlib,subprocess,tempfile,sys,shutil,math,struct,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
P=pathlib.Path(__file__).resolve().parent;ROOT=pathlib.Path.cwd()
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x44d8590,0x44d8a0f
record='--record' in sys.argv
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
def run(args,ok=True,input=None):
 p=subprocess.run(args,text=True,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
 if ok:assert p.returncode==0,(args,p.stdout,p.stderr)
 return p

def save(name,value):
 text=json.dumps(value,indent=2,sort_keys=True)+'\n'
 if record:(P/name).write_text(text, encoding="utf-8")
 else:assert (P/name).read_text(encoding="utf-8")==text,name
artifact=ROOT/'artifacts/node/115/hl-node'
if artifact.exists():
 assert hashlib.sha256(artifact.read_bytes()).hexdigest()==SHA
 with artifact.open('rb') as f:
  elf=ELFFile(f)
  def read(va,size):
   for seg in elf.iter_segments():
    if seg['p_type']=='PT_LOAD' and seg['p_vaddr']<=va and va+size<=seg['p_vaddr']+seg['p_filesz']:
     f.seek(seg['p_offset']+va-seg['p_vaddr']);return f.read(size)
   raise AssertionError(hex(va))
  body=read(START,END-START)
  ranges={(x['initial_location'],x['initial_location']+x['address_range']) for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
  assert (START,END) in ranges
  xrefs=[]
  text_section=elf.get_section_by_name('.text'); raw=text_section.data(); base=text_section['sh_addr']; pos=0
  while True:
   pos=raw.find(b'\xe8',pos)
   if pos<0:break
   if pos+5<=len(raw) and base+pos+5+struct.unpack_from('<i',raw,pos+1)[0]==START:
    owners=[(lo,hi) for lo,hi in ranges if lo<=base+pos<hi]
    for lo,hi in owners:
     if any(i.address==base+pos and i.mnemonic=='call' and i.op_str==hex(START) for i in md.disasm(read(lo,hi-lo),lo)):
      xrefs.append({'site':hex(base+pos),'fde':[hex(lo),hex(hi)],'bytes':raw[pos:pos+5].hex()})
   pos+=1
  bindings={};address_relocations=[]
  for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
   if r['r_addend']==START:address_relocations.append({'slot':hex(r['r_offset']),'type':r['r_info_type']})
   if r['r_offset'] in [0x64df620,0x64df6b8,0x64e0050]:bindings[hex(r['r_offset'])]={'type':r['r_info_type'],'target':hex(r['r_addend'])}
  constants={hex(a):read(a,n).hex() for a,n in [(0x459458,8),(0x459b50,8),(0x4559c0,16),(0x4592b0,8),(0x459a78,8),(0x4590d0,8),(0x459230,8)]}
  facts={'sha256':SHA,'fde':[hex(START),hex(END)],'bindings':bindings,'constants':constants,'incoming_direct_xrefs':xrefs,'address_relocations':address_relocations}
  save('target-facts.json',facts)
 if record:(P/'target.hex').write_text(body.hex()+'\n', encoding="utf-8")
 else:assert body.hex()==(P/'target.hex').read_text(encoding="utf-8").strip()
else:
 body=bytes.fromhex((P/'target.hex').read_text(encoding="utf-8"));facts=json.loads((P/'target-facts.json').read_text(encoding="utf-8"));assert facts['sha256']==SHA
 print('Isolated packet mode: retained body/data; full ELF authentication not repeated')
ins=list(md.disasm(body,START));assert sum(i.size for i in ins)==len(body)
# Bind full decoded instructions at independent control points, not only the digest.
checks={
0x44d85a9:('mov','r15, qword ptr [rdi + 0x120]'),
0x44d85b3:('neg','rax'),0x44d85d1:('movzx','edi, word ptr [rcx + 0x16a]'),
0x44d85f8:('cmp','r14, qword ptr [rcx + rsi*8 + 0x10]'),
0x44d8629:('mov','rcx, qword ptr [rcx + rsi*8 + 0x170]'),
0x44d863f:('call','0x45562e0'),0x44d864e:('cmp','rdx, qword ptr [rbx + 0x138]'),
0x44d865b:('add','rdx, qword ptr [rbx + 0x130]'),
0x44d8675:('shl','rdx, 5'),0x44d8694:('add','rcx, 0x48'),
0x44d86a1:('mov','rcx, qword ptr [rcx + 8]'),0x44d8709:('addsd','xmm0, qword ptr [rcx + rdx*8 + 0x38]'),
0x44d873d:('mov','r15, qword ptr [rbx + 0xa0]'),0x44d8785:('call','0x47172c0'),
0x44d8795:('call','0x3ed2810'),0x44d87ab:('cmp','rdx, r15'),
0x44d87c5:('mov','r15, qword ptr [rbx + 0xe8]'),
0x44d885e:('cvtsi2sd','xmm1, r13'),0x44d8863:('lea','rax, [rbx + 0x140]'),
0x44d8871:('divsd','xmm0, xmm1'),0x44d887e:('subsd','xmm4, xmm0'),
0x44d88c0:('minsd','xmm2, xmm1'),0x44d88c4:('maxsd','xmm1, xmm3'),
0x44d88d2:('maxsd','xmm2, xmm4'),0x44d88d6:('minsd','xmm1, xmm2'),
0x44d88de:('mov','r15, qword ptr [rbx + 0x58]'),
0x44d8966:('addsd','xmm0, xmm4'),0x44d896a:('mulsd','xmm0, xmm1'),
0x44d8983:('maxsd','xmm1, xmm0'),0x44d898f:('minsd','xmm0, xmm1')}
def validate(b):
 d={i.address:(i.mnemonic,i.op_str) for i in md.disasm(b,START)}
 for a,v in checks.items():assert d.get(a)==v,hex(a)
validate(body)
for a in checks:
 b=bytearray(body);b[a-START]=0x90
 try:validate(b)
 except AssertionError:pass
 else:raise AssertionError('mutation escaped')
expected_constants={0x459458:-0.0,0x459b50:0.0001,0x4592b0:1.0,0x459a78:-0.04,0x4590d0:0.04,0x459230:0.125}
def check_constants(constants):
 for a,v in expected_constants.items():assert constants[hex(a)]==struct.pack('<d',v).hex()
check_constants(facts['constants'])
for address in expected_constants:
 bad=dict(facts['constants']);bad[hex(address)]='ff'*8
 try:check_constants(bad)
 except AssertionError:pass
 else:raise AssertionError('constant corruption escaped')
assert bytes.fromhex(facts['constants']['0x4559c0'])[:8]==struct.pack('<Q',1<<63)
def check_bindings(bindings):
 for a,t in [('0x64df620','0x1680cbf'),('0x64df6b8','0x1680e80'),('0x64e0050','0x1688450')]:assert bindings[a]=={'type':8,'target':t}
check_bindings(facts['bindings'])
for address in facts['bindings']:
 bad=json.loads(json.dumps(facts['bindings']));bad[address]['target']='0x635de30'
 try:check_bindings(bad)
 except AssertionError:pass
 else:raise AssertionError('binding mutation escaped')
obs='\n'.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
if record:(P/'observations.tsv').write_text(obs, encoding="utf-8")
else:assert (P/'observations.tsv').read_text(encoding="utf-8")==obs
# Reference generates logical rows without native maps or physical indices.
def bits(x):return struct.pack('>d',x).hex()
def minimum(a,b):return a if a<b else b
def maximum(a,b):return a if a>b else b
lines=[]
for layout in range(6):
 for mode in range(4):
  for key in [1,42,43,99,2**64-1]:
   for n in [0,1,2,7,8,9,15,16,17]:
    for pattern in range(7):
     pools=[[-0.0],[0.001,-0.002],[1e16,1.0,-1e16],[float('inf')],[float('-inf')],[float('nan')],[0.04,-0.04,1e-310]]
     samples=[pools[pattern][i%len(pools[pattern])] for i in range(n)]
     base=[0.0001,-0.0,0.1,float('inf'),float('nan'),-0.01,0.5][pattern]
     bound=[0.0005,-0.0,-0.02,float('inf'),float('nan'),-1.0,1e-310][pattern]
     mult=[1.0,-1.0,0.0,2.0,float('inf'),float('nan'),0.125][pattern]
     present=layout<4 and n>0 and key in ([42] if layout==1 else [1,42,99])
     out='none'
     if present:
      override=(mode==2 or mode==1 and key==42 or mode==3 and key==1)
      b=base if override else 0.0001;m=mult if override else 1.0
      total=-0.0
      for x in samples:total+=x
      mean=total/n;corr=b-mean
      bound=bound if override else 0.0005
      if math.isfinite(bound) and math.isfinite(corr):
       low=minimum(bound,-bound);high=maximum(-bound,bound)
       corr=minimum(high,maximum(low,corr))
      result=(mean+corr)*m
      if math.isfinite(result):result=minimum(0.04,maximum(-0.04,result))
      out=bits(result*0.125)
     lines.append(' '.join([str(layout),str(mode),str(key),bits(base),bits(bound),bits(mult),out]+[bits(x) for x in samples]))
fixtures='\n'.join(lines)+'\n'
work=ROOT/'work';work.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='w20-rate-',dir=work) as td:
 t=pathlib.Path(td);compiler=run(['rustc','--version']).stdout.strip();assert compiler.startswith('rustc 1.95.0')
 def compile_obj(out):run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3',str(P/'recovery.rs'),'-o',str(out)])
 def extract(obj):
  with obj.open('rb') as f:
   e=ELFFile(f);s=e.get_section_by_name('.text.funding_native_rate');b=s.data();r=e.get_section_by_name('.rela.text.funding_native_rate');sy=e.get_section(r['sh_link']) if r else None
   return b,[{'offset':x['r_offset'],'type':x['r_info_type'],'addend':x['r_addend'],'symbol':sy.get_symbol(x['r_info_sym']).name or str(sy.get_symbol(x['r_info_sym'])['st_shndx'])} for x in r.iter_relocations()] if r else []
 compile_obj(t/'a.o');compile_obj(t/'b.o');code,relocs=extract(t/'a.o');assert (code,relocs)==extract(t/'b.o')
 if record:(P/'compiler.hex').write_text(code.hex()+'\n', encoding="utf-8")
 else:assert code.hex()==(P/'compiler.hex').read_text(encoding="utf-8").strip()
 report={'compiler':compiler,'flags':['--edition=2021','--crate-type=lib','--emit=obj','-C opt-level=3'],'target_bytes':len(body),'candidate_bytes':len(code),'raw_equal':body==code,'normalization':'none','candidate_relocations':relocs,'target_branches':[[hex(i.address),i.mnemonic,i.op_str] for i in ins if i.mnemonic.startswith('j') or i.mnemonic=='call'],'target_sha256':hashlib.sha256(body).hexdigest(),'candidate_sha256':hashlib.sha256(code).hexdigest(),'fixtures_sha256':hashlib.sha256(fixtures.encode()).hexdigest(),'fixture_count':len(lines)}
 save('comparison.json',report)
 for opt in ['0','3']:
  run(['rustc','--edition=2021','-C','opt-level='+opt,str(P/'check.rs'),'-o',str(t/'check')]);print('O'+opt,run([str(t/'check')],input=fixtures).stdout.strip(),flush=True)
 mutants=[('let mut sum = -0.0;','let mut sum = 0.0;'),('value * 0.125','value * 0.25'),('0x60 + index * 24','0x60 + index * 16'),('physical.wrapping_sub(capacity)','0'),('bound.is_finite() && correction.is_finite()','true'),('found.index >= len','found.index > len')]
 shutil.copy(P/'check.rs',t/'check.rs');source=(P/'recovery.rs').read_text(encoding="utf-8")
 for before,after in mutants:
  assert before in source;(t/'recovery.rs').write_text(source.replace(before,after), encoding="utf-8")
  run(['rustc','--edition=2021','-C','opt-level=3',str(t/'check.rs'),'-o',str(t/'mutant')]);outcome=run([str(t/'mutant')],False,input=fixtures).returncode
  if before=='let mut sum = -0.0;':
   assert outcome==0;print('Retained negative result: positive-zero seed mutant survives numeric fixtures; seed remains statically pinned')
  else:assert outcome!=0,(before,'escaped')
 print(f'{len(checks)} instruction corruptions and {len(mutants)-1} compiled source mutants rejected; 1 surviving seed mutant retained')
 print(f'Complete comparison: target {len(body)} bytes, candidate {len(code)} bytes; raw_equal={body==code}; no masks; {len(relocs)} candidate relocations')
