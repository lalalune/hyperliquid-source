#!/usr/bin/env python3
"""MIT. Static decoding/abstract checks; executes only newly authored Rust tests."""
import hashlib, io, json, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
for path,digest in inputs['helpers'].items():assert hashlib.sha256((ROOT/path).read_bytes()).hexdigest()==digest
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda
BASE=0x4ece490; END=0x4ece528; TABLE=0x649e4a8
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WORK=ROOT/'work/diagnostic-allocate-replay';WORK.mkdir(parents=True,exist_ok=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(a):return subprocess.check_output(a,cwd=ROOT,stderr=subprocess.STDOUT).decode()
def decode(b,va):
 c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);c.detail=True
 ins=list(c.disasm(b,va));assert sum(i.size for i in ins)==len(b);return ins
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==DIGEST
elf=ELFFile(io.BytesIO(blob))
def read(va,n):
 for s in elf.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
   return blob[s['sh_offset']+va-s['sh_addr']:s['sh_offset']+va-s['sh_addr']+n]
 raise AssertionError(hex(va))
_,fdes=eh_frame_records(blob)
def fde(a,b):
 out=[f for f in fdes if f['start']==a];assert len(out)==1 and out[0]['end']==b;return out[0]
native=read(BASE,END-BASE);nf=fde(BASE,END)
text_section=elf.get_section_by_name('.text');assert text_section['sh_flags']&4 and text_section['sh_addr']<=BASE<END<=text_section['sh_addr']+text_section['sh_size']
rels={r['r_offset']:(r['r_info_type'],r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
gcc=elf.get_section_by_name('.gcc_except_table')
nls=decode_lsda(gcc.data(),nf['lsda'],gcc['sh_addr'])
roles={0x64df480:'allocate',0x64df490:'allocation_failed',0x64df4c0:'panic_in_cleanup'}
# The exact destinations are retained as observations; roles are inferred contracts.
for slot in roles:assert rels[slot][0]==8
assert rels[TABLE]==(8,0x4ecdd70)

def source_object(path):
 e=ELFFile(io.BytesIO(path.read_bytes()));s=e.get_section_by_name('.text.diagnostic_allocate');body=s.data()
 sy=e.get_section_by_name('.symtab').get_symbol_by_name('diagnostic_allocate');assert len(sy)==1 and sy[0]['st_size']==len(body)
 rr=e.get_section_by_name('.rela.text.diagnostic_allocate');sym=e.get_section(rr['sh_link'])
 rs=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':sym.get_symbol(r['r_info_sym']).name} for r in rr.iter_relocations()]
 ls=decode_lsda(e.get_section_by_name('.gcc_except_table.diagnostic_allocate').data(),0,0)
 return body,rs,ls

def bindings(body,base,rs=None):
 out={};ins=decode(body,base)
 for i in ins:
  if rs is not None:
   hits=[r for r in rs if i.address<=r['offset']<i.address+i.size]
   if not hits:continue
   assert len(hits)==1;r=hits[0];assert r['addend']==-4
   name=r['symbol'];name='panic_in_cleanup' if name.endswith('16panic_in_cleanup') else name
   assert name in ['DIAGNOSTIC_TABLE','allocate','allocation_failed','cleanup_trace','_Unwind_Resume','panic_in_cleanup']
   assert r['type']==(4 if name=='_Unwind_Resume' else 9)
   out[i.address]=name
  elif i.mnemonic=='call':
   op=i.operands[0]
   if op.type==X86_OP_IMM:out[i.address]={0x582ae20:'cleanup_trace',0x63f0a50:'_Unwind_Resume'}[op.imm]
   else:
    assert op.mem.base==X86_REG_RIP
    out[i.address]=roles[i.address+i.size+op.mem.disp]
  elif i.mnemonic=='lea' and i.operands[1].mem.base==X86_REG_RIP:
   assert i.address+i.size+i.operands[1].mem.disp==TABLE;out[i.address]='DIAGNOSTIC_TABLE'
 assert sorted(out.values())==sorted(['DIAGNOSTIC_TABLE','allocate','allocation_failed','cleanup_trace','_Unwind_Resume','panic_in_cleanup'])
 return out

def abstract(body,base,bind,ls,words,fail,double):
 """Bounded instruction interpreter, external calls abstracted by explicit contracts."""
 ins={i.address:i for i in decode(body,base)};pc=base;regs={'rsp':0x10000,'rdi':0x20000,'rbx':0xabc};mem={};events=[];zf=None
 def put(a,v,n):
  for k in range(n):mem[a+k]=(v>>(8*k))&255
 def get(a,n):return int.from_bytes(bytes(mem[a+k] for k in range(n)),'little')
 for k,w in enumerate(words):put(0x20000+8*k,w,8)
 for a in range(0x2fff0,0x30048):mem[a]=0xa5
 def rn(i,r):
  n=i.reg_name(r);return {'eax':'rax','ecx':'rcx','edi':'rdi','esi':'rsi'}.get(n,n)
 def addr(i,o):
  m=o.mem;assert not m.index
  return (i.address+i.size if m.base==X86_REG_RIP else regs[rn(i,m.base)])+m.disp
 def val(i,o):
  if o.type==X86_OP_IMM:return o.imm
  if o.type==X86_OP_REG:return regs[rn(i,o.reg)]&((1<<(8*o.size))-1)
  return get(addr(i,o),o.size)
 def setval(i,o,v):
  if o.type==X86_OP_REG:regs[rn(i,o.reg)]=v&((1<<(8*o.size))-1)
  else:put(addr(i,o),v,o.size)
 def landing(i):
  rows=[r for r in ls['call_sites'] if r['start_offset']<=i.address-base<r['start_offset']+r['byte_length']]
  assert len(rows)==1 and rows[0]['action']==(1 if bind[i.address]=='cleanup_trace' else 0) and int(rows[0]['landing_pad'],16)!=0
  return base+int(rows[0]['landing_pad'],16)
 for step in range(100):
  i=ins[pc];pc+=i.size;ops=i.operands;m=i.mnemonic
  if bind.get(i.address)=='DIAGNOSTIC_TABLE':setval(i,ops[0],TABLE)
  elif m in ['mov','movups']:setval(i,ops[0],val(i,ops[1]))
  elif m=='lea':setval(i,ops[0],addr(i,ops[1]))
  elif m=='push':regs['rsp']-=8;put(regs['rsp'],val(i,ops[0]),8)
  elif m=='pop':setval(i,ops[0],get(regs['rsp'],8));regs['rsp']+=8
  elif m in ['add','sub']:setval(i,ops[0],val(i,ops[0])+(1 if m=='add' else -1)*val(i,ops[1]));zf=None
  elif m=='test':zf=(val(i,ops[0])&val(i,ops[1]))==0
  elif m=='cmp':zf=val(i,ops[0])==val(i,ops[1])
  elif m in ['je','jne']:
   assert zf is not None
   if zf==(m=='je'):pc=ops[0].imm
  elif m=='call':
   role=bind[i.address];zf=None
   if role=='allocate':
    assert regs['rdi']==56;events.append(['allocate',56]);regs['rax']=0 if fail else 0x30000
   elif role=='allocation_failed':
    assert (regs['rdi'],regs['rsi'])==(8,56);events.append(['failure',8,56]);regs['rax']=0xface;pc=landing(i)
   elif role=='cleanup_trace':
    events.append(['cleanup',get(regs['rdi'],40)])
    if double:regs['rax']=0xbeef;pc=landing(i)
   elif role=='_Unwind_Resume':
    assert regs['rdi']==0xface;return events+[['resume']],None
   elif role=='panic_in_cleanup':return events+[['abort']],None
   else:raise AssertionError(role)
   for r in ['rdi','rsi','rdx','rcx','r8','r9','r10','r11','xmm0','xmm1','xmm2']:regs.pop(r,None)
  elif m=='ret':
   assert regs['rsp']==0x10000 and regs['rbx']==0xabc and regs['rax']==0x30000
   assert all(mem[a]==0xa5 for a in list(range(0x2fff0,0x30000))+list(range(0x30038,0x30048)))
   return events,bytes(mem[a] for a in range(0x30000,0x30038)).hex()
  else:raise AssertionError((m,i.op_str))
 raise AssertionError('nontermination')

builds=[]
for k in range(2):
 p=WORK/f'probe{k}.o'
 run(['rustc','+1.95.0','--edition=2024','--crate-name=diagnostic_allocate_probe','--crate-type=lib','--emit=obj','-O','-C','panic=unwind',str(HERE/'recovery.rs'),'-o',str(p)])
 builds.append(sha(p.read_bytes()))
source,srels,sls=source_object(p);assert builds[0]==builds[1]
nb=bindings(native,BASE);sb=bindings(source,0,srels)
cases=0
for tag in [0,1,2,3,255,2**32-1,2**64-1,0x100000002,0x200000000]:
 for word in [0,1,1<<31,1<<32,1<<63,2**64-1]:
  words=[tag,word,word^7,((word<<13)|(word>>(64-13)))&((1<<64)-1),word^((1<<64)-1),(word+1)%2**64]
  for fail,double in [(False,False),(True,False),(True,True)]:
   a=abstract(native,BASE,nb,nls,words,fail,double);b=abstract(source,0,sb,sls,words,fail,double);assert a==b
   if not fail:assert a==([['allocate',56]],(TABLE.to_bytes(8,'little')+b''.join(w.to_bytes(8,'little') for w in words)).hex())
   else:
    expected=[['allocate',56],['failure',8,56]]
    if tag&0xffffffff==2:expected+=[['cleanup',int.from_bytes(b''.join(w.to_bytes(8,'little') for w in words[1:]),'little')]]
    expected+=[['abort' if double and tag&0xffffffff==2 else 'resume']];assert a==(expected,None)
   cases+=1
# Exact instruction fingerprints retain all operands, including displacements.
def fingerprint(b,base):return [(i.address-base,i.bytes.hex(),i.mnemonic,i.op_str) for i in decode(b,base)]
controls=0
for b,base in [(native,BASE),(source,0)]:
 expected=fingerprint(b,base)
 for k in range(len(b)):
  changed=bytearray(b);changed[k]^=1
  try:assert fingerprint(changed,base)==expected
  except AssertionError:controls+=1
  else:raise AssertionError('accepted body corruption')
for k in range(len(srels)):
 changed=[dict(r) for r in srels];changed[k]['symbol']='wrong'
 try:bindings(source,0,changed)
 except AssertionError:controls+=1
 else:raise AssertionError('accepted relocation redirect')
# Semantic negative controls must fail the static instruction checks.
for offset,value in [(0x2c,57),(0x65,16),(0x6a,57),(0x7d,3)]:
 changed=bytearray(native);changed[offset]=value
 try:
  z=abstract(changed,BASE,nb,nls,[2,9,8,7,6,5],offset!=0x2c,False)
  assert z==abstract(native,BASE,nb,nls,[2,9,8,7,6,5],offset!=0x2c,False)
 except (AssertionError,KeyError):controls+=1
 else:raise AssertionError(('accepted semantic change',offset))
# Independently decoded caller boundaries and direct edges, no proximity attribution.
chain=[]
for a,b,site,dest in [(0x5ab5be0,0x5ab6cdc,0x5ab5f96,0x4ece720),(0x4ece720,0x4ece73f,0x4ece734,BASE)]:
 f=fde(a,b);ins=decode(read(a,b-a),a);i=next(i for i in ins if i.address==site)
 assert i.mnemonic=='call' and i.operands[0].imm==dest
 chain.append({'fde':f,'site':hex(site),'bytes':i.bytes.hex(),'destination':hex(dest)})
writer=decode(read(0x5ab5f8d,14),0x5ab5f8d)
assert [(i.mnemonic,i.op_str) for i in writer]==[('mov','rax, r12'),('shr','rax, 0x20'),('je','0x5ab5fb0'),('call','0x4ece720')]
for body,base,ls in [(native,BASE,nls),(source,0,sls)]:
 ins={i.address:i for i in decode(body,base)}
 for i in ins.values():
  if i.mnemonic in ['je','jne']:assert i.operands[0].imm in ins
 for r in ls['call_sites']:
  if int(r['landing_pad'],16):assert base+int(r['landing_pad'],16) in ins
run(['rustc','+1.95.0','--edition=2024','--test','-O',str(HERE/'recovery.rs'),'-o',str(WORK/'tests')])
testlog=run([str(WORK/'tests'),'--test-threads=1']);assert '1 passed; 0 failed' in testlog
result={'target_sha256':DIGEST,'target_fde':nf,'target_hex':native.hex(),'source_hex':source.hex(),'target_sha256_body':sha(native),'source_sha256_body':sha(source),'source_object_sha256':builds[0], 'source_relocations':srels,'target_slots':{hex(k):rels[k] for k in [*roles,TABLE]},'target_lsda':nls,'source_lsda':sls,'caller_edges':chain,'writer_guard':fingerprint(read(0x5ab5f8d,14),0x5ab5f8d),'target_instructions':fingerprint(native,BASE),'source_instructions':fingerprint(source,0),'raw_equal_complete_functions':0,'target_length':len(native),'source_length':len(source),'static_cases':cases,'corruption_controls':controls,'rust_cases':108,'tools':{'rustc':run(['rustc','+1.95.0','--version']).strip(),'capstone':capstone.__version__}}
encoded=json.dumps(result,indent=2)+'\n'
if '--record' in sys.argv:(HERE/'observations.json').write_text(encoded, encoding="utf-8")
else:assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==json.loads(encoded)
print(json.dumps({k:result[k] for k in ['target_length','source_length','raw_equal_complete_functions','static_cases','corruption_controls','rust_cases']}))
print(testlog.strip())
