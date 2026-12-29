#!/usr/bin/env python3
"""Static symbolic transfer of two straight-line bodies; no executable is run."""
from pathlib import Path
import hashlib, io, json, struct, subprocess, sys
import capstone, elftools, platform
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
OUT=ROOT/'work/worker28/scale-bridge'
OUT.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(blob)==SHA
elf=ELFFile(io.BytesIO(blob))
def read(a,n):
 for s in elf.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
_,fs,_=fde_extents(blob)
frames={r['start']:r for r in fs}
def frame(a):
 r=frames[a].copy()
 for k in ['fde','cie']:
  r[k+'_raw']=read(r[k],4+int.from_bytes(read(r[k],4),'little')).hex()
 return r
START,END,HELPER=0x457cbf0,0x457ccac,0x3ddba40
target=read(START,END-START)
assert frame(START)['end']==END
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True

def build(i):
 obj=OUT/f'build{i}.o'
 cmd=['rustc','+1.95.0','--edition','2024','--crate-type','lib','--emit=obj','-Dwarnings','-C','opt-level=3','-C','panic=abort','-C','relocation-model=static',str(P/'bridge.rs'),'-o',str(obj)]
 subprocess.run(cmd,check=True,capture_output=True)
 e=ELFFile(io.BytesIO(obj.read_bytes()));sym=e.get_section_by_name('.symtab').get_symbol_by_name('fee_bridge')[0]
 sec=e.get_section(sym['st_shndx']);assert sym['st_value']==0
 body=sec.data()[:sym['st_size']]
 rs=e.get_section_by_name('.rela'+sec.name);st=e.get_section(rs['sh_link'])
 rel=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=st.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
 return body,rel
raw,rels=build(1)
assert (raw,rels)==build(2)
assert len(raw)==180 and len(target)==188
assert rels==[dict(offset=164,type=4,addend=-4,symbol='drive')]
bound=bytearray(raw)
bound[164:168]=struct.pack('<i',HELPER-4-(START+164))
assert len(bound)!=len(target) # Never turn unequal extents into byte identity.

# Values are byte vectors. Pointer bytes carry provenance, not numeric host
# addresses. Stack/input/output are disjoint symbolic regions. No target
# instruction is loaded or executed; this interprets static transfer rules.
def ptr(region,offset=0):return [('pointer',region,offset,k) for k in range(8)]
def number(v,n):return list((v% (1<<(8*n))).to_bytes(n,'little'))
def address(v):
 assert len(v)==8 and all(isinstance(x,tuple) and x[0]=='pointer' for x in v)
 region,offset=v[0][1:3]
 assert v==ptr(region,offset)
 return region,offset

def analyze(body,base):
 ins=list(cs.disasm(body,base));assert sum(i.size for i in ins)==len(body)
 regs={r:ptr('entry_'+r) for r in ['rbx','rbp','r12','r13','r14','r15']}
 saved={r:v[:] for r,v in regs.items()}
 regs.update(rdi=ptr('out'),rsi=ptr('input'),rsp=ptr('stack'))
 memory={('input',k):('input_byte',k) for k in range(96)}
 reads=[];writes=[];calls=[]
 def name(o):
  n=cs.reg_name(o.reg)
  return {'ecx':'rcx','edx':'rdx','eax':'rax','esi':'rsi','edi':'rdi'}.get(n,n)
 def loc(o):
  assert not o.mem.index and not o.mem.segment
  region,off=address(regs[cs.reg_name(o.mem.base)])
  return region,off+o.mem.disp
 def get(o):
  if o.type==X86_OP_REG:return regs[name(o)][:o.size]
  if o.type==X86_OP_IMM:return number(o.imm,o.size)
  assert o.type==X86_OP_MEM
  region,off=loc(o);reads.append((region,off,o.size))
  return [memory.get((region,off+k),('undefined',region,off+k)) for k in range(o.size)]
 def put(o,v):
  assert len(v)==o.size
  if o.type==X86_OP_REG:
   regs[name(o)]=v+([0]*4 if o.size==4 else [])
  else:
   assert o.type==X86_OP_MEM
   region,off=loc(o);assert region=='stack'
   writes.append((region,off,o.size))
   for k,b in enumerate(v):memory[region,off+k]=b
 def mem(a,n):
  region,off=address(a)
  return [memory.get((region,off+k),('undefined',region,off+k)) for k in range(n)]
 for i in ins:
  op=i.operands
  if i.mnemonic=='push':
   region,off=address(regs['rsp']);regs['rsp']=ptr(region,off-8)
   for k,b in enumerate(get(op[0])):memory[region,off-8+k]=b
  elif i.mnemonic=='pop':
   put(op[0],mem(regs['rsp'],8));region,off=address(regs['rsp']);regs['rsp']=ptr(region,off+8)
  elif i.mnemonic in ['sub','add']:
   assert cs.reg_name(op[0].reg)=='rsp' and op[1].type==X86_OP_IMM
   region,off=address(regs['rsp']);regs['rsp']=ptr(region,off+op[1].imm*(1 if i.mnemonic=='add' else -1))
  elif i.mnemonic in ['mov','movups','movaps']:
   value=get(op[1]);assert not any(isinstance(x,tuple) and x[0]=='undefined' for x in value)
   if i.mnemonic=='movaps':
    for o in op:
     if o.type==X86_OP_MEM:
      region,off=loc(o);assert region=='stack' and (off+8)%16==0
   put(op[0],value)
  elif i.mnemonic=='lea':
   put(op[0],ptr(*loc(op[1])))
  elif i.mnemonic=='call':
   assert op[0].type==X86_OP_IMM and op[0].imm==HELPER
   assert not calls
   t=regs['rsi'];region,off=address(t)
   assert region=='stack'
   # Full externally visible initialized fields, plus both 48-byte arrays.
   fields=[mem(ptr(region,off+8*k),8) for k in range(7)]
   direction=mem(ptr(region,off+56),1)
   owned=mem(ptr(region,off+64),48)
   scales=mem(regs['rdx'],48)
   assert regs['rdi']==ptr('out') and regs['rcx']==number(6,8)
   assert fields[0]==number(6,8) and fields[1]==regs['rdx'] and fields[2]==ptr('input')
   scratch=address(fields[3]);limit=address(fields[4]);array=address(regs['rdx'])
   assert scratch[0]==limit[0]==array[0]=='stack'
   assert scratch[1]+1<=limit[1] and limit[1]+8<=off and off+112<=array[1]
   assert mem(fields[3],1)==[('undefined',*scratch)]
   assert mem(fields[4],8)==number(-1,8)
   assert fields[5]==number(0,8) and fields[6]==number(-1,8) and direction==[0]
   expected=[('input_byte',k) for k in range(48,96)]
   assert owned==scales==expected
   calls.append(dict(site=hex(i.address),destination=hex(op[0].imm),consumer_offset=off,
      scratch_offset=scratch[1],bound_offset=limit[1],scale_offset=array[1],length=6,
      owned_scale_bytes=48,borrowed_scale_bytes=48,range=[0,(1<<64)-1],direction=0))
   for r in ['rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11']:regs[r]=ptr('clobbered_'+r)
   for r in list(regs):
    if r.startswith('xmm'):regs[r]=[('clobbered',r)]*16
  elif i.mnemonic=='ret':
   assert i==ins[-1] and regs['rsp']==ptr('stack') and regs['rax']==ptr('out')
   assert all(regs[r]==v for r,v in saved.items())
  else:raise AssertionError((hex(i.address),i.mnemonic))
 assert len(calls)==1 and ins[-1].mnemonic=='ret'
 return dict(calls=calls,reads=reads,writes=writes,instructions=len(ins))
a=analyze(target,START);b=analyze(bytes(bound),START)
ca,cb=a['calls'][0].copy(),b['calls'][0].copy()
ca.pop('site');cb.pop('site');assert ca==cb
# Operand corruptions must break the independent ABI specification, rather
# than merely compare unequal to a recorded hash.
mutations=[('scale_source',0x17,0x38),('owned_scale_destination',0x24,0x60),
 ('second_scale_source',0x3a,0x38),('length',0x60,5),('capture_source',0x6c,0x7c),
 ('scratch_aliases_bound',0x72,8),('bound_initial',0x10,0xfe),('range_start',0x87,1),
 ('range_end',0x90,0xfe),('direction',0x98,1),('call_count',0xa7,5),('call_target',0xac,0xa1)]
controls=[]
for label,off,value in mutations:
 bad=bytearray(target);bad[off]=value
 try:analyze(bytes(bad),START)
 except (AssertionError,KeyError,IndexError):controls.append(label)
 else:raise AssertionError(('accepted corruption',label,hex(off)))
# A fresh, disjoint scratch byte is a positive semantic control: accepting
# this relocation distinguishes the transfer checker from a raw-byte oracle.
positive=bytearray(target);positive[0x72]=6
assert analyze(bytes(positive),START)['calls'][0]['scratch_offset']==-178
for bad in [target[:-1],target+b'\x90']:
 try:analyze(bad,START)
 except (AssertionError,KeyError,IndexError):pass
 else:raise AssertionError('accepted extent mutation')
xref=read(0x36a5cb2,5)
assert xref[0]==0xe8 and 0x36a5cb7+int.from_bytes(xref[1:],'little',signed=True)==START
record=dict(target_sha256=SHA,source_sha256=sha((P/'bridge.rs').read_bytes()),
 rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),capstone=capstone.__version__,pyelftools=elftools.__version__,python=platform.python_version(),
 build_options=["--edition", "2024", "--crate-type", "lib", "--emit=obj", "-Dwarnings", "-C", "opt-level=3", "-C", "panic=abort", "-C", "relocation-model=static"],
 target_range=[hex(START),hex(END)],fde=frame(START),helper_fde=frame(HELPER),
 target_body_sha256=sha(target),compiler_body_sha256=sha(raw),bound_body_sha256=sha(bound),
 target_length=len(target),compiler_length=len(raw),byte_comparison='extent-mismatch',
 two_builds_identical=True,relocations=rels,helper_binding=hex(HELPER),
 xref=dict(site='0x36a5cb2',bytes=xref.hex()),symbolic_contract=ca,
 target_transfer=a,compiler_transfer=b,corruption_controls=controls,extent_controls=2,positive_disjoint_scratch_control=True,
 execution=False,full_behavior_claim=False)
encoded=json.dumps(record,indent=2)+'\n'
if (P/'comparison.json').exists():assert json.loads((P/'comparison.json').read_text(encoding="utf-8"))==json.loads(encoded)
(OUT/'comparison.json').write_text(encoded, encoding="utf-8")
(OUT/'compiler.bin').write_bytes(raw)
(OUT/'bound.bin').write_bytes(bound)
(OUT/'observations.txt').write_text('\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in cs.disasm(target,START))+'\n', encoding="utf-8")
print(json.dumps(dict(target_bytes=len(target),compiler_bytes=len(raw),symbolic_call_state_equal=True,
 corruption_controls=len(controls),extent_controls=2,two_builds_identical=True)))
