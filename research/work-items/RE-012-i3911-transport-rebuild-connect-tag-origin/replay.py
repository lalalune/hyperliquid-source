#!/usr/bin/env python3
"""MIT. Static tag provenance checks; no captured instructions are executed."""
import hashlib, io, json, struct, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS={0x5ab2680:0x5ab2e59,0x5ab3b90:0x5ab4386,0x4784d00:0x4784e17,
        0x5cf24b0:0x5cf2579,0x5cf2b50:0x5cf2c34}
# Each selected chain is checked against independently recorded decoded operands.
CHAINS=[
(0x5ab2a7a,['lea rdi, [rsp + 0xb0]','mov rdx, r12','call 0x5ab3b90',
 'mov r14, qword ptr [rsp + 0xb0]','cmp r14, 3']),
(0x5ab3f4e,['call qword ptr [rip + 0xa2c8f4]','mov rcx, rax','mov r8, rdx']),
(0x5ab3f74,['call 0x5cf24b0','mov rax, qword ptr [rsp + 0x10]',
 'mov rbp, qword ptr [rsp + 0x18]','cmp rax, 2','jne 0x5ab3f98']),
(0x5ab3fa1,['mov qword ptr [rbx + 0x90], rax']),
(0x5ab403b,['mov r12, qword ptr [rbx + 0x90]']),
(0x5ab40a0,['mov r12d, 2']),
(0x5ab411a,['cmp r12, 2','jne 0x5ab4136']),
(0x5ab4128,['mov r14, rax','mov r12d, 2','jmp 0x5ab41f5']),
(0x5ab4143,['mov qword ptr [rsp + 0x40], r12']),
(0x5ab418a,['mov r12d, 2','jmp 0x5ab41f5']),
(0x5ab4195,['mov rax, qword ptr [rsp + 0x40]']),
(0x5ab41a9,['mov qword ptr [rsp + 0x10], rax']),
(0x5ab41b7,['lea rdi, [rsp + 0xc0]','lea rsi, [rsp + 0x10]',
 'call qword ptr [rip + 0xa33376]','mov r12, qword ptr [rsp + 0xc0]']),
(0x5ab41f5,['mov rdi, qword ptr [rsp + 0x38]','mov qword ptr [rdi], r12']),
(0x5ab4243,['mov rax, qword ptr [rsp + 0x38]','mov qword ptr [rax], 3']),
(0x4784d0f,['mov rbx, rsi','mov r14, rdi']),
(0x4784d5a,['movups xmm0, xmmword ptr [rbx]','movups xmm1, xmmword ptr [rbx + 0x10]',
 'movups xmmword ptr [r14 + 0x10], xmm1','movups xmmword ptr [r14], xmm0']),
(0x5cf24b5,['mov qword ptr [rsp], rcx','mov qword ptr [rsp + 8], r8']),
(0x5cf24e5,['cmp rax, 1','jne 0x5cf251b']),
(0x5cf24f4,['mov qword ptr [rbx], 2']),
(0x5cf251b,['movups xmm0, xmmword ptr [rsp]','movups xmmword ptr [rbx], xmm0']),
]
def decode(b,base):
 m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);m.detail=True
 a=list(m.disasm(b,base));assert sum(i.size for i in a)==len(b)
 return a

def chain_check(by):
 rows=[]
 for start,expected in CHAINS:
  pc=start;items=[]
  for text in expected:
   i=by[pc];assert i.mnemonic+' '+i.op_str==text,(hex(pc),i.mnemonic,i.op_str,text)
   items.append({'va':hex(pc),'bytes':i.bytes.hex(),'asm':text});pc+=i.size
  rows.append(items)
 return rows

def handle_returns(ins):
 """Conservative normal-CFG traversal: branches both ways, calls kill RAX.
 Tracks only the constant return tag; flags and all runtime values are unknown.
 """
 by={i.address:i for i in ins};todo=[(ins[0].address,None)];seen=set();returns=set()
 while todo:
  pc,tag=todo.pop()
  if (pc,tag) in seen:continue
  seen.add((pc,tag));i=by[pc];nxt=pc+i.size
  if i.mnemonic=='ret': returns.add(tag);continue
  if i.mnemonic=='ud2':continue
  if i.mnemonic=='call':tag=None
  elif i.op_str=='eax, 1' and i.mnemonic=='mov':tag=1
  elif i.op_str=='eax, eax' and i.mnemonic=='xor':tag=0
  elif {'rax','eax','ax','al','ah'} & {i.reg_name(r) for r in i.regs_access()[1]}:tag=None
  if i.mnemonic.startswith('j'):
   assert i.operands[0].type==X86_OP_IMM
   todo.append((i.operands[0].imm,tag))
   if i.mnemonic=='jmp':continue
  todo.append((nxt,tag))
 assert returns=={0,1},returns
 return sorted(returns),len(seen)

def main():
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
 assert hashlib.sha256(blob).hexdigest()==DIGEST
 elf=ELFFile(io.BytesIO(blob))
 def read(va,n):
  for s in elf.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
    return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
  raise AssertionError(hex(va))
 _,fs=eh_frame_records(blob)
 bodies={};by={};bounds=[]
 for start,end in BOUNDS.items():
  assert [(f['start'],f['end']) for f in fs if f['start']==start]==[(start,end)]
  raw=read(start,end-start);ins=decode(raw,start);bodies[start]=ins;by.update({i.address:i for i in ins})
  bounds.append({'start':hex(start),'end':hex(end),'sha256':hashlib.sha256(raw).hexdigest(),'instructions':len(ins)})
 chains=chain_check(by)
 rel=[]
 for slot,target in [(0x64e0848,0x5cf2b50),(0x64e7540,0x4784d00)]:
  hits=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==slot]
  assert len(hits)==1 and hits[0]['r_info_type']==8 and hits[0]['r_addend']==target
  rel.append({'slot':hex(slot),'type':'R_X86_64_RELATIVE','addend':hex(target),'raw':read(slot,8).hex()})
 domains,states=handle_returns(bodies[0x5cf2b50])
 # Mutations bypass the digest and golden-data gate, exercising structural checks.
 rejected=0
 for start,expected in CHAINS:
  old=by[start];mut=bytearray(old.bytes);mut[-1]^=1
  try:
   altered=decode(bytes(mut),start);changed=dict(by);changed[start]=altered[0];chain_check(changed)
  except (AssertionError,KeyError):rejected+=1
  else:raise AssertionError(('undetected chain mutation',hex(start)))
 raw=bytearray(read(0x5cf2b50,BOUNDS[0x5cf2b50]-0x5cf2b50))
 raw[0x5cf2bed-0x5cf2b50]=4 # mov eax,1 -> mov eax,4
 try:handle_returns(decode(bytes(raw),0x5cf2b50))
 except AssertionError:rejected+=1
 else:raise AssertionError('invalid handle tag admitted')
 # Scalar composition controls. Success is forwarded, never forcibly narrowed.
 cases=[]
 for handle in [0,1,2,3,4,0xffffffff,0x100000001]:
  for failure in [False,True]:
   registration=2 if failure else handle
   cases.append({'handle':handle,'registration_failure':failure,'socket_tag':registration})
 assert {c['socket_tag'] for c in cases if c['handle'] in domains}=={0,1,2}
 assert cases[-2]['socket_tag']==0x100000001
 record={'target_sha256':DIGEST,'bounds':bounds,'relocations':rel,'chains':chains,
         'handle_return_domain':domains,'handle_cfg_states':states,'composition_controls':cases,
         'rejected_corruptions':rejected}
 text=json.dumps(record,indent=2)+'\n'
 if '--record' in sys.argv:(HERE/'observations.json').write_text(text, encoding="utf-8")
 else:assert (HERE/'observations.json').read_text(encoding="utf-8")==text
 print(f'PASS: {len(chains)} provenance chains; handle return domain {domains}; {rejected} rejected mutations; {len(cases)} scalar controls')
 print('Assumptions: SysV call preservation, valid persistent future state, no aliasing mutation of saved socket tag. No runtime or full identity claim.')
if __name__=='__main__':main()
