#!/usr/bin/env python3
"""MIT. Static receiver/ownership proof. No target execution or emulation."""
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records, uleb
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FULL = {0x2a026d0:0x2a02734, 0x2a02200:0x2a02292,
        0x2a01b00:0x2a01baa, 0x29f18a0:0x29f192b}
OWNERS = {**FULL, 0x2a64130:0x2a64bd7, 0x2b905a0:0x2b91042,
          0x2ab0370:0x2ab0494, 0x2c96930:0x2c96a4f}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True

def need(ok, why):
    if not ok: raise ValueError(why)

def sha(b): return hashlib.sha256(b).hexdigest()

# These are independently stated instruction-level ownership obligations.
# Full instruction streams and FDE hashes are also retained, but corruption
# controls run these semantic obligations before saved-record comparison.
CHECKS = {
 0x2a026d5:'mov rbx, rdi', 0x2a026d8:'mov qword ptr [rsp + 8], rdi',
 0x2a026dd:'lea rdi, [rsp + 0x40]',
 0x2a02706:'lea rsi, [rsp + 0x10]', 0x2a0270b:'mov rdi, rbx',
 0x2a0270e:'call 0x2a02200',0x2a0271c:'lea rdi, [rsp + 8]',
 0x2a02721:'call 0x29eca70',
 0x2a0220c:'mov qword ptr [rsp], rax',
 0x2a0222a:'mov qword ptr [rsp + 0x38], rdi',0x2a0222f:'mov edi, 0x40',
 0x2a0223a:'test rax, rax',0x2a0223d:'je 0x2a02267',
 0x2a02252:'movups xmmword ptr [rax + 0x30], xmm3',
 0x2a02256:'movups xmmword ptr [rax + 0x20], xmm2',
 0x2a0225a:'movups xmmword ptr [rax + 0x10], xmm1',
 0x2a0225e:'movups xmmword ptr [rax], xmm0',
 0x2a02267:'mov edi, 8',0x2a0226c:'mov esi, 0x40',
 0x2a0227c:'mov rdi, rsp',0x2a0227f:'call 0x29f18a0',
 0x2a01b07:'cmp dword ptr [rdi + 8], 2',0x2a01b0b:'jne 0x2a01b40',
 0x2a01b0d:'mov eax, dword ptr [rbx + 0x30]',0x2a01b12:'je 0x2a01b1e',
 0x2a01b14:'cmp eax, 2',0x2a01b17:'je 0x2a01b40',
 0x2a01b19:'cmp eax, 3',0x2a01b1c:'jne 0x2a01b60',
 0x2a01b1e:'lea rdi, [rbx + 0x10]',0x2a01b22:'call 0x2325e00',
 0x2a01b27:'mov rax, qword ptr [rbx + 0x10]',0x2a01b2e:'je 0x2a01b40',
 0x2a01b30:'mov rdi, qword ptr [rbx + 0x18]',0x2a01b34:'imul rsi, rax, 0x38',
 0x2a01b40:'lea rdi, [rbx + 0x38]',0x2a01b44:'call 0x29eca70',
 0x2a01b49:'mov esi, 0x40',0x2a01b4e:'mov rdi, rbx',0x2a01b51:'xor edx, edx',
 0x2a01b7b:'mov r14, rax',0x2a01b7e:'jmp 0x2a01b8c',
 0x2a01b83:'lea rdi, [rbx + 0x38]',0x2a01b87:'call 0x29eca70',
 0x2a01b8c:'mov esi, 0x40',0x2a01b91:'mov rdi, rbx',
 0x2a01b9c:'mov rdi, r14',0x2a01b9f:'call 0x63f0a50',
 0x29f18e0:'add rbx, 0x38',0x29f18e4:'mov rdi, rbx',
 0x29f18ee:'jmp 0x29eca70',0x29f1911:'add rbx, 0x38',
 0x29f1918:'call 0x29eca70',0x29f1920:'call 0x63f0a50',
}
# Complete stack-to-object copies: 48 bytes of auxiliary data, then 64-byte object.
for pc,asm in {
 0x2a026e8:'movups xmm0, xmmword ptr [rsp + 0x40]',
 0x2a026ed:'movups xmm1, xmmword ptr [rsp + 0x50]',
 0x2a026f2:'movups xmm2, xmmword ptr [rsp + 0x60]',
 0x2a026f7:'movaps xmmword ptr [rsp + 0x30], xmm2',
 0x2a026fc:'movaps xmmword ptr [rsp + 0x20], xmm1',
 0x2a02701:'movaps xmmword ptr [rsp + 0x10], xmm0',
 0x2a02210:'movups xmm0, xmmword ptr [rsi]',
 0x2a02213:'movups xmm1, xmmword ptr [rsi + 0x10]',
 0x2a02217:'movups xmm2, xmmword ptr [rsi + 0x20]',
 0x2a0221b:'movups xmmword ptr [rsp + 8], xmm0',
 0x2a02220:'movups xmmword ptr [rsp + 0x18], xmm1',
 0x2a02225:'movups xmmword ptr [rsp + 0x28], xmm2',
 0x2a0223f:'movups xmm0, xmmword ptr [rsp]',
 0x2a02243:'movups xmm1, xmmword ptr [rsp + 0x10]',
 0x2a02248:'movups xmm2, xmmword ptr [rsp + 0x20]',
 0x2a0224d:'movups xmm3, xmmword ptr [rsp + 0x30]',
}.items(): CHECKS[pc]=asm

# Callers' normal result chain, constructor result RAX -> retained error.
for delta in [0, 0x12c462]:
 for pc,asm in {0x2a6484f:'mov ebp, 2',0x2a64854:'call 0x2a026d0',
  0x2a64859:'mov byte ptr [rbx + 0x158], 1',0x2a64860:'mov qword ptr [rbx + 0x98], rbp',
  0x2a64867:'mov qword ptr [rbx + 0xa0], rax',0x2a64886:'cmp rbp, 2',
  0x2a64890:'mov qword ptr [rbx + 0xd0], rax'}.items():CHECKS[pc+delta]=asm
# Initialize/resume aliases used to call retry cleanup on frame+0x50.
for delta in [0,0x12c470]:
 for pc,asm in {0x2a64230:'lea rax, [rbx + 0x50]',
 0x2a64234:'mov qword ptr [rsp + 0x58], rax',
 0x2a642bc:'lea rsi, [rbx + 0x50]',
 0x2a642d3:'mov qword ptr [rsp + 0x58], rsi'}.items():CHECKS[pc+delta]=asm
CHECKS.update({0x2a64a8c:'mov rdi, qword ptr [rsp + 0x58]',
 0x2a64a91:'call 0x2ab0370',0x2b90eee:'mov rdi, qword ptr [rsp + 0x58]',
 0x2b90ef3:'call 0x2c96930'})
SITES = [(0x2a64130,0x2a6470f,0xd0,0xc8),(0x2a64130,0x2a64b9d,0xd0,0xc8),
 (0x2b905a0,0x2b90b71,0xd0,0xc8),(0x2b905a0,0x2b90fff,0xd0,0xc8),
 (0x2ab0370,0x2ab040f,0x80,0x78),(0x2ab0370,0x2ab0461,0x80,0x78),
 (0x2c96930,0x2c969cf,0x80,0x78),(0x2c96930,0x2c96a21,0x80,0x78)]
SLOTS = {0x64df480:0x6355830,0x64df490:0x141e251,0x64df4a0:0x635de30,
 0x64df4c0:0x1680cab,0x64e00b8:0x5c8afb0,0x6444c48:0x2a01b00}
RIP = {0x2a02205:0x6444c48,0x2a026e2:0x64e00b8,0x2a02234:0x64df480,
 0x2a02271:0x64df490,0x2a01b3a:0x64df4a0,0x2a01b5a:0x64df4a0,
 0x2a01b96:0x64df4a0}
LANDINGS = {0x2a026e2:0x2a02719,0x2a0270e:0,0x2a02271:0x2a02279,
 0x2a0227f:0x2a0228c,0x2a01b44:0x2a01b7b,0x2a01b73:0x2a01b80,
 0x2a01b87:0x2a01ba4,0x29f1906:0x29f190e,0x29f1918:0x29f1925}

def collect():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==PIN,'target digest')
 sec=sections(data);_,fs=eh_frame_records(data,sec);fs={f['start']:f for f in fs}
 def offset(va,n=1):
  ss=[s for s in sec if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
  need(len(ss)==1,'unique file mapping');return ss[0]['offset']+va-ss[0]['address']
 def read(va,n):o=offset(va,n);return data[o:o+n]
 elf=ELFFile(io.BytesIO(data));rels={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
 facts={'bodies':{},'frames':{},'lsda':{},'relocations':{hex(s):rels[s] for s in SLOTS}}
 for a,end in OWNERS.items():
  f=fs[a];need(f['end']==end,'FDE end');facts['frames'][hex(a)]=f
  facts['bodies'][hex(a)]=read(a,end-a).hex()
  p=offset(f['lsda']);start=p;need(data[p:p+2]==b'\xff\x9b','LSDA header');p+=2
  delta,p=uleb(data,p,len(data));type_end=p+delta;need(data[p]==1,'ULEB call table');p+=1
  n,p=uleb(data,p,len(data));limit=p+n;need(limit<=type_end,'LSDA table bound');rows=[]
  while p<limit:
   vals=[]
   for _ in range(4):v,p=uleb(data,p,limit);vals.append(v)
   x,n,l,act=vals;rows.append([a+x,a+x+n,a+l if l else 0,act])
  need(p==limit,'exact LSDA end')
  facts['lsda'][hex(a)]={'raw':data[start:p].hex(),'rows':rows}
 return facts

def decode(facts):
 allins={};groups={}
 for key,raw in facts['bodies'].items():
  a=int(key,16);end=facts['frames'][key]['end'];b=bytes.fromhex(raw)
  need(a+len(b)==end,'body extent');ins=list(MD.disasm(b,a));need(sum(i.size for i in ins)==len(b),'complete decode')
  need(ins and ins[0].address==a,'body start');starts={i.address for i in ins}
  for i in ins:
   if i.mnemonic.startswith('j') and i.operands[0].type==capstone.x86.X86_OP_IMM:
    t=i.operands[0].imm
    if a<=t<end:need(t in starts,'CFG target boundary')
  for lo,hi,landing,action in facts['lsda'][key]['rows']:
   need(a<=lo<=hi<=end and lo in starts and (hi in starts or hi==end),'LSDA range boundary')
   need(landing==0 or landing in starts,'LSDA landing boundary')
  groups[a]=ins;allins.update({i.address:i for i in ins})
 return allins,groups

def verify(facts):
 ins,groups=decode(facts)
 for pc,asm in CHECKS.items():
  need(pc in ins and (ins[pc].mnemonic+' '+ins[pc].op_str).strip()==asm,f'ownership instruction {pc:x}')
 for pc,slot in RIP.items():
  i=ins[pc];ops=[o for o in i.operands if o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP]
  need(len(ops)==1 and i.address+i.size+ops[0].mem.disp==slot,f'RIP binding {pc:x}')
 for s,t in SLOTS.items():need(facts['relocations'][hex(s)]==t,f'relocation {s:x}')
 for owner,pc,field,flag in SITES:
  g=groups[owner];n=next(n for n,i in enumerate(g) if i.address==pc)
  got=[(i.mnemonic+' '+i.op_str).strip() for i in g[n-3:n+1]]
  need(got==[f'mov byte ptr [rbx + {flag:#x}], 0',f'mov rdi, qword ptr [rbx + {field:#x}]',
    'mov rax, qword ptr [rdi]','call qword ptr [rax]'],f'receiver {pc:x}')
 for pc,target in LANDINGS.items():
  owner=next(a for a,e in OWNERS.items() if a<=pc<e)
  rows=facts['lsda'][hex(owner)]['rows'];matched=[r for r in rows if r[0]<=pc<r[1]]
  need(len(matched)==1 and matched[0][2]==target,f'landing {pc:x}')
 # Full non-owning cleanup has no 64-byte outer allocation release.
 need(not any(i.mnemonic=='mov' and i.op_str=='esi, 0x40' for i in groups[0x29f18a0]),'stack cleanup does not free enclosing allocation')
 return ins,groups

def reject(facts,label):
 try:verify(facts)
 except (ValueError,KeyError,StopIteration):return
 raise AssertionError('accepted corrupt '+label)

def main():
 facts=collect();ins,groups=verify(facts);controls=0
 for pc in CHECKS:
  bad=copy.deepcopy(facts);key=next(k for k in bad['bodies'] if int(k,16)<=pc<bad['frames'][k]['end'])
  b=bytearray.fromhex(bad['bodies'][key]);off=pc-int(key,16);b[off:off+ins[pc].size]=b'\x90'*ins[pc].size
  bad['bodies'][key]=b.hex();reject(bad,f'instruction {pc:x}');controls+=1
 for owner,pc,_,_ in SITES:
  bad=copy.deepcopy(facts);b=bytearray.fromhex(bad['bodies'][hex(owner)]);b[pc-owner]=0x90
  bad['bodies'][hex(owner)]=b.hex();reject(bad,f'dispatch {pc:x}');controls+=1
 for s in SLOTS:
  bad=copy.deepcopy(facts);bad['relocations'][hex(s)]=0x2a01800;reject(bad,'sibling relocation');controls+=1
 for pc in LANDINGS:
  bad=copy.deepcopy(facts);owner=next(a for a,e in OWNERS.items() if a<=pc<e)
  row=next(r for r in bad['lsda'][hex(owner)]['rows'] if r[0]<=pc<r[1]);row[2]=0 if row[2] else 0x2a02719
  reject(bad,'landing');controls+=1
 for pc in RIP:
  bad=copy.deepcopy(facts);key=next(k for k in bad['bodies'] if int(k,16)<=pc<bad['frames'][k]['end'])
  b=bytearray.fromhex(bad['bodies'][key]);i=ins[pc];off=pc-int(key,16)+i.disp_offset
  displacement=struct.unpack_from('<i',b,off)[0];struct.pack_into('<i',b,off,displacement+8)
  bad['bodies'][key]=b.hex();reject(bad,'RIP redirect');controls+=1
 for a in FULL:
  bad=copy.deepcopy(facts);bad['bodies'][hex(a)]=bad['bodies'][hex(a)][:-2];reject(bad,'truncation');controls+=1
 # Retain only the four complete dependency bodies plus compact caller witnesses.
 selected=set(CHECKS)|set(RIP)
 for owner,pc,_,_ in SITES:
  g=groups[owner];n=next(n for n,i in enumerate(g) if i.address==pc);selected.update(i.address for i in g[n-3:n+1])
 records={'target_sha256':PIN,'full_function_bytes':sum(e-a for a,e in FULL.items()),
  'resolved_frame_dispatch_sites':len(SITES),'excluded_stack_sites':['0x2a64bc4','0x2b9102f'],
  'controls':controls,'relocations':facts['relocations'],'functions':{},'caller_witnesses':[]}
 raw=[]
 for a,g in groups.items():
  chosen=g if a in FULL else [i for i in g if i.address in selected]
  f=facts['frames'][hex(a)];entry={'fde':f,'body_sha256':sha(bytes.fromhex(facts['bodies'][hex(a)]))}
  if a in FULL:entry.update(body=facts['bodies'][hex(a)],lsda=facts['lsda'][hex(a)])
  records['functions'][hex(a)]=entry
  raw.append(f'Owner FDE {a:#x}..{f["end"]:#x}; '+('complete body' if a in FULL else 'selected caller witnesses'))
  for i in chosen:
   row=f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip();raw.append(row)
   if a not in FULL:records['caller_witnesses'].append(row)
 output=json.dumps(records,indent=2)+'\n';raw='\n'.join(raw)+'\n'
 if '--write' in sys.argv:
  (HERE/'records.json').write_text(output, encoding="utf-8");(HERE/'raw.txt').write_text(raw, encoding="utf-8")
 else:
  need((HERE/'records.json').read_text(encoding="utf-8")==output,'saved records')
  need((HERE/'raw.txt').read_text(encoding="utf-8")==raw,'saved compact disassembly')
 print(f'PASS: {len(FULL)} complete dependency FDEs / {records["full_function_bytes"]} bytes; 8 frame-based dispatch bindings')
 print(f'PASS: {len(LANDINGS)} LSDA ownership edges; {controls} semantic corruption/boundary controls')
 print('No compiled comparison, execution, whole-poll identity or gate credit.')
if __name__=='__main__':main()
