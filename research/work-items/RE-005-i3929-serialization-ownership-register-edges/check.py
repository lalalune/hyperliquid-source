#!/usr/bin/env python3
"""MIT. Static reaching-definition proof; no target execution or emulation."""
import argparse, hashlib, io, json, pathlib, sys
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=pathlib.Path(__file__).resolve().parents[3]
P=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS=json.loads((P/'bounds.json').read_text(encoding="utf-8"))
MD=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); MD.detail=True
# Expected register-call bindings, independently checked against target CFG.
EXPECTED={0x4fb788b:('slot',0x64df508),0x4fb78fb:('slot',0x64df508),
 0x4fb7a64:('slot',0x64df508),0x4fb7ac2:('slot',0x64df508),
 0x4fbb13d:('slot',0x64df508),0x4fbb1a6:('slot',0x64df508),
 0x5825046:('input','rdx'),0x5825fd7:('input','rdx'),
 0x5825a69:('input','rdx'),0x5824470:('input','rdx'),
 0x5824985:('input','rdx'),0x5824a6b:('slot',0x64e4cb8)}
BINDINGS={0x5aac979:(0x5824f20,0x5ab7f10),0x4fbaed0:(0x5824840,0x4e04e90),
 0x59d5f13:(0x5824340,0x4e182e0),0x4de6489:(0x5825e60,0x5820e50),
 0x5969038:(0x58258f0,0x5820c70)}
REGS=['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp']+[f'r{i}' for i in range(8,16)]
CALLER={'rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11'}
UNKNOWN=frozenset({('unknown',None)})
def canonical(name):
 for full,aliases in [('rax',['eax','ax','al','ah']),('rbx',['ebx','bx','bl','bh']),('rcx',['ecx','cx','cl','ch']),('rdx',['edx','dx','dl','dh']),('rsi',['esi','si','sil']),('rdi',['edi','di','dil']),('rbp',['ebp','bp','bpl']),('rsp',['esp','sp','spl'])]:
  if name==full or name in aliases:return full
 for i in range(8,16):
  if name in [f'r{i}',f'r{i}d',f'r{i}w',f'r{i}b']:return f'r{i}'
 return name

def flow(ins):
 """Normal CFG only. Join all predecessors; calls obey SysV AMD64 clobbers.
 No branch conditions evaluated; no instruction execution. LSDA edges excluded.
 """
 rows={i.address:i for i in ins}; states={ins[0].address:{r:frozenset({('input',r)}) for r in REGS}}
 todo=[ins[0].address]; successors={}
 while todo:
  a=todo.pop(); i=rows[a]; before=states[a]; after=before.copy(); ops=i.operands
  _,writes=i.regs_access()
  for r in writes:
   n=canonical(i.reg_name(r))
   if n in after:after[n]=UNKNOWN
  if i.mnemonic in ('mov','lea') and len(ops)==2 and ops[0].type==X86_OP_REG and ops[0].size==8:
   dest=canonical(i.reg_name(ops[0].reg)); src=ops[1]; val=UNKNOWN
   if i.mnemonic=='mov' and src.type==X86_OP_REG:val=before.get(canonical(i.reg_name(src.reg)),UNKNOWN)
   elif src.type==X86_OP_MEM and src.mem.base==X86_REG_RIP and not src.mem.index:
    val=frozenset({('slot' if i.mnemonic=='mov' else 'address',i.address+i.size+src.mem.disp)})
   after[dest]=val
  if i.group(cs.CS_GRP_CALL):
   for r in CALLER:after[r]=UNKNOWN
  nxt=i.address+i.size; succ=[]
  if i.group(cs.CS_GRP_JUMP):
   if ops[0].type==X86_OP_IMM and ops[0].imm in rows:succ.append(ops[0].imm)
   if i.mnemonic!='jmp' and nxt in rows:succ.append(nxt)
  elif not i.group(cs.CS_GRP_RET) and i.mnemonic not in ('ud2','int3') and nxt in rows:succ.append(nxt)
  successors[a]=succ
  for n in succ:
   joined={r:states[n][r]|after[r] for r in REGS} if n in states else after.copy()
   if n not in states or joined!=states[n]:states[n]=joined;todo.append(n)
 return states,successors

def inspect(data,guards=True):
 elf=ELFFile(io.BytesIO(data))
 def raw(a,n):
  for s in elf.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    return data[s['sh_offset']+a-s['sh_addr']:s['sh_offset']+a-s['sh_addr']+n]
  raise AssertionError('unbacked range')
 if guards:assert hashlib.sha256(data).hexdigest()==DIGEST
 _,fdes=eh_frame_records(data)
 fdes={r['start']:r for r in fdes}
 reloc={}
 for s in elf.iter_sections():
  if s['sh_type']=='SHT_RELA':
   symtab=elf.get_section(s['sh_link']) if s['sh_link'] else None
   for r in s.iter_relocations():
    if r['r_offset'] in (0x64df508,0x64e4cb8,0x64df4a0):
     reloc[r['r_offset']]={'type':r['r_info_type'],'addend':r['r_addend'],'symbol':symtab.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else None}
 assert reloc[0x64df508]=={'type':6,'addend':0,'symbol':'memcpy'}
 assert reloc[0x64e4cb8]=={'type':8,'addend':0x5a8e7c0,'symbol':None}
 assert reloc[0x64df4a0]=={'type':8,'addend':0x635de30,'symbol':None}
 resolved={}; bindings={}; unresolved=[]; excerpts=[]; cfg={}; bytecount=0
 for role,b in BOUNDS.items():
  a,z=int(b['start'],16),int(b['end'],16); body=raw(a,z-a)
  assert fdes[a]==b['enclosing_fde']
  assert fdes[a]['end']==z
  if guards:assert hashlib.sha256(body).hexdigest()==b['sha256']
  ins=list(MD.disasm(body,a));assert ins and ins[-1].address+ins[-1].size==z
  assert sum(i.size for i in ins)==z-a
  states,edges=flow(ins);bytecount+=len(body)
  cfg[role]={'normal_reachable_instructions':len(states),'decoded_instructions':len(ins),'normal_cfg_edges':sum(map(len,edges.values()))}
  for i in ins:
   if i.group(cs.CS_GRP_CALL) and i.operands[0].type==X86_OP_REG:
    vals=states.get(i.address,{}).get(canonical(i.reg_name(i.operands[0].reg)),UNKNOWN)
    if i.address in EXPECTED:
     assert vals==frozenset({EXPECTED[i.address]}),(hex(i.address),vals)
     resolved[hex(i.address)]={'role':role,'binding':EXPECTED[i.address]}
    else:unresolved.append({'site':hex(i.address),'role':role,'normal_cfg_reachable':i.address in states})
   if i.address in BINDINGS:
    dst,cb=BINDINGS[i.address]
    assert i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==dst
    assert states[i.address]['rdx']==frozenset({('address',cb)}),(hex(i.address),states[i.address]['rdx'])
    assert cb in fdes
    bindings[hex(i.address)]={'vector':hex(dst),'callback':hex(cb),'callback_fde':fdes[cb]}
   # Compact raw evidence: calls, register definition sources, and branches.
   if role=='attachment_arc_drop' or i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP) or (i.mnemonic in ('mov','lea') and any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands)):
    excerpts.append(f'{role}\t{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
 assert len(resolved)==12 and len(bindings)==5
 assert unresolved==[{'site':'0x5824b15','role':'attachment_vector','normal_cfg_reachable':True}],unresolved
 return {'target_sha256':DIGEST,'fde_count':len(BOUNDS),'fde_bytes':bytecount,'resolved_register_calls':resolved,'contextual_callback_bindings':bindings,'unresolved_exceptional_calls':unresolved,'relocations':{hex(k):v for k,v in reloc.items()},'cfg':cfg},excerpts

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes(); report,raw=inspect(data)
 # Each semantic mutation bypasses target/body digests and must fail deeper checks.
 controls=[]
 for name,va,old,new in [('wrong_memcpy_slot',0x4fb787f,'4c8b25827c5201','4c8b258a7c5201'),('callback_wrong_input',0x5824851,'4989d6','4989ce'),('call_wrong_register',0x4fb788b,'41ffd4','41ffd5'),('callback_address_shift',0x4fbaec1,'488d15c89fe4ff','488d15c99fe4ff')]:
  elf=ELFFile(io.BytesIO(data)); sec=next(s for s in elf.iter_sections() if s['sh_addr']<=va<s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS');off=sec['sh_offset']+va-sec['sh_addr']
  assert data[off:off+len(bytes.fromhex(old))]==bytes.fromhex(old)
  changed=bytearray(data);changed[off:off+len(bytes.fromhex(new))]=bytes.fromhex(new)
  try:inspect(bytes(changed),False)
  except AssertionError:controls.append(name)
  else:raise AssertionError('mutation accepted: '+name)
 # Relocation corruption bypasses both target and body hashes.
 elf=ELFFile(io.BytesIO(data)); changed=bytearray(data)
 for sec in elf.iter_sections():
  if sec['sh_type']=='SHT_RELA':
   for idx,r in enumerate(sec.iter_relocations()):
    if r['r_offset']==0x64e4cb8:
     changed[sec['sh_offset']+idx*24+16]^=1
 try:inspect(bytes(changed),False)
 except AssertionError:controls.append('drop_relocation_addend')
 else:raise AssertionError('relocation mutation accepted')
 # Boundary control against the independently parsed FDE, hashes bypassed.
 saved=BOUNDS['block']['end'];BOUNDS['block']['end']=hex(int(saved,16)-1)
 try:
  try:inspect(data,False)
  except AssertionError:controls.append('truncated_claimed_fde')
  else:raise AssertionError('boundary mutation accepted')
 finally:BOUNDS['block']['end']=saved
 # Synthetic CFG boundary control: a branch bypassing the sole slot definition
 # must retain unknown input provenance. This is analysis-algorithm testing only.
 test=list(MD.disasm(bytes.fromhex('74074c8b250000000041ffd4c3'),0x1000))
 states,_=flow(test);assert states[0x1009]['r12']==frozenset({('input','r12'),('slot',0x1009)})
 # Positive control: removing the bypass yields a unique slot provenance.
 straight=list(MD.disasm(bytes.fromhex('90904c8b250000000041ffd4c3'),0x1000))
 straight_states,_=flow(straight);assert straight_states[0x1009]['r12']==frozenset({('slot',0x1009)})
 report['controls_rejected']=controls;report['branch_bypass_control']='pass'
 text=json.dumps(report,indent=2,sort_keys=True)+'\n'; excerpt='\n'.join(raw)+'\n'
 if args.write:(P/'observations.json').write_text(text, encoding="utf-8");(P/'selected-instructions.tsv').write_text(excerpt, encoding="utf-8")
 else:assert (P/'observations.json').read_text(encoding="utf-8")==text;assert (P/'selected-instructions.tsv').read_text(encoding="utf-8")==excerpt
 print(f'PASS: {report["fde_count"]} FDEs / {report["fde_bytes"]} bytes; 12 register edges, 5 caller bindings; 1 cleanup edge left open; 6 semantic/extent mutations rejected; branch bypass rejected')
 print('Static analysis only; no target execution, masks, source-byte identity or full-scope gate claim.')
if __name__=='__main__':main()
