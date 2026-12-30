#!/usr/bin/env python3
"""MIT; static LSDA/CFG evidence only, never executes target instructions."""
import argparse, hashlib, io, json, pathlib, sys
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x5824840,0x5824b5b
MD=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); MD.detail=True
UNKNOWN=frozenset({'unknown'})
SLOT=frozenset({'slot:0x64e4cb8'})

def uleb(b,p,end):
 v=0
 for shift in range(0,70,7):
  assert p<end,'truncated ULEB'
  c=b[p];p+=1;v|=(c&127)<<shift
  if c<128:return v,p
 raise AssertionError('oversized ULEB')

def lsda(b,base,end):
 # This packet supports only the encodings observed in this LSDA.
 assert b[:2]==bytes.fromhex('ff9b')
 offset,p=uleb(b,2,len(b));type_base=p+offset
 assert b[p]==1;p+=1
 length,p=uleb(b,p,len(b));stop=p+length
 assert stop<=len(b) and type_base+1<=len(b)
 rows=[]
 while p<stop:
  fields=[]
  for _ in range(4):v,p=uleb(b,p,stop);fields.append(v)
  a,n,l,action=fields
  assert n>0 and base<=base+a<base+a+n<=end
  assert not l or base<=base+l<end
  rows.append({'start':base+a,'end':base+a+n,'landing':base+l if l else None,'action':action})
 assert p==stop
 assert all(x['end']<=y['start'] for x,y in zip(rows,rows[1:]))
 # Action 1 is an exception-specification filter -1 with no next action.
 assert b[stop:type_base]==bytes.fromhex('7f0000')
 assert b[type_base]==0  # empty exception-specification list
 assert {r['action'] for r in rows}=={0,1}
 return rows,type_base+1

def flow(ins,rows,noreturn,extra=()):
 """Single-register may-provenance with SysV r12 preservation on call/unwind.
 Calls otherwise fall through. All branches joined; no condition execution.
 """
 code={i.address:i for i in ins};states={ins[0].address:frozenset({'entry:r12'})};todo=list(states)
 edges=set()
 while todo:
  a=todo.pop();i=code[a];value=states[a];ops=i.operands
  _,writes=i.regs_access()
  if any(i.reg_name(r) in ('r12','r12d','r12w','r12b') for r in writes):
   value=UNKNOWN
   if i.mnemonic=='mov' and ops[0].type==X86_OP_REG and i.reg_name(ops[0].reg)=='r12' and ops[1].type==X86_OP_MEM and ops[1].mem.base==X86_REG_RIP:
    value=frozenset({f'slot:{a+i.size+ops[1].mem.disp:#x}'})
  succ=[];nxt=a+i.size
  if i.group(cs.CS_GRP_CALL):
   if a not in noreturn and nxt in code:succ.append((nxt,'normal'))
   for r in rows:
    if r['start']<=a<r['end'] and r['landing'] is not None:succ.append((r['landing'],'exception'))
  elif i.group(cs.CS_GRP_JUMP):
   if ops[0].type==X86_OP_IMM and ops[0].imm in code:succ.append((ops[0].imm,'normal'))
   if i.mnemonic!='jmp' and nxt in code:succ.append((nxt,'normal'))
  elif not i.group(cs.CS_GRP_RET) and i.mnemonic not in ('ud2','int3') and nxt in code:succ.append((nxt,'normal'))
  succ.extend((z,'injected') for x,z in extra if x==a)
  for z,kind in succ:
   assert z in code,'landing not instruction boundary'
   edges.add((a,z,kind));joined=states.get(z,frozenset())|value
   if joined!=states.get(z):states[z]=joined;todo.append(z)
 return states,sorted(edges)

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
 assert hashlib.sha256(data).hexdigest()==DIGEST
 elf=ELFFile(io.BytesIO(data))
 def offset(a,n):
  for s in elf.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return s['sh_offset']+a-s['sh_addr']
  raise AssertionError('unbacked VA')
 def raw(a,n):o=offset(a,n);return data[o:o+n]
 _,fs=eh_frame_records(data);fdes={f['start']:f for f in fs}
 f=fdes[START];assert f['end']==END and f['lsda']==0x3d1168
 body=raw(START,END-START);ins=list(MD.disasm(body,START));code={i.address:i for i in ins}
 assert sum(i.size for i in ins)==END-START
 rows,n=lsda(raw(f['lsda'],64),START,END)
 expected=[(0x5824985,0x5824b42,0),(0x58249d4,0x5824b20,0),(0x5824a6b,0x5824ac0,0),(0x5824aaa,0x5824b40,0),(0x5824b15,0x5824b1a,1),(0x5824b32,0x5824b3a,1),(0x5824b48,0x5824b55,1)]
 calls=[(i.address,r['landing'],r['action']) for i in ins if i.group(cs.CS_GRP_CALL) for r in rows if r['start']<=i.address<r['end'] and r['landing'] is not None]
 assert calls==expected
 for r in rows:
  assert r['start'] in code and (r['end'] in code or r['end']==END)
  assert r['landing'] is None or r['landing'] in code
 relocs={}
 for s in elf.iter_sections():
  if s['sh_type']=='SHT_RELA':
   for r in s.iter_relocations():
    if r['r_offset'] in (0x64df498,0x64e4cb8,0x64df4c0):relocs[r['r_offset']]=(r['r_info_type'],r['r_addend'])
 assert relocs=={0x64df498:(8,0x141e264),0x64e4cb8:(8,0x5a8e7c0),0x64df4c0:(8,0x1680cab)}
 # Allocator failure helper has two forward paths, both ending at a trap.
 # Trap byte immediately follows its actual FDE; included explicitly, not as body.
 alloc=fdes[0x141e264];assert alloc['end']==0x141e279
 ai=list(MD.disasm(raw(alloc['start'],22),alloc['start']))
 assert [(i.mnemonic,i.op_str) for i in ai]==[('push','rbp'),('mov','rbp, rsp'),('test','rdi, rdi'),('jne','0x141e273'),('call','qword ptr [rip + 0x50c143d]'),('call','qword ptr [rip + 0x50c1217]'),('int3','')]
 assert code[0x5824aba].mnemonic=='call' and code[0x5824aba].operands[0].mem.disp+0x5824ac0==0x64df498
 # Authenticate PLT _Unwind_Resume binding rather than inferring noreturn by name proximity.
 plt=list(MD.disasm(raw(0x63f0a50,6),0x63f0a50))[0]
 assert plt.mnemonic=='jmp';slot=plt.address+plt.size+plt.operands[0].mem.disp
 unwind=[]
 for s in elf.iter_sections():
  if s['sh_type']=='SHT_RELA':
   sym=elf.get_section(s['sh_link'])
   for r in s.iter_relocations():
    if r['r_offset']==slot:unwind.append((r['r_info_type'],sym.get_symbol(r['r_info_sym']).name))
 assert unwind==[(7,'_Unwind_Resume')]
 for a in (0x5824ae9,0x5824b50):assert code[a].mnemonic=='call' and code[a].operands[0].imm==0x63f0a50
 noreturn={0x5824aba,0x5824ae9,0x5824b50}
 states,edges=flow(ins,rows,noreturn)
 assert states[0x5824ac0]==SLOT and states[0x5824b15]==SLOT
 assert code[0x5824b15].op_str=='r12'
 normal,_=flow(ins,[],noreturn);assert 0x5824b15 not in normal
 incoming=[e for e in edges if e[1]==0x5824ac0];assert incoming==[(0x5824a6b,0x5824ac0,'exception')]
 # Semantic controls run on decoded bytes/tables without whole-image hash gate.
 controls=[]
 def reject(name,fn):
  try:fn()
  except AssertionError:controls.append(name)
  else:raise AssertionError('accepted corruption: '+name)
 def singleton(seq=ins,tab=rows,nr=noreturn,extra=()):
  s,_=flow(seq,tab,nr,extra);assert s.get(0x5824b15)==SLOT
 mutated=bytearray(body);mutated[0x5824a45-START+3]^=8
 reject('wrong_release_slot',lambda:singleton(list(MD.disasm(mutated,START))))
 reject('allocator_fallthrough',lambda:singleton(nr=noreturn-{0x5824aba}))
 def no_resume_fallthrough(nr):
  _,es=flow(ins,rows,nr);assert not any(a==0x5824ae9 and kind=='normal' for a,z,kind in es)
 reject('unwind_resume_fallthrough',lambda:no_resume_fallthrough(noreturn-{0x5824ae9}))
 reject('callback_exception_to_wrong_cleanup',lambda:singleton(extra=[(0x5824985,0x5824ac0)]))
 reject('missing_release_exception_edge',lambda:singleton(tab=[r for r in rows if r['start']!=0x5824a6b]))
 reject('truncated_lsda',lambda:lsda(raw(f['lsda'],n-1),START,END))
 reject('truncated_fde',lambda:lsda(raw(f['lsda'],64),START,END-1))
 # Separate operand control: this must never claim r13 has the r12 proof.
 bad=bytearray(code[0x5824b15].bytes);bad[-1]^=1
 reject('wrong_call_register',lambda:assert_r12(bad))
 # Instruction-backed suffix ownership arithmetic; no target execution.
 shape={0x5824a38:('add','r14, 0x48'),0x5824a3c:('mov','r15d, 1'),0x5824a42:('sub','r15, rax'),0x5824a50:('add','r14, 0x28'),0x5824a54:('inc','r15'),0x5824a5d:('mov','rax, qword ptr [r14 - 0x28]'),0x5824a67:('lea','rdi, [r14 - 0x28]'),0x5824ac3:('test','r15, r15'),0x5824aee:('neg','r15'),0x5824b00:('add','r14, 0x28'),0x5824b04:('dec','r15'),0x5824b09:('mov','rax, qword ptr [r14]'),0x5824b12:('mov','rdi, r14')}
 for a,pair in shape.items():assert (code[a].mnemonic,code[a].op_str)==pair
 suffix_cases=[]
 for count in (1,2,7,0x6666,0x6667):
  for index in sorted({0,count//2,count-1}):
   cursor=72+40*index;counter=1-count+index
   remaining=-counter
   assert remaining==count-index-1
   assert cursor==32+40*(index+1)
   assert cursor+40*remaining==32+40*count
   suffix_cases.append({'initialized':count,'throwing_index':index,'remaining':remaining,'first_remaining_arc_offset':cursor})
 # The zero-initialized case bypasses the first release loop via 0x5824a31.
 assert (code[0x5824a31].mnemonic,code[0x5824a31].op_str)==('je','0x5824a70')
 report={'target_sha256':DIGEST,'fde':f,'file_offset':hex(offset(START,len(body))),'body_sha256':hashlib.sha256(body).hexdigest(),'lsda_bytes':raw(f['lsda'],n).hex(),'lsda_size':n,'lsda_rows':rows,'exception_call_edges':calls,'cleanup_incoming':incoming,'resolved_call':{'site':hex(0x5824b15),'register':'r12','slot':'0x64e4cb8','target':'0x5a8e7c0'},'normal_reachable':len(normal),'exception_cfg_reachable':len(states),'decoded_instructions':len(ins),'noreturn_sites':[hex(x) for x in sorted(noreturn)],'allocator_fde':alloc,'allocator_body_sha256':hashlib.sha256(raw(alloc['start'],21)).hexdigest(),'unwind_plt_slot':hex(slot),'controls_rejected':controls,'suffix_boundary_cases':suffix_cases,'tools':{'capstone':cs.__version__}}
 excerpts=[f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in ins if i.address>=0x5824a18 or i.group(cs.CS_GRP_CALL)]
 excerpts += [f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in ai]
 for name,content in [('observations.json',json.dumps(report,indent=2,sort_keys=True)+'\n'),('selected-instructions.tsv','\n'.join(excerpts)+'\n')]:
  if args.write:(P/name).write_text(content, encoding="utf-8")
  else:assert (P/name).read_text(encoding="utf-8")==content,name
 print(f'PASS: 795-byte FDE; {len(rows)} LSDA rows, {len(calls)} exceptional call edges; r12 cleanup binding; {len(controls)} controls rejected')

def assert_r12(b):
 i=list(MD.disasm(b,0x5824b15))[0];assert i.mnemonic=='call' and i.op_str=='r12'
if __name__=='__main__':main()
