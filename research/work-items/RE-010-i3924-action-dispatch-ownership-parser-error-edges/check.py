#!/usr/bin/env python3
"""Static constructor-to-indirect-call ownership proof; no target execution."""
import hashlib, io, json, struct, sys
from pathlib import Path
import capstone
from capstone import x86
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREPS=(0x2c36330,0x557cfa0,0x557d3e0)
# wrapper, builder, table, destructor, allocation size, end
BUILDERS=((0x14cbe40,0x14cbfc0,0x63fa1c8,0x14cb660,0x48,0x14cc06b),
          (0x14cbdd0,0x14cc590,0x63fa198,0x14cb790,0x50,0x14cc637),
          (0x14ccab0,0x14cc440,0x63fa408,0x14cb660,0x48,0x14cc4e9))
class Target:
 def __init__(self):
  self.data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
  assert hashlib.sha256(self.data).hexdigest()==SHA
  self.elf=ELFFile(io.BytesIO(self.data));self.sections=list(self.elf.iter_sections())
  _,rows,_=fde_extents(self.data);self.fdes={r['start']:r for r in rows if r['section']=='.text'}
  self.rel={r['r_offset']:r['r_addend'] for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
  self.cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);self.cs.detail=True;self.cache={}
 def off(self,a):
  for s in self.sections:
   if s['sh_addr']<=a<s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS':return s['sh_offset']+a-s['sh_addr']
  raise AssertionError('unmapped')
 def code(self,a):
  if a not in self.cache:
   end=self.fdes[a]['end'];o=self.off(a);v=list(self.cs.disasm(self.data[o:o+end-a],a))
   assert sum(i.size for i in v)==end-a
   self.cache[a]={i.address:i for i in v}
  return self.cache[a]
 def slot(self,i):return i.address+i.size+i.operands[-1].mem.disp
 def dest(self,i):
  p=i.operands[0]
  if p.type==x86.X86_OP_IMM:return p.imm
  if p.type==x86.X86_OP_MEM and p.mem.base==x86.X86_REG_RIP:return self.rel.get(self.slot(i))
 def seq(self,start,pc,expected):
  out=[];c=self.code(start)
  for asm in expected:
   i=c[pc];assert (i.mnemonic+' '+i.op_str).strip()==asm,(hex(pc),asm)
   out.append(row(i));pc+=i.size
  return out
 def reach(self,start):
  c=self.code(start);todo=[start];seen=set()
  while todo:
   a=todo.pop()
   if a in seen:continue
   assert a in c;seen.add(a);i=c[a]
   if i.mnemonic in ('ret','ud2'):continue
   if i.group(capstone.CS_GRP_JUMP):
    if i.operands[0].type==x86.X86_OP_IMM:todo.append(i.operands[0].imm)
    if i.mnemonic=='jmp':continue
   todo.append(a+i.size)
  return seen

def row(i):return {'va':hex(i.address),'bytes':i.bytes.hex(),'asm':(i.mnemonic+' '+i.op_str).strip()}
def prove(t):
 out={'target_sha256':SHA,'preparations':[],'constructors':[],'functions':{}}
 for a in PREPS:
  c=t.code(a);assert t.fdes[a]['end']==a+0x432
  # The instruction offsets are equal in all three copies; assert independently.
  calls=[i for i in c.values() if i.mnemonic=='call' and t.dest(i)==0x150d640]
  assert [i.address-a for i in calls]==[0x3d,0x9e]
  selected=[]
  for i in calls:
   selected+=t.seq(a,i.address-5,['lea rdi, [rsp + 0x10]']);selected.append(row(i));selected+=t.seq(a,i.address+i.size,[
    'cmp byte ptr [rsp + 0x10], 1',f'jne {hex(a+(0x67 if i.address==a+0x3d else 0xbe))}',
    'mov rdi, qword ptr [rsp + 0x18]','mov rax, qword ptr [rdi]','call qword ptr [rax]'])
  indirect=[i.address-a for i in c.values() if i.mnemonic in ('call','jmp') and i.operands[0].type!=x86.X86_OP_IMM and not(i.operands[0].type==x86.X86_OP_MEM and i.operands[0].mem.base==x86.X86_REG_RIP)]
  assert indirect==[0x52,0xb3,0x123,0x421]
  selected+=t.seq(a,a+0xb5,['mov word ptr [r14 + 0x10], 0xbb',f'jmp {hex(a+0xef)}'])
  selected+=t.seq(a,a+0xef,['mov qword ptr [r14], 1','mov rax, qword ptr [rbx]','test rax, rax',f'je {hex(a+0x2c4)}',
   'mov rax, qword ptr [rax + 0x20]','lea rdi, [rbx + 0x18]','mov rsi, qword ptr [rbx + 8]','mov rdx, qword ptr [rbx + 0x10]'])
  selected+=t.seq(a,a+0x112,['add rsp, 0xc8','pop rbx','pop r12','pop r13','pop r14','pop r15','pop rbp','jmp rax'])
  selected+=t.seq(a,a+0x40d,['mov rax, qword ptr [rbx]','test rax, rax',f'je {hex(a+0x424)}','lea rdi, [rbx + 0x18]','mov rsi, qword ptr [rbx + 8]','mov rdx, qword ptr [rbx + 0x10]','call qword ptr [rax + 0x20]'])
  assert c[a+0x11].op_str=='rbx, rcx' and c[a+0x17].op_str=='r14, rdi'
  selected+=t.seq(a,a+0x424,['mov rdi, r14','call 0x63f0a50'])
  normal=t.reach(a);assert a+0x123 in normal and a+0x421 not in normal
  assert {a+0x52,a+0xb3}<=normal
  out['preparations'].append({'start':hex(a),'parser_error_calls':[hex(a+0x52),hex(a+0xb3)],'possible_targets':['0x14cb660','0x14cb790'],
    'normal_callback':hex(a+0x123),'cleanup_only_callback':hex(a+0x421),'selected_instructions':selected})
 parser=t.code(0x150d640)
 pcalls=[i for i in parser.values() if i.mnemonic=='call' and i.operands[0].type==x86.X86_OP_IMM]
 assert [t.dest(i) for i in pcalls]==[0x14cbe40,0x14cbdd0,0x14ccab0]
 # Every direct producer returns in RAX into the common error object store.
 paths=[t.seq(0x150d640,0x150d857,['jmp 0x150d925']),t.seq(0x150d640,0x150d8e5,['jmp 0x150d925']),
 t.seq(0x150d640,0x150d925,['mov qword ptr [rbx + 8], rax','mov byte ptr [rbx], 1'])]
 assert parser[0x150d651].op_str=='rbx, rdi'
 stores=[i for i in parser.values() if i.mnemonic=='mov' and i.op_str=='byte ptr [rbx], 1'];assert len(stores)==1
 out['parser']={'calls':[row(i) for i in pcalls],'error_return':paths}
 for wrapper,builder,table,drop,size,end in BUILDERS:
  wc=t.code(wrapper);bc=t.code(builder);normal=t.reach(wrapper)
  calls=[i for i in wc.values() if i.address in normal and i.mnemonic=='call' and t.dest(i)==builder];assert len(calls)==1
  # After builder call, only stack restoration/pop/ret: RAX is preserved.
  pc=calls[0].address+calls[0].size
  while wc[pc].mnemonic!='ret':
   i=wc[pc];assert i.mnemonic in ('add','pop') and 'rax' not in i.op_str;pc+=i.size
  assert t.fdes[builder]['end']==end
  lea=bc[builder+5];assert lea.mnemonic=='lea' and t.slot(lea)==table and t.rel[table]==drop
  stack=0 if size==0x50 else 8
  stackop='[rsp]' if stack==0 else '[rsp + 8]'
  origin=t.seq(builder,lea.address+lea.size,[f'mov qword ptr {stackop}, rax'])
  load=[i for i in bc.values() if i.mnemonic=='movups' and i.op_str==f'xmm0, xmmword ptr {stackop}'];assert len(load)==1
  write=[i for i in bc.values() if i.mnemonic=='movups' and i.op_str=='xmmword ptr [rax], xmm0'];assert len(write)==1
  between=[i for i in bc.values() if load[0].address<i.address<write[0].address]
  assert not any(i.operands and i.operands[0].type==x86.X86_OP_REG and i.reg_name(i.operands[0].reg) in ('rax','eax','xmm0') for i in between)
  alloc=[i for i in bc.values() if i.mnemonic=='mov' and i.op_str==f'edi, {hex(size)}'];assert len(alloc)==1
  nexti=bc[alloc[0].address+alloc[0].size];assert nexti.mnemonic=='call' and t.slot(nexti)==0x64df480
  # The callback is object-owning destruction: optional metadata drop, then deallocate object size.
  dc=t.code(drop)
  assert any(i.mnemonic=='call' and t.dest(i)==0x1553950 for i in dc.values())
  tails=[i for i in dc.values() if i.mnemonic=='jmp'];assert len(tails)==1 and t.slot(tails[0])==0x64df4a0
  assert any(i.mnemonic=='mov' and i.op_str==f'esi, {hex(size)}' for i in dc.values())
  out['constructors'].append({'wrapper':hex(wrapper),'builder':hex(builder),'table':hex(table),'table_raw':t.data[t.off(table):t.off(table)+8].hex(),
    'relocation_type':8,'slot_zero_target':hex(drop),'allocation_size':size,
    'destructor_evidence':[row(i) for i in dc.values() if i.mnemonic in ('cmp','test','je','jne','call','jmp') or (i.mnemonic=='mov' and i.op_str.startswith(('esi,','rsi,','rdi,')))],
    'selected_instructions':[row(calls[0]),row(lea),*origin,row(alloc[0]),row(nexti),row(load[0]),row(write[0]),row(tails[0])]})
 starts=set(PREPS)|{0x150d640}|{x for b in BUILDERS for x in (b[0],b[1],b[3])}
 for a in sorted(starts):
  c=t.code(a);end=t.fdes[a]['end'];o=t.off(a)
  for i in c.values():
   if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==x86.X86_OP_IMM:assert i.operands[0].imm in c
  out['functions'][hex(a)]={'end':hex(end),'file_offset':hex(o),'length':end-a,'sha256':hashlib.sha256(t.data[o:o+end-a]).hexdigest(),'fde':hex(t.fdes[a]['fde']),'lsda':t.fdes[a]['lsda']}
 return out

def controls(t):
 count=0
 def reject():
  nonlocal count
  try:prove(t)
  except (AssertionError,KeyError):count+=1;return
  raise AssertionError('corruption accepted')
 # Corrupt each separate relation in memory; no target files are modified.
 for table in (b[2] for b in BUILDERS):
  old=t.rel[table];t.rel[table]=old+1;reject();t.rel[table]=old
 for a in PREPS:
  for off,pattern in ((0x48,b'\x74'),(0x52,b'\xff\x50\x08'),(0x123,b'\xff\xd0')):
   c=t.code(a);i=c[a+off];bad=pattern+bytes(i.bytes)[len(pattern):];c[a+off]=next(t.cs.disasm(bad,a+off));reject();c[a+off]=i
  old=t.fdes[a]['end'];t.fdes[a]['end']=old-1;reject();t.fdes[a]['end']=old
 for a,off in ((0x150d640,0x2e5),(0x14cbfc0,5),(0x14cc590,5),(0x14cc440,5)):
  c=t.code(a);i=c[a+off];bad=bytearray(i.bytes);bad[-1]^=1;c[a+off]=next(t.cs.disasm(bytes(bad),a+off));reject();c[a+off]=i
 return count
if __name__=='__main__':
 t=Target();out=prove(t);n=controls(t);assert prove(t)==out
 path=HERE/'observations.json'
 if '--record' in sys.argv:path.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n', encoding="utf-8")
 else:assert json.loads(path.read_text(encoding="utf-8"))==out
 print(json.dumps({'sha256':SHA,'resolved_parser_error_call_sites':6,'constructor_paths':3,'distinct_cleanup_targets':2,'fde_extents':len(out['functions']),'negative_controls_rejected':n,'capstone':capstone.__version__,'target_executed':False},sort_keys=True))
