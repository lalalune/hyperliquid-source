#!/usr/bin/env python3
"""Offline static data-flow checks. Never execute or emulate the captured ELF."""
import hashlib, io, json, sys
from pathlib import Path
import capstone
from capstone import x86
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Concrete table identities; not a claim of exhaustive runtime producers.
TABLES = {
 0x6403fc0: (0x161bd20,0x161bce0,0x6403fc0),
 0x6404008: (0x161bcf0,0x161bc50,0x6404008),
 0x64040c0: (0x161c5d0,0x161c3f0,0x6404008),
 0x64040e8: (0x161c620,0x161c4c0,0x6404008),
 0x6404170: (0x161cf40,0x161cf00,0x6404170),
}
ENDS = {0x2c33880:0x2c343a9,0x5577ed0:0x55788d8,0x55774c0:0x5577ec8,
 0x567a040:0x567a320,0x2c36330:0x2c36762,0x557cfa0:0x557d3d2,0x557d3e0:0x557d812,
 0x161bd20:0x161bd3e,0x161bcf0:0x161bd1b,0x161c5d0:0x161c617,0x161c620:0x161c66b,
 0x161cf40:0x161cf6b,0x161bec0:0x161bfe8,0x161bce0:0x161bce1,0x161bc50:0x161bcda,0x161cf00:0x161cf36}
# handler, preparation, second-clone setup, call, output stack, local object stack,
# preparation argument stack, preparation call, first-clone copy, first output stack
CASES = (
 (0x2c33880,0x2c36330,0x2c33ef9,0x2c33f10,0x170,0x40,0x2e0,0x2c34032,0x2c33a02,0x170),
 (0x5577ed0,0x557cfa0,0x55784c0,0x55784d7,0xc0,0x30,0x300,0x55785f9,0x5577fb6,0x120),
 (0x55774c0,0x557d3e0,0x5577ab0,0x5577ac7,0xc0,0x30,0x300,0x5577be9,0x55775a6,0x120),
)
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
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a<s['sh_addr']+s['sh_size']:return s['sh_offset']+a-s['sh_addr']
  raise AssertionError('unmapped VA')
 def code(self,a):
  if a not in self.cache:
   assert self.fdes[a]['end']==ENDS[a]
   o=self.off(a);v=list(self.cs.disasm(self.data[o:o+ENDS[a]-a],a))
   assert sum(i.size for i in v)==ENDS[a]-a
   self.cache[a]={i.address:i for i in v}
  return self.cache[a]
 def seq(self,a,pc,expected):
  rows=[]
  for asm in expected:
   i=self.code(a)[pc];assert asm==(i.mnemonic+' '+i.op_str).strip(),(hex(pc),asm,i.op_str)
   rows.append(i);pc+=i.size
  return rows
 def rip(self,i):
  p=i.operands[-1];assert p.type==x86.X86_OP_MEM and p.mem.base==x86.X86_REG_RIP
  return i.address+i.size+p.mem.disp
 def graph(self,a):
  c=self.code(a);edges={}
  for pc,i in c.items():
   nexts=[]
   if i.mnemonic not in ('ret','ud2'):
    if i.group(capstone.CS_GRP_JUMP):
     if i.operands[0].type==x86.X86_OP_IMM:
      assert i.operands[0].imm in c;nexts.append(i.operands[0].imm)
     if i.mnemonic!='jmp':nexts.append(pc+i.size)
    else:nexts.append(pc+i.size)
   edges[pc]=[q for q in nexts if q in c]
  return edges
 def reachable(self,a,start=None,blocked=None):
  edges=self.graph(a);todo=[a if start is None else start];seen=set()
  while todo:
   p=todo.pop()
   if p in seen or p==blocked:continue
   seen.add(p);todo.extend(edges[p])
  return seen
 def dominates(self,a,first,last):
  assert last in self.reachable(a) and last not in self.reachable(a,blocked=first),(hex(first),hex(last))

def text(i):return f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()

def copy_flow(t,a,lo,hi,source,dest):
 """Static byte provenance for a straight-line mov/lea block, not instruction execution."""
 c=t.code(a);mem={source+k:('clone-byte',k) for k in range(32)};regs={};selected=[]
 def read(p):
  if p.type==x86.X86_OP_REG:return regs.get(p.reg,[None]*p.size)
  if p.type==x86.X86_OP_MEM:
   assert p.mem.base==x86.X86_REG_RSP and p.mem.index==0
   return [mem.get(p.mem.disp+k) for k in range(p.size)]
  return [None]*p.size
 pc=lo
 while pc<hi:
  i=c[pc];assert i.mnemonic in ('mov','movaps','movups','lea'),text(i)
  d,s=i.operands
  if i.mnemonic=='lea':
   assert s.type==x86.X86_OP_MEM and s.mem.base==x86.X86_REG_RSP and s.mem.index==0
  value=read(s) if i.mnemonic!='lea' else [('stack-address',s.mem.disp)]*d.size
  if d.type==x86.X86_OP_REG:regs[d.reg]=value
  else:
   assert d.type==x86.X86_OP_MEM and d.mem.base==x86.X86_REG_RSP and d.mem.index==0
   for k,v in enumerate(value):mem[d.mem.disp+k]=v
  if any(v is not None and v[0]=='clone-byte' for v in value):selected.append(i)
  pc+=i.size
 assert pc==hi
 assert [mem.get(dest+k) for k in range(32)]==[('clone-byte',k) for k in range(32)]
 assert regs[x86.X86_REG_RCX]==[('stack-address',dest)]*8
 return selected

def prove(t):
 evidence=[];out={'target_sha256':SHA,'conditional_table_transitions':[], 'handler_paths':[], 'functions':{}}
 def seq(a,pc,items):
  v=t.seq(a,pc,items);evidence.extend(v);return v
 for a,end in ENDS.items():
  assert t.fdes[a]['end']==end
  t.code(a);t.graph(a)
  o=t.off(a);out['functions'][hex(a)]={'end':hex(end),'file_offset':hex(o),'length':end-a,'fde':hex(t.fdes[a]['fde']),'lsda':t.fdes[a]['lsda'],'sha256':hashlib.sha256(t.data[o:o+end-a]).hexdigest()}
 for table,(clone,drop,after) in TABLES.items():
  assert t.rel[table]==clone and t.rel[table+0x20]==drop
  out['conditional_table_transitions'].append({'input':hex(table),'clone':hex(clone),'input_drop':hex(drop),'after_first_clone':hex(after),'after_second_clone':hex(TABLES[after][2]),'preparation_drop':hex(TABLES[after][1]),'relocations':[[hex(table+k),hex(t.rel[table+k])] for k in range(0,40,8)],'raw_table':t.data[t.off(table):t.off(table)+40].hex()})
 # Every normal return path in these clone implementations sets a fixed table.
 for a,lea,store,ret,table,reg in (
  (0x161bd20,0x161bd33,0x161bd3a,0x161bd3d,0x6403fc0,'rcx'),
  (0x161bcf0,0x161bd06,0x161bd0d,0x161bd13,0x6404008,'rax'),
  (0x161c5d0,0x161c5f2,0x161c5f9,0x161c600,0x6404008,'rax'),
  (0x161c620,0x161c642,0x161c649,0x161c650,0x6404008,'rax'),
  (0x161cf40,0x161cf56,0x161cf5d,0x161cf63,0x6404170,'rax'),
  (0x161bec0,0x161bf36,0x161bf3d,0x161bf4e,0x6404008,'rax'),
  (0x161bec0,0x161bf62,0x161bf69,0x161bf84,0x6404008,'rax')):
  c=t.code(a);i=c[lea]
  assert (i.mnemonic=='lea' and t.rip(i)==table) or (i.mnemonic=='mov' and t.rel[t.rip(i)]==table)
  evidence.append(i);seq(a,store,[f'mov qword ptr [{"r14" if a==0x161bec0 else "rdi"}], {reg}'])
  t.dominates(a,store,ret)
  assert c[ret].mnemonic in ('ret','jmp')
  if a in (0x161bd20,0x161bcf0,0x161cf40):
   assert [i.address for i in c.values() if i.mnemonic=='ret']==[ret]
 # Alternate promotable paths delegate to the same producer and preserve the output pointer.
 for a,call,ret in ((0x161c5d0,0x161c607,0x161c610),(0x161c620,0x161c65b,0x161c664)):
  seq(a,call,['call 0x161bec0','mov rax, rbx','pop rbx','ret'])
  t.dominates(a,call,ret)
  assert {i.address for i in t.code(a).values() if i.mnemonic=='ret'}=={a+(0x30 if a==0x161c5d0 else 0x30),ret}
 # The promoted helper's second ordinary exit is a deallocation tail, after output assignment.
 assert t.code(0x161bec0)[0x161bf84].mnemonic=='jmp' and t.rip(t.code(0x161bec0)[0x161bf84])==0x64df4a0
 assert [i.address for i in t.code(0x161bec0).values() if i.mnemonic=='ret']==[0x161bf4e]
 # Four-word input clone ABI is the same inline and in the outlined payload clone.
 seq(0x2c33880,0x2c33891,['mov r15, rcx'])
 seq(0x2c33880,0x2c339e8,['mov rax, qword ptr [r15 + 0x60]','mov rdx, qword ptr [r15 + 0x68]','lea rsi, [r15 + 0x78]','mov rcx, qword ptr [r15 + 0x70]','lea rdi, [rsp + 0x170]','call qword ptr [rax]'])
 seq(0x567a040,0x567a051,['mov rbp, rsi','mov r13, rdi'])
 seq(0x567a040,0x567a194,['mov rax, qword ptr [rbp + 0x60]','mov rdx, qword ptr [rbp + 0x68]','lea rsi, [rbp + 0x78]','mov rcx, qword ptr [rbp + 0x70]','lea rdi, [rsp + 0x68]','call qword ptr [rax]','movups xmm0, xmmword ptr [rsp + 0x68]','movups xmm1, xmmword ptr [rsp + 0x78]','movups xmmword ptr [r13 + 0x70], xmm1','movups xmmword ptr [r13 + 0x60], xmm0'])
 t.dominates(0x567a040,0x567a1ba,0x567a26b)
 assert [i.address for i in t.code(0x567a040).values() if i.mnemonic=='ret']==[0x567a26b]
 for a,prep,setup,clone,result,local,arg,pc,firstcopy,firstresult in CASES:
  c=t.code(a)
  if a!=0x2c33880:
   seq(a,a+0x1f,['lea rdi, [rsp + 0xc0]','mov rsi, rcx','call 0x567a040'])
   t.dominates(a,a+0x2a,clone)
  else:t.dominates(a,0x2c33a00,clone)
  seq(a,firstcopy,[f'movups xmm0, xmmword ptr [rsp + {hex(firstresult)}]',f'movups xmm1, xmmword ptr [rsp + {hex(firstresult+16)}]',f'movaps xmmword ptr [rsp + {hex(local+16)}], xmm1',f'movaps xmmword ptr [rsp + {hex(local)}], xmm0'])
  t.dominates(a,firstcopy,clone)
  # No direct stack stores overwrite the first clone's header before the second clone.
  for i in c.values():
   if firstcopy+26<=i.address<setup and i.operands:
    d=i.operands[0]
    if d.type==x86.X86_OP_MEM and d.mem.base==x86.X86_REG_RSP and d.access & capstone.CS_AC_WRITE:
     assert d.mem.disp+d.size<=local or d.mem.disp>=local+32,text(i)
  seq(a,setup,[f'mov rax, qword ptr [rsp + {hex(local)}]',f'mov rdx, qword ptr [rsp + {hex(local+8)}]',f'lea rsi, [rsp + {hex(local+24)}]',f'lea rdi, [rsp + {hex(result)}]','call qword ptr [rax]'])
  # RCX = length was established before the <=1024 byte admission branch.
  lengthpc=setup-(0x1e if a==0x2c33880 else 0x23)
  seq(a,lengthpc,[f'mov rcx, qword ptr [rsp + {hex(local+16)}]','cmp rcx, 0x400',f'jbe {hex(setup)}'])
  t.dominates(a,lengthpc,clone)
  # All paths to preparation pass the clone. The copy block has no branch or call.
  t.dominates(a,clone,pc)
  copied=copy_flow(t,a,clone+2,pc,result,arg);evidence.extend(copied)
  seq(a,pc,[f'call {hex(prep)}'])
  seq(prep,prep+0x11,['mov rbx, rcx'])
  seq(prep,prep+0xf6,['mov rax, qword ptr [rbx]','test rax, rax',f'je {hex(prep+0x2c4)}','mov rax, qword ptr [rax + 0x20]','lea rdi, [rbx + 0x18]','mov rsi, qword ptr [rbx + 8]','mov rdx, qword ptr [rbx + 0x10]'])
  seq(prep,prep+0x123,['jmp rax'])
  for i in t.code(prep).values():
   if not i.operands:continue
   d=i.operands[0]
   if d.type==x86.X86_OP_MEM and d.mem.base==x86.X86_REG_RBX:
    assert not d.access & capstone.CS_AC_WRITE
   if d.type==x86.X86_OP_REG and d.reg in (x86.X86_REG_RBX,x86.X86_REG_EBX) and d.access & capstone.CS_AC_WRITE:
    assert i.address==prep+0x11 or i.mnemonic=='pop'
  seq(prep,prep+0x40d,['mov rax, qword ptr [rbx]','test rax, rax',f'je {hex(prep+0x424)}','lea rdi, [rbx + 0x18]','mov rsi, qword ptr [rbx + 8]','mov rdx, qword ptr [rbx + 0x10]','call qword ptr [rax + 0x20]'])
  assert prep+0x123 in t.reachable(prep) and prep+0x421 not in t.reachable(prep)
  out['handler_paths'].append({'handler':hex(a),'second_clone':hex(clone),'preparation_call':hex(pc),'preparation':hex(prep),'normal_cleanup':hex(prep+0x123),'exception_block_cleanup':hex(prep+0x421),'object_bytes_copied':32})
 # Characterize the three post-clone cleanup targets from actual operations.
 seq(0x161bce0,0x161bce0,['ret'])
 seq(0x161bc50,0x161bc54,['mov rbx, qword ptr [rdi]','lock dec qword ptr [rbx + 0x10]','jne 0x161bc90'])
 seq(0x161bc50,0x161bc7a,['mov esi, 0x18','mov rdi, rbx','xor edx, edx','mov rax, r14','add rsp, 8','pop rbx','pop r14','jmp rax'])
 assert t.rip(t.code(0x161bc50)[0x161bc6e])==0x64df4a0
 evidence.append(t.code(0x161bc50)[0x161bc6e])
 seq(0x161cf00,0x161cf01,['mov rbx, qword ptr [rdi]','lock dec qword ptr [rbx + 0x20]','jne 0x161cf34'])
 seq(0x161cf00,0x161cf23,['mov esi, 0x28','mov rdi, rbx','xor edx, edx','pop rbx'])
 assert t.rip(t.code(0x161cf00)[0x161cf2e])==0x64df4a0
 evidence.append(t.code(0x161cf00)[0x161cf2e])
 # Record the actual relocation binding, without treating the allocator as a closed dependency.
 out['deallocation_slot']={'va':'0x64df4a0','relative_addend':hex(t.rel[0x64df4a0])}
 unique={i.address:i for i in evidence}
 raw='va\tbytes\tintel_disassembly\n'+'\n'.join(text(unique[p]) for p in sorted(unique))+'\n'
 out['selected_instruction_count']=len(unique)
 return out,raw

def controls(t):
 n=0
 def reject():
  nonlocal n
  try:prove(t)
  except (AssertionError,KeyError):n+=1;return
  raise AssertionError('corruption accepted')
 for table in TABLES:
  for slot in (table,table+0x20):
   old=t.rel[slot];t.rel[slot]=old+1;reject();t.rel[slot]=old
 for a,prep,setup,clone,result,local,arg,pc,firstcopy,firstresult in CASES:
  for address in (setup,firstcopy,pc-13,prep+0x102,prep+0x421):
   owner=prep if address>=prep and address<ENDS[prep] else a
   c=t.code(owner);old=c[address];b=bytearray(old.bytes);b[-1]^=8
   v=list(t.cs.disasm(bytes(b),address));assert v
   c[address]=v[0];reject();c[address]=old
  end=t.fdes[a]['end'];t.fdes[a]['end']=end-1;reject();t.fdes[a]['end']=end
 for a,pc in ((0x161bd20,0x161bd33),(0x161bcf0,0x161bd06),(0x161c5d0,0x161c5f2),(0x161c620,0x161c642),(0x161cf40,0x161cf56),(0x161bec0,0x161bf36),(0x161bec0,0x161bf62)):
  c=t.code(a);old=c[pc];b=bytearray(old.bytes);b[-1]^=1;c[pc]=next(t.cs.disasm(bytes(b),pc));reject();c[pc]=old
 return n

if __name__=='__main__':
 t=Target();out,raw=prove(t);n=controls(t);assert prove(t)==(out,raw)
 if '--record' in sys.argv:
  (HERE/'observations.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n', encoding="utf-8")
  (HERE/'selected.tsv').write_text(raw, encoding="utf-8")
 else:
  assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==out
  assert (HERE/'selected.tsv').read_text(encoding="utf-8")==raw
 print(json.dumps({'sha256':SHA,'fde_extents':len(ENDS),'input_tables':len(TABLES),'post_clone_cleanup_targets':3,'handler_to_preparation_paths':len(CASES),'cleanup_sites':6,'negative_controls_rejected':n,'selected_instructions':out['selected_instruction_count'],'capstone':capstone.__version__,'target_executed':False},sort_keys=True))
