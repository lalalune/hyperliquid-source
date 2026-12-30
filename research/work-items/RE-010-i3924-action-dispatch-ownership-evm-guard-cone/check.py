#!/usr/bin/env python3
"""Static #115 arm-75 ownership cone. Never executes or emulates the target."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone import x86
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# outer, wrapper, adapter, inner, handler, state flag offset, transfer preparation, transfer execution
COPIES = {
 'central': (0x2bda7c0,0x2c04350,0x2399250,0x2bdbaa0,0x2c33880,0x42ad,0x2c36330,0x2c343b0),
 'timed': (0x54a3a00,0x54fb060,0x58c17e0,0x55f99b0,0x5577ed0,0x42ad,0x557cfa0,0x557ac40),
 'recording': (0x54a2f90,0x553b0d0,0x58c1870,0x55faa80,0x55774c0,0x4e1d,0x557d3e0,0x55788e0),
}

class Target:
 def __init__(self):
  self.data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
  if hashlib.sha256(self.data).hexdigest()!=SHA: raise ValueError('digest')
  self.elf=ELFFile(io.BytesIO(self.data)); self.sections=list(self.elf.iter_sections())
  _,rows,_=fde_extents(self.data)
  self.fdes={r['start']:r for r in rows if r['section']=='.text'}
  self.relative={r['r_offset']:r['r_addend'] for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
  self.cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); self.cs.detail=True
  self.cache={}
 def off(self,va):
  for s in self.sections:
   if s['sh_addr'] and s['sh_addr']<=va<s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS':return s['sh_offset']+va-s['sh_addr']
  raise ValueError('unmapped VA')
 def code(self,start):
  if start not in self.cache:
   end=self.fdes[start]['end'];o=self.off(start)
   code={i.address:i for i in self.cs.disasm(self.data[o:o+end-start],start)}
   if sum(i.size for i in code.values())!=end-start: raise ValueError('incomplete decode')
   for i in code.values():
    if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==x86.X86_OP_IMM:
     dest=i.operands[0].imm
     if start<=dest<end and dest not in code:raise ValueError('mid-instruction branch')
   self.cache[start]=code
  return self.cache[start]
 def dest(self,i):
  op=i.operands[0]
  if op.type==x86.X86_OP_IMM:return op.imm
  if op.type==x86.X86_OP_MEM and op.mem.base==x86.X86_REG_RIP:return self.relative.get(i.address+i.size+op.mem.disp)
 def calls(self,start):
  return [(i,self.dest(i)) for i in self.code(start).values() if i.mnemonic=='call']
 def table(self,start):
  code=self.code(start); out=[]
  ro=self.elf.get_section_by_name('.rodata')
  for i in code.values():
   if i.mnemonic!='lea' or i.operands[1].type!=x86.X86_OP_MEM or i.operands[1].mem.base!=x86.X86_REG_RIP:continue
   va=i.address+i.size+i.operands[1].mem.disp
   if not ro['sh_addr']<=va<ro['sh_addr']+ro['sh_size']-368:continue
   land=[va+x for x in struct.unpack_from('<92i',self.data,self.off(va))]
   if all(a in code for a in land):out.append((va,land))
  if len(out)!=1:raise ValueError('ambiguous switch')
  return out[0]

def row(i):return {'va':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str}

def arm(t,start,index,callee):
 table,land=t.table(start); code=t.code(start); pc=land[index]; trace=[]
 # The selected arm's prefix is linear except the disabled-state branch.
 while len(trace)<24:
  i=code[pc];trace.append(i)
  if i.mnemonic=='call':
   if t.dest(i)!=callee:raise ValueError('wrong arm callee')
   return {'table':hex(table),'entry_bytes':t.data[t.off(table)+index*4:t.off(table)+(index+1)*4].hex(),
           'landing':hex(land[index]),'prefix':[row(x) for x in trace]}
  if i.mnemonic in ('jmp','ret'):raise ValueError('arm ended before expected callee')
  pc+=i.size
 raise ValueError('arm prefix too long')

def walk(t,start,pc,stop=None):
 """Conservative local CFG reachability; calls return, no exception edges inferred."""
 code=t.code(start);todo=[pc];seen=set();calls=set();unknown=[]
 while todo:
  pc=todo.pop()
  if pc in seen or pc==stop:continue
  if pc not in code:raise ValueError('CFG leaves FDE')
  seen.add(pc);i=code[pc]
  if i.mnemonic=='ret':continue
  if i.mnemonic=='call':calls.add(t.dest(i))
  if i.group(capstone.CS_GRP_JUMP):
   if i.operands[0].type!=x86.X86_OP_IMM:unknown.append(pc);continue
   todo.append(i.operands[0].imm)
   if i.mnemonic=='jmp':continue
  if pc+i.size in code:todo.append(pc+i.size)
 return seen,calls,unknown

def guard(t,start,entry,handler,offset):
 code=t.code(start);pc=entry
 # Outline guards have a four-instruction prologue; inner arms start at CMP.
 for _ in range(6):
  i=code[pc]
  if i.mnemonic=='cmp':break
  pc+=i.size
 else:raise ValueError('missing guard')
 op=i.operands
 if not (op[0].type==x86.X86_OP_MEM and op[0].size==1 and op[0].mem.disp==offset and op[1].type==x86.X86_OP_IMM and op[1].imm==0):raise ValueError('wrong flag')
 jump=code[pc+i.size]
 if jump.mnemonic!='je':raise ValueError('wrong polarity')
 enabled=jump.address+jump.size;disabled=jump.operands[0].imm
 yes,yescalls,un1=walk(t,start,enabled);no,nocalls,un2=walk(t,start,disabled)
 if handler not in yescalls or handler in nocalls or un1 or un2:raise ValueError('guard reachability')
 # Disabled block must emit error 0x92 before converging to shared result epilogue.
 rejects=[]
 for a in no:
  q=code[a]
  if q.mnemonic=='mov' and len(q.operands)==2 and q.operands[0].type==x86.X86_OP_MEM and q.operands[0].size==2 and q.operands[1].type==x86.X86_OP_IMM and q.operands[1].imm==0x92:rejects.append(row(q))
 if len(rejects)!=1:raise ValueError('missing disabled result')
 return {'flag':row(i),'branch':row(jump),'enabled_entry':hex(enabled),'disabled_entry':hex(disabled),
         'handler_on_enabled_path':True,'handler_on_disabled_path':False,'disabled_result':rejects[0]}

def build(t):
 result={'target_sha256':SHA,'copies':{},'functions':{}}
 for name,(outer,wrapper,adapter,inner,handler,flag,prep,execute) in COPIES.items():
  oa=arm(t,outer,75,wrapper);ia=arm(t,inner,75,handler)
  links=[row(i) for i,d in t.calls(wrapper) if d==adapter]
  if len(links)!=1 or any(d==handler for i,d in t.calls(wrapper)):raise ValueError('wrapper adapter boundary')
  _,reachable,unknown=walk(t,wrapper,wrapper)
  if adapter not in reachable or unknown:raise ValueError('wrapper entry cannot reach adapter')
  ac=t.calls(adapter)
  if len(ac)!=1 or ac[0][1]!=handler or t.fdes[adapter]['end']-adapter!=129:raise ValueError('adapter extent/call')
  hc={d for i,d in t.calls(handler)}
  if not {prep,execute,0x44daf80,0x46dbba0}<=hc:raise ValueError('downstream boundary')
  if execute in {d for i,d in t.calls(prep)}:raise ValueError('unexpected preparation execution call')
  pcalls=[i for i,d in t.calls(handler) if d==prep]
  if len(pcalls)!=1:raise ValueError('preparation count')
  code=t.code(handler); compare=code[pcalls[0].address+pcalls[0].size]
  branch=code[compare.address+compare.size]
  if not (compare.mnemonic=='cmp' and compare.operands[0].type==x86.X86_OP_MEM and compare.operands[0].size==4 and compare.operands[1].imm==1 and branch.mnemonic=='jne'):raise ValueError('preparation result branch')
  _,taken,ut=walk(t,handler,branch.operands[0].imm)
  _,fall,uf=walk(t,handler,branch.address+branch.size)
  if execute not in taken or execute in fall or ut or uf:raise ValueError('preparation branch reachability')
  execution=[i for i,d in t.calls(handler) if d==execute]
  if len(execution)!=1:raise ValueError('execution count')
  preceding=[i for i in code.values() if execution[0].address-64<=i.address<execution[0].address]
  r8=[i for i in preceding if i.mnemonic=='mov' and i.op_str=='r8d, 1']
  if len(r8)!=1:raise ValueError('execution fifth argument')
  for ins in preceding:
   if r8[0].address<ins.address:
    _,written=ins.regs_access()
    if any(ins.reg_name(reg) in ('r8','r8d','r8w','r8b') for reg in written):raise ValueError('fifth argument overwritten')
  result['copies'][name]={'outer_arm':oa,'wrapper_to_guard':links[0], 'guard_to_handler':row(ac[0][0]),
    'outline_guard':guard(t,adapter,adapter,handler,flag), 'inner_arm':ia,
    'inline_guard':guard(t,inner,int(ia['landing'],16),handler,flag),
    'handler':hex(handler),'preparation':hex(prep),'execution':hex(execute),
    'preparation_call':row(pcalls[0]),'preparation_compare':row(compare),'preparation_branch':row(branch),
    'execution_call':row(execution[0]),'execution_fifth_argument':row(r8[0]),
    'execute_on_result_not_one':True,'execute_on_result_one':False,'preparation_calls_execution':False}
  for start in (outer,wrapper,adapter,inner,handler,prep,execute,0x46dbba0,0x44daf80):
   code=t.code(start);end=t.fdes[start]['end'];o=t.off(start)
   locations=[]
   for ins in code.values():
    if ins.mnemonic!='lea' or ins.operands[1].type!=x86.X86_OP_MEM or ins.operands[1].mem.base!=x86.X86_REG_RIP:continue
    va=ins.address+ins.size+ins.operands[1].mem.disp; text=t.relative.get(va)
    if text is None:continue
    length,line,column=struct.unpack_from('<QII',t.data,t.off(va)+8)
    if not 4<=length<=256 or not 1<=line<=50000 or not 1<=column<=5000:continue
    raw=t.data[t.off(text):t.off(text)+length]
    if not raw.startswith(b'l1/') or not raw.endswith(b'.rs'):continue
    locations.append({'reference':row(ins),'record_va':hex(va),'string_va':hex(text),
      'record_bytes':t.data[t.off(va):t.off(va)+24].hex(),'path':raw.decode(), 'line':line,'column':column})
   result['functions'][hex(start)]={'first_party_location_refs':locations,'end':hex(end),'file_offset':hex(o),'bytes':end-start,
    'sha256':hashlib.sha256(t.data[o:o+end-start]).hexdigest(), 'instructions':len(code),
    'calls':[dict(row(i),target=hex(d) if d is not None else None) for i,d in t.calls(start)] if start in (handler,prep) else []}
 return result

def controls(t,live):
 n=0
 def rejects(fn):
  nonlocal n
  try:fn()
  except (ValueError,KeyError):n+=1;return
  raise AssertionError('negative control accepted')
 for name,(outer,w,a,inner,h,flag,prep,ex) in COPIES.items():
  rejects(lambda:arm(t,outer,74,w));rejects(lambda:arm(t,outer,76,w))
  rejects(lambda:arm(t,inner,74,h));rejects(lambda:arm(t,inner,76,h))
  rejects(lambda:guard(t,a,a,h,flag+1))
  rejects(lambda:guard(t,a,a,h+1,flag))
  rejects(lambda:t.code(h+1))
  # Corrupt decoded guard branch and re-run the substantive CFG predicate.
  code=t.code(a);j=int(live['copies'][name]['outline_guard']['branch']['va'],16);original=code[j]
  damaged=bytearray(original.bytes);damaged[0]=0x75
  code[j]=next(t.cs.disasm(bytes(damaged),j));rejects(lambda:guard(t,a,a,h,flag));code[j]=original
  # Change the relative arm landing by one byte; the table validator must reject it.
  table,_=t.table(outer);at=t.off(table)+75*4;old=t.data
  damaged=bytearray(old);struct.pack_into('<i',damaged,at,struct.unpack_from('<i',damaged,at)[0]+1)
  t.data=bytes(damaged);rejects(lambda:t.table(outer));t.data=old
  # Truncate the last instruction by one byte, rather than accepting an unwind-start-only boundary.
  end=t.fdes[h]['end'];cached=t.cache.pop(h);t.fdes[h]['end']=end-1
  rejects(lambda:t.code(h));t.fdes[h]['end']=end;t.cache[h]=cached
  # Alter the preparation-result branch polarity and require the path check to fail.
  j=int(live['copies'][name]['preparation_branch']['va'],16);code=t.code(h);original=code[j]
  damaged=bytearray(original.bytes);damaged[1]=0x84
  code[j]=next(t.cs.disasm(bytes(damaged),j));rejects(lambda:build(t));code[j]=original
 return n

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--record',action='store_true');args=ap.parse_args()
 t=Target();live=build(t);n=controls(t,live)
 if build(t)!=live:raise ValueError("positive replay after controls")
 payload=json.dumps(live,indent=2,sort_keys=True)+'\n'
 if args.record:(HERE/'observations.json').write_text(payload, encoding="utf-8")
 else:
  if json.loads((HERE/'observations.json').read_text(encoding="utf-8"))!=live:raise ValueError('observations differ')
 print(json.dumps({'target_sha256':SHA,'copies':3,'resolved_two_hop_pairs':3,'checked_inline_and_outline_guards':6,
 'fde_extents':len(live['functions']),'negative_controls_rejected':n,'capstone':capstone.__version__,'target_executed':False},sort_keys=True))
if __name__=='__main__':main()
