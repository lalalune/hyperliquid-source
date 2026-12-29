#!/usr/bin/env python3
"""MIT. Static def-use annotations; never execute or emulate captured code."""
import hashlib, io, json, sys
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records, uleb
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END,COMPOSE,PAD=0x3c2e860,0x3c2f45b,0x3c2ec16,0x3c2f2d5
# Independent expected cleanup order from inspected argument setup, not generated output.
EXPECTED=[(0x3cf0200,'value',0x2758),(0x3d13b50,'copy',0),(0x3d0daa0,'copy',0x1de8),
(0x3cf0d60,'copy',0x2330),(0x3cee050,'copy',0x2278),(0x3d0ee70,'input',0x1d38),
(0x3cf40e0,'input',0x2258),(0x3d16010,'input',0x2618),(0x3d12460,'input',0x1cd0),
(0x392ea10,'copy',0x2730),(0x3d0dc40,'input',0x25a0),(0x3d0ff30,'input',0x2580),
(0x3d11430,'input',0x2538),(0x3d0fe80,'input',0x2518),(0x3d0f180,'input',0x24f8),
(0x3cef160,'copy',0x24d8),(0x3cfc3b0,'input',0x2220),(0x3d0e6a0,'input',0x24a8),
(0x3cf01d0,'copy',0x2488),(0x3d15ce0,'input',0x2468),(0x3cf2200,'input',0x21c8),
(0x3d0df30,'copy',0xd88),(0x3d098a0,'copy',0x23e8),(0x3d09390,'copy',0xba0),
(0x3935f50,'input',0x26c8),(0x3d0e7f0,'input',0x2138),(0x3d0d280,'input',0x1fd0),
(0x3cee6e0,'input',0x1fb8),(0x3d0eb70,'input',0x1fa0)]
def need(x,msg):
 if not x: raise ValueError(msg)
def decode(md,b,a):
 xs=list(md.disasm(b,a));need(sum(x.size for x in xs)==len(b),'decode coverage');return xs

def lsda(raw):
 need(raw[:2]==bytes.fromhex('ff9b'),'LSDA header')
 _,p=uleb(raw,2,len(raw));need(raw[p]==1,'call-site ULEB');p+=1
 n,p=uleb(raw,p,len(raw));end=p+n; rows=[]
 while p<end:
  row=[]
  for _ in range(4):
   v,p=uleb(raw,p,end);row.append(v)
  a,n,l,act=row;rows.append((START+a,START+a+n,START+l if l else 0,act))
 need(p==end,'LSDA length')
 return rows,end

def analyze(ins,table):
 by={i.address:i for i in ins}
 rows,_=lsda(table)
 need(rows==[(START,0x3c2ebfe,0,0),(0x3c2ebfe,0x3c2ec1b,PAD,0),
 (0x3c2ec1b,0x3c2f31b,0,0),(0x3c2f31b,0x3c2f44b,0x3c2f455,1),
 (0x3c2f44b,END,0,0)],'LSDA route')
 for lo,hi,pad,action in rows:
  need(lo in by and (hi in by or hi==END) and (not pad or pad in by),'LSDA instruction boundary')
 prefix=[i for i in ins if 0x3c2e89e<=i.address<COMPOSE]
 cleanup=[i for i in ins if PAD<=i.address<0x3c2f455]
 need(not any(i.group(cs.CS_GRP_JUMP) for i in prefix+cleanup),'straight-line blocks')
 regs={'rsi':('input',0),'rdi':('output',0),'rsp':('stack',0),'rdx':('context',0),'rcx':('context',1)}
 stores=[]; used=set(); calls=[]; copies=[]
 def rn(i,r):
  n=i.reg_name(r);return {'edx':'rdx','edi':'rdi','esi':'rsi','eax':'rax','ecx':'rcx'}.get(n,n)
 def addr(i,o):
  m=o.mem;need(not m.index,'no indexed operand')
  if i.reg_name(m.base)=='rip':return ('got',i.address+i.size+m.disp)
  base=regs.get(rn(i,m.base));need(base is not None and base[0] in ('input','stack','output'),'known address base '+hex(i.address))
  return (base[0],base[1]+m.disp)
 def read_stack(off,n):
  # Latest store covering the full requested range; reject partially overwritten reads.
  for a,size,v,site in reversed(stores):
   if a<off+n and off<a+size:
    need(a<=off and off+n<=a+size,'partial stack definition')
    if v[0]=='value': return ('value',v[1]+off-a,n)
    need(off==a and n==size,'pointer read width');return v
  raise ValueError('undefined stack read '+hex(off))
 def value(i,o):
  if o.type==X86_OP_REG:
   v=regs.get(rn(i,o.reg));need(v is not None,'undefined register '+hex(i.address));return v
  if o.type==X86_OP_IMM:return ('constant',o.imm)
  a=addr(i,o)
  if a[0]=='input': return ('value',a[1],o.size)
  if a[0]=='got':return a
  need(a[0]=='stack','read region');return read_stack(a[1],o.size)
 def clobber():
  for r in ['rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11']+[f'xmm{x}' for x in range(16)]:regs.pop(r,None)
 def walk(block,phase):
  for i in block:
   op=i.operands;m=i.mnemonic;used.add(i.address)
   if m=='call':
    target=value(i,op[0]);a=regs.get('rdi')
    if phase=='prefix':
     need(target==('got',0x64df508),'prefix memcpy')
     src,n=regs.get('rsi'),regs.get('rdx');need(a[0]=='stack' and src[0]=='input' and n[0]=='constant','copy provenance')
     stores.append((a[1],n[1],('value',src[1],n[1]),i.address));copies.append([i.address,a[1],src[1],n[1]])
    elif target==('constant',0x63f0a50):
     need(a==('exception',0),'exception forwarding')
    else:
     need(target[0]=='constant','direct cleanup')
     need(a is not None,'cleanup argument')
     if a[0]=='stack':
      first=read_stack(a[1],8);need(first[0]=='value','copied first word');origin=('copy',first[1])
     elif a[0]=='value':origin=('value',a[1])
     else:origin=a
     record={'site':i.address,'callee':target[1],'argument':a,'origin':origin}
     if len(calls)==0:
      need(regs.get('rsi')==('value',0x2760,8),'split upper lane')
      record['second_argument']=regs['rsi']
     calls.append(record)
    clobber();continue
   if m=='pshufd':
    need(op[2].imm==0xee,'upper-qword shuffle');v=value(i,op[1]);need(v[0]=='value','shuffle source');v=('value',v[1]+8,v[2])
   elif m=='lea':v=addr(i,op[1])
   elif m=='add':
    a=value(i,op[0]);b=value(i,op[1]);need(b[0]=='constant','constant add');v=(a[0],a[1]+b[1])
   elif m in ('mov','movups','movaps','movsd','movss','movdqa','movq'):v=value(i,op[1])
   else:raise ValueError('unsupported def-use instruction '+hex(i.address)+' '+m)
   if m=='movq' and v[0]=='value':v=('value',v[1],8)
   if op[0].type==X86_OP_REG:regs[rn(i,op[0].reg)]=v
   else:
    a=addr(i,op[0]);need(a[0]=='stack','prefix/cleanup store region');stores.append((a[1],op[0].size,v,i.address))
 walk(prefix,'prefix')
 need(regs['rdi']==('stack',0x15b0) and regs['rsi']==('input',0x1108),'composer boundary')
 need(by[COMPOSE].mnemonic=='call' and by[COMPOSE].operands[0].imm==0x434b9f0,'composer edge')
 clobber();regs['rax']=('exception',0)
 walk(cleanup,'cleanup')
 need([(r['callee'],*r['origin']) for r in calls]==EXPECTED,'cleanup ownership sequence')
 need(len(copies)==6,'staged memcpy count')
 # Check complete staged ranges for the ten address-of-copy arguments, not just first words.
 widths={0:0xba0,0xba0:0x1e8,0xd88:0x360,0x1de8:0xf8,0x2278:0xb8,0x2330:0xb8,0x23e8:0x80,0x2488:0x20,0x24d8:0x20,0x2730:0x18}
 for c in calls:
  if c['origin'][0]=='copy':
   off=c['origin'][1];n=widths[off];stack=c['argument'][1]
   for k in range(n):need(read_stack(stack+k,1)==('value',off+k,1),'staged range continuity')
   c['staged_bytes']=n
 return calls,copies,rows,used|{COMPOSE}

def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(hashlib.sha256(data).hexdigest()==SHA,'target SHA-256')
 elf=ELFFile(io.BytesIO(data))
 def read(a,n):
  for s in elf.iter_segments():
   if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
    o=s['p_offset']+a-s['p_vaddr'];return data[o:o+n]
  raise ValueError('unmapped VA')
 _,fs=eh_frame_records(data);f=next(f for f in fs if f['start']==START);need(f['end']==END,'FDE extent')
 text=elf.get_section_by_name('.text');need(text['sh_addr']<=START<END<=text['sh_addr']+text['sh_size'],'executable membership')
 md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
 body=read(START,END-START);ins=decode(md,body,START);table=read(f['lsda'],36)
 calls,copies,rows,used=analyze(ins,table)
 by_start={x['start']:x for x in fs}
 for c in calls:
  target=c['callee'];cf=by_start[target]
  c['callee_fde']={k:cf[k] for k in ['start','end','fde']}
  c['callee_sha256']=hashlib.sha256(read(target,cf['end']-target)).hexdigest()
 plt=list(md.disasm(read(0x63f0a50,6),0x63f0a50))[0]
 need(plt.mnemonic=='jmp' and plt.operands[0].type==X86_OP_MEM,'unwind PLT jump')
 unwind_slot=plt.address+plt.size+plt.operands[0].mem.disp
 unwind_rel=next(r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset']==unwind_slot)
 need(unwind_rel['r_info_type']==7 and elf.get_section_by_name('.dynsym').get_symbol(unwind_rel['r_info_sym']).name=='_Unwind_Resume','unwind import binding')
 terminal=next(i for i in ins if i.address==0x3c2f455)
 need(terminal.mnemonic=='call' and terminal.operands[0].type==X86_OP_MEM,'terminal indirect call')
 slot=terminal.address+terminal.size+terminal.operands[0].mem.disp
 need(slot==0x64df4c0,'terminal GOT slot')
 terminal_rel=next(r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==slot)
 need(terminal_rel['r_info_type']==8,'terminal relative relocation')
 terminal_target=terminal_rel['r_addend'];need(terminal_target in by_start,'terminal target FDE')
 used.add(terminal.address)
 rel=next(r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df508)
 need(rel['r_info_type']==6 and elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name=='memcpy','memcpy binding')
 # Distinct in-memory corruptions of each cleanup edge and every used memory displacement.
 mutants=[]; outside=[]
 for i in ins:
  if i.address in used and (i.disp_size or (i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM)):
   pos=i.disp_offset if i.disp_size else i.imm_offset
   mutant=bytearray(body);mutant[i.address-START+pos]^=1
   try:analyze(decode(md,mutant,START),table)
   except (ValueError,KeyError,IndexError):mutants.append(hex(i.address))
   else:
    # Irrelevant staging (e.g. scalar guards) is outside the cleanup ownership claim.
    outside.append(hex(i.address))
 # Every direct cleanup edge must be sensitive, as must every cleanup memory displacement.
 required={hex(i.address) for i in ins if PAD<=i.address<0x3c2f455 and (i.disp_size or i.mnemonic=='call')}
 need(required<=set(mutants),'cleanup mutation coverage')
 # Mutate every byte of the call-site table; probe both sides of selected boundaries.
 _,table_end=lsda(table)
 table_mutants=0
 for k in range(5,table_end):
  changed=bytearray(table);changed[k]^=1
  try:analyze(ins,changed)
  except (ValueError,IndexError):table_mutants+=1
  else:raise ValueError('LSDA mutation accepted')
 for a,want in [(0x3c2ebfd,0),(0x3c2ebfe,PAD),(0x3c2ec1a,PAD),(0x3c2ec1b,0),(0x3c2f31a,0),(0x3c2f31b,0x3c2f455),(0x3c2f44a,0x3c2f455),(0x3c2f44b,0)]:
  need(next(p for lo,hi,p,act in rows if lo<=a<hi)==want,'half-open boundary')
 # Keep selected def-use instructions only; untouched output-publication body omitted.
 raw=''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n' for i in ins if i.address in used)
 result={'target_sha256':SHA,'capstone':cs.__version__,'fde':f,'body_sha256':hashlib.sha256(body).hexdigest(),'lsda_header_and_calls':table[:table_end].hex(),'lsda_rows':rows,'unwind_resume_plt':{'site':plt.address,'bytes':plt.bytes.hex(),'got':unwind_slot,'symbol':'_Unwind_Resume'},'terminal_cleanup_failure':{'site':terminal.address,'got':slot,'target':terminal_target},'cleanup_calls':calls,'staging_copies':copies,'rejected_instruction_mutants':mutants,'mutations_outside_claim':outside,'rejected_lsda_mutants':table_mutants,'boundary_controls':8,'dependencies':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'tools/fde_extents.py',ROOT/'tools/elf_index.py']}}
 result=json.loads(json.dumps(result))
 if '--record' in sys.argv:
  (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(HERE/'instructions.tsv').write_text(raw, encoding="utf-8")
 else:
  need(result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'observation drift');need(raw==(HERE/'instructions.tsv').read_text(encoding="utf-8"),'raw drift')
 print(json.dumps({'status':'PASS','cleanup_calls':len(calls),'copied_objects':sum(c['origin'][0]=='copy' for c in calls),'instruction_mutants_rejected':len(mutants),'lsda_mutants_rejected':table_mutants,'boundary_controls':8}))
if __name__=='__main__':main()
