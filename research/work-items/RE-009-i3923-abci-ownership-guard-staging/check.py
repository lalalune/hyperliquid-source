#!/usr/bin/env python3
"""MIT. Static instruction/def-use checks only; no captured code execution."""
import hashlib, io, json, sys, importlib.util
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# source, private stack slot, destination, load, save, reload, publish
ROWS=[(0x2638,0x10,0x4158,0x3c2e8ad,0x3c2e8b4,0x3c2f00d,0x3c2f012),
(0x2648,0x170,0x4168,0x3c2e8b9,0x3c2e8c0,0x3c2f019,0x3c2f021),
(0x2658,0x120,0x4178,0x3c2e9c3,0x3c2e9cb,0x3c2f066,0x3c2f06e),
(0x2668,0x140,0x4188,0x3c2e9d3,0x3c2e9db,0x3c2f0ab,0x3c2f0b3),
(0x2678,0x160,0x4198,0x3c2ea31,0x3c2ea39,0x3c2f1c3,0x3c2f1cb),
(0x26b8,0x150,0x41d8,0x3c2ea98,0x3c2eaa0,0x3c2f21f,0x3c2f227)]
def need(x,msg):
 if not x: raise ValueError(msg)
def overlap(a,n,b,m): return a < b+m and b < a+n

def prove(ins):
 by={i.address:i for i in ins}
 evidence=set()
 def exact(a,s):
  i=by[a]; need(i.mnemonic+' '+i.op_str==s,hex(a)+' '+s); evidence.add(a)
 exact(0x3c2e8a7,'mov r14, rsi'); exact(0x3c2e8aa,'mov rbx, rdi')
 exact(0x3c2ec16,'call 0x434b9f0')
 core=[i for i in ins if 0x3c2e89e<=i.address<0x3c2f2c3]
 need(not any(i.group(cs.CS_GRP_JUMP) for i in core),'straight normal continuation')
 for reg in ['rsp','r14','rbx']:
  writes=[i.address for i in core if i.mnemonic!='call' and reg in [i.reg_name(r) for r in i.regs_access()[1]]]
  need(writes==({'rsp':[],'r14':[0x3c2e8a7],'rbx':[0x3c2e8aa]}[reg]),'base stability '+reg)
 for src,slot,dst,load,save,reload,publish in ROWS:
  base='rsi' if load<0x3c2e90e else 'r14'
  exact(load,f'movups xmm0, xmmword ptr [{base} + {src:#x}]')
  exact(save,f'movaps xmmword ptr [rsp + {slot:#x}], xmm0')
  exact(reload,f'movaps xmm0, xmmword ptr [rsp + {slot:#x}]')
  exact(publish,f'movups xmmword ptr [rbx + {dst:#x}], xmm0')
  need(load+by[load].size==save and reload+by[reload].size==publish,'adjacent transfer')
  need(save<0x3c2ec16<reload and dst-src==0x1b20,'ordering and displacement')
  writes=[]
  for i in core:
   if not save<=i.address<reload: continue
   for index,o in enumerate(i.operands):
    if o.type==X86_OP_MEM and (o.access & cs.CS_AC_WRITE or (index==0 and i.mnemonic.startswith("mov"))) and i.reg_name(o.mem.base)=='rsp':
     need(o.mem.index==0,'indexed stack store')
     if overlap(o.mem.disp,o.size,slot,16): writes.append(i.address)
  need(writes==[save],'private slot overwritten')
  output_writes=[]
  for i in core:
   for index,o in enumerate(i.operands):
    if o.type==X86_OP_MEM and (o.access & cs.CS_AC_WRITE or (index==0 and i.mnemonic.startswith("mov"))) and i.reg_name(o.mem.base)=='rbx':
     need(o.mem.index==0,'indexed output store')
     if overlap(o.mem.disp,o.size,dst,16): output_writes.append(i.address)
  need(output_writes==[publish],'guard output overwritten '+hex(dst)+' '+str([hex(a) for a in output_writes]))
 # Static argument provenance for all calls on the normal continuation.
 regs={'rsi':('input',0),'rdi':('output',0),'rsp':('stack',0)}
 calls=[]
 def rn(i,r):
  s=i.reg_name(r)
  return {'edx':'rdx','edi':'rdi','esi':'rsi','eax':'rax','ecx':'rcx'}.get(s,s)
 for i in core:
  ops=i.operands
  if i.mnemonic=='call':
   target=ops[0].imm if ops[0].type==X86_OP_IMM else regs.get(rn(i,ops[0].reg))
   args=[regs.get(r) for r in ['rdi','rsi','rdx']]
   if target==0x434b9f0:
    need(args[:2]==[('stack',0x15b0),('input',0x1108)],'composer inputs')
    extent=0x26d8
   else:
    need(target==('got',0x64df508),'all other normal calls memcpy')
    need(isinstance(args[2],int),'copy length'); extent=args[2]
   need(args[0] is not None and args[1] is not None,'pointer provenance')
   if args[0][0]=='stack':
    for _,slot,_,_,_,_,_ in ROWS: need(not overlap(args[0][1],extent,slot,16),'call aliases slot')
   if args[0][0]=='output':
    for _,_,dst,_,_,_,_ in ROWS: need(not overlap(args[0][1],extent,dst,16),'call overwrites guard output')
   calls.append(dict(site=hex(i.address),target=target,args=args,write_bytes=extent))
   evidence.add(i.address)
   for r in ['rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11']: regs.pop(r,None)
   continue
  value=None
  if len(ops)==2 and ops[0].type==X86_OP_REG:
   if i.mnemonic=='mov':
    if ops[1].type==X86_OP_REG: value=regs.get(rn(i,ops[1].reg))
    elif ops[1].type==X86_OP_IMM: value=ops[1].imm
    elif ops[1].type==X86_OP_MEM and i.reg_name(ops[1].mem.base)=='rip':
     value=('got',i.address+i.size+ops[1].mem.disp)
   elif i.mnemonic=='lea' and ops[1].type==X86_OP_MEM:
    m=ops[1].mem; base=regs.get(rn(i,m.base))
    if isinstance(base,tuple) and not m.index: value=(base[0],base[1]+m.disp)
   elif i.mnemonic=='add' and ops[1].type==X86_OP_IMM:
    base=regs.get(rn(i,ops[0].reg))
    if isinstance(base,tuple): value=(base[0],base[1]+ops[1].imm)
  for r in i.regs_access()[1]: regs.pop(rn(i,r),None)
  if len(ops)==2 and ops[0].type==X86_OP_REG and value is not None: regs[rn(i,ops[0].reg)]=value
 need(len(calls)==17,'normal call count')
 need(calls[-1]['args']==[('output',0x1108),('stack',0x15b0),0x26d8],'composer output placement')
 # Adjacent 48 bytes are sampled late, a boundary control against a bulk early snapshot.
 for src,dst,load,store,reg in [(0x2688,0x41a8,0x3c2f1f2,0x3c2f20a,'xmm0'),(0x2698,0x41b8,0x3c2f1fa,0x3c2f211,'xmm1'),(0x26a8,0x41c8,0x3c2f202,0x3c2f218,'xmm2')]:
  exact(load,f'movups {reg}, xmmword ptr [r14 + {src:#x}]')
  exact(store,f'movups xmmword ptr [rbx + {dst:#x}], {reg}')
  need(load>0x3c2f1c0,'late neighbor')
 return calls,evidence

def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes(); need(hashlib.sha256(data).hexdigest()==SHA,'digest')
 elf=ELFFile(io.BytesIO(data))
 def read(a,n):
  for s in elf.iter_segments():
   if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
    o=s['p_offset']+a-s['p_vaddr']; return data[o:o+n]
  raise ValueError('unmapped address')
 _,fs=eh_frame_records(data); f=next(f for f in fs if f['start']==0x3c2e860)
 need(f['end']==0x3c2f45b,'FDE end')
 body=read(f['start'],f['end']-f['start'])
 md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
 ins=list(md.disasm(body,f['start'])); need(sum(i.size for i in ins)==len(body),'complete decode')
 calls,evidence=prove(ins)
 # Authenticate memcpy by relocation and dynamic symbol, rather than address label.
 rel=next(r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df508)
 need(rel['r_info_type']==6,'GLOB_DAT')
 need(elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name=='memcpy','memcpy symbol')
 # Replay prior serializer bindings, then join each independently checked source/destination.
 prior=HERE.parent/'RE-009-i3923-abci-ownership-guard-layouts'
 spec=importlib.util.spec_from_file_location('guard_layout',prior/'check.py'); mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
 argv=sys.argv;sys.argv=[str(prior/'check.py')]
 try: mod.main()
 finally: sys.argv=argv
 bindings=json.loads((prior/'observations.json').read_text(encoding="utf-8"))['fields']
 joins=[]
 for k,row in enumerate(ROWS):
  src,slot,dst,*sites=row
  a,b=[v['fields'][k] for v in bindings]
  need(a['key']==b['key'] and int(a['offset'],16)==src and int(b['offset'],16)==dst,'serializer join')
  joins.append(dict(key=a['key'],source=hex(src),slot=hex(slot),destination=hex(dst),sites=[hex(x) for x in sites]))
 rejected=0
 for row in ROWS:
  for address in row[3:]:
   i=next(i for i in ins if i.address==address)
   changed=bytearray(body);changed[address-f['start']+i.disp_offset]^=1
   try: prove(list(md.disasm(changed,f['start'])))
   except (ValueError,KeyError): rejected+=1
   else: raise ValueError('mutant accepted '+hex(address))
 # Exact half-open boundary controls for stack overlap predicate.
 need(not overlap(0,16,16,16) and overlap(1,16,16,16) and not overlap(32,16,16,16) and overlap(31,16,16,16),'overlap boundaries')
 # Retain call-argument windows and selected transfers, not the full dump.
 for j,i in enumerate(ins):
  if any(hex(i.address)==c['site'] for c in calls): evidence.update(x.address for x in ins[max(0,j-5):j+1])
 raw=''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n' for i in ins if i.address in evidence)
 report=dict(target_sha256=SHA,capstone=cs.__version__,fde={k:hex(f[k]) for k in ['start','end','fde']},body_sha256=hashlib.sha256(body).hexdigest(),decoded_instructions=len(ins),joins=joins,normal_calls=calls,corruption_controls=rejected,boundary_controls=4,raw_sha256=hashlib.sha256(raw.encode()).hexdigest(),dependencies={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'tools/fde_extents.py',prior/'check.py',prior/'observations.json',prior/'instructions.tsv']})
 if '--record' in sys.argv:
  (HERE/'observations.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8");(HERE/'instructions.tsv').write_text(raw, encoding="utf-8")
 else:
  need(json.loads(json.dumps(report))==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'observations drift');need(raw==(HERE/'instructions.tsv').read_text(encoding="utf-8"),'instruction drift')
 print(json.dumps(dict(status='PASS',early_guard_bytes=96,late_neighbor_bytes=48,normal_calls=len(calls),corruption_controls=rejected,boundary_controls=4)))
if __name__=='__main__': main()
