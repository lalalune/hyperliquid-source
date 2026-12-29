#!/usr/bin/env python3
# Independently authored static evidence extractor; MIT.
import bisect, hashlib, json, re, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
TARGET=Path('artifacts/node/115/hl-node')
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
blob=TARGET.read_bytes(); assert hashlib.sha256(blob).hexdigest()==SHA
with TARGET.open('rb') as f:
 e=ELFFile(f); relocs={r['r_offset']:r['r_addend'] for sec in e.iter_sections() if sec['sh_type']=='SHT_RELA' for r in sec.iter_relocations() if r['r_info_type']==8}; sections=[(s.name,s['sh_addr'],s['sh_offset'],s['sh_size']) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
with TARGET.open('rb') as f:
 e=ELFFile(f); external={}
 for sec in e.iter_sections():
  if sec['sh_type']=='SHT_RELA':
   syms=e.get_section(sec['sh_link'])
   for r in sec.iter_relocations():
    if r['r_info_sym']:external[r['r_offset']]={'symbol':syms.get_symbol(r['r_info_sym']).name,'type':r['r_info_type'],'addend':r['r_addend']}
def read(a,n):
 for _,v,o,z in sections:
  if v<=a and a+n<=v+z:return blob[o+a-v:o+a-v+n]
 return b''
def string(a,n=180):
 b=read(a,n)
 if not b:return ''
 b=b.split(b'\0')[0]
 return b.decode('ascii',errors='replace') if b and all(32<=c<127 or c in (9,10,13) for c in b) else ''
frames=subprocess.check_output(['readelf','--debug-dump=frames',str(TARGET)],text=True)
fdes=[(int(a,16),int(b,16),line) for line in frames.splitlines() if (m:=re.search(r' FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line)) for a,b in [m.groups()]]
a=0x1d793e0
f=[x for x in fdes if x[0]==a]; assert len(f)==1
_,end,frame=f[0]; assert end==0x1d7f619
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
ins=list(md.disasm(read(a,end-a),a)); assert sum(i.size for i in ins)==end-a
refs=[];calls=[]
for i in ins:
 if i.mnemonic=='call':calls.append({'site':hex(i.address),'operand':i.op_str,'bytes':i.bytes.hex(),'target':hex(i.operands[0].imm) if i.operands[0].type==X86_OP_IMM else None})
 for op in i.operands:
  if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   addr=i.address+i.size+op.mem.disp
   r={'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'target':hex(addr),'bytes':read(addr,24).hex()}
   s=string(addr)
   if s:r['text']=s
   b=read(addr,24)
   if len(b)==24:
    ptr,n,line,col=struct.unpack('<QQII',b)
    ptr=relocs.get(addr,ptr)
    if 0<n<500:
     raw=read(ptr,n)
     if len(raw)==n and all(32<=c<127 for c in raw):r['slice']={'pointer':hex(ptr),'length':n,'text':raw.decode(),'line':line,'column':col}
   if addr in relocs:r['relative_relocation']=hex(relocs[addr])
   refs.append(r)
# Find direct E8/E9 references across .text, then require a decoded FDE instruction boundary.
fdes.sort(); starts=[x[0] for x in fdes]
def containing(va):
 k=bisect.bisect_right(starts,va)-1
 return fdes[k] if k>=0 and va<fdes[k][1] else None
callers=[]; rejected=[]
_,tv,to,tz=next(s for s in sections if s[0]=='.text')
text=blob[to:to+tz]
for m in re.finditer(b'[\xe8\xe9]',text):
 off=m.start()
 if off+5>tz:continue
 va=tv+off
 if va+5+struct.unpack_from('<i',text,off+1)[0]!=a:continue
 fde=containing(va)
 decoded=list(md.disasm(read(fde[0],fde[1]-fde[0]),fde[0])) if fde else []
 match=next((i for i in decoded if i.address==va and i.mnemonic in ('call','jmp') and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==a),None)
 if match:callers.append({'site':hex(va),'fde_start':hex(fde[0]),'fde_end':hex(fde[1]),'bytes':match.bytes.hex(),'kind':match.mnemonic})
 else:rejected.append(hex(va))
for call in calls:
 site=int(call['site'],16)
 target=int(call['target'],16) if call['target'] else None
 if target is None:
  instruction=next(i for i in ins if i.address==site)
  op=instruction.operands[0]
  if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   slot=site+instruction.size+op.mem.disp
   call['slot']=hex(slot)
   if slot in external:call['external_relocation']=external[slot]
   target=relocs.get(slot)
   call['resolved_relative_target']=hex(target) if target is not None else None
 if target is not None:
  fde=containing(target)
  call['target_fde']=fde[2] if fde else None
# Focused caller-to-type chain and helper evidence. No executable is loaded or run.
def disassembly(lo,hi):
 return [{'address':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in md.disasm(read(lo,hi-lo),lo)]
def type_chain():
 slot=0x6424de8
 expected_fn=relocs[slot]
 fi=list(md.disasm(read(expected_fn,25),expected_fn))
 lea=next(i for i in fi if i.mnemonic=='lea' and i.operands[1].type==X86_OP_MEM and i.operands[1].mem.base==X86_REG_RIP)
 length=next(i.operands[1].imm for i in fi if i.mnemonic=='mov' and i.op_str.startswith('edx,'))
 addr=lea.address+lea.size+lea.operands[1].mem.disp
 label=read(addr,length)
 assert label==b'struct CStaking'
 assert read(0x1e91f0b,5)==bytes.fromhex('e8d074eeff')
 assert read(0x1e9243a,7)==bytes.fromhex('488d158f295904')
 return {'vtable':'0x6424dd0','vtable_bytes':read(0x6424dd0,32).hex(),'slot':hex(slot),'method':hex(expected_fn),'string_address':hex(addr),'length':length,'text':label.decode(),'method_fde':containing(expected_fn)[2]}
chain=type_chain()
controls=[]
original_blob=blob
# A changed concrete type must fail even when target digest validation is bypassed in memory.
for label,va in [('changed_type_name',int(chain['string_address'],16)),('changed_caller_target',0x1e91f0c),('changed_vtable_reference',0x1e9243d)]:
 for _,v,o,z in sections:
  if v<=va<v+z:
   b=bytearray(blob);b[o+va-v]^=1;blob=bytes(b);break
 try:type_chain()
 except (AssertionError,StopIteration):controls.append(label)
 else:raise AssertionError('control accepted: '+label)
 blob=original_blob
support={
 'caller_object_branch':disassembly(0x1e91ec1,0x1e91f10),
 'caller_expected_type':disassembly(0x1e9243a,0x1e9244e),
 'expecting':disassembly(0x2c7d5b0,0x2c7d5c9),
 'map_loop':disassembly(0x1d79531,0x1d79630),
 'missing_stakes':disassembly(0x1d7ae65,0x1d7aee0),
 'duplicate_gms':disassembly(0x1d7c613,0x1d7c68a),
 'reader_panic':disassembly(0x1d7ee6c,0x1d7ee84),
 'json_key_punctuation':disassembly(0x1db93d0,0x1db9404),
}
out={'target_sha256':SHA,'type_chain':chain,'controls_rejected':controls,'supporting_disassembly':support,'start':hex(a),'end':hex(end),'size':end-a,'body_sha256':hashlib.sha256(read(a,end-a)).hexdigest(),'fde':frame,'instruction_count':len(ins),'calls':calls,'rip_references':refs,'direct_callers':callers,'rejected_byte_candidates':rejected,'relative_relocations_to_entry':[hex(k) for k,v in relocs.items() if v==a]}
if '--write' in sys.argv:(P/'measurements.json').write_text(json.dumps(out,indent=2)+'\n', encoding="utf-8")
else:assert out==json.loads((P/'measurements.json').read_text(encoding="utf-8"))
print(json.dumps({'fde':frame,'calls':len(calls),'rip_refs':len(refs),'callers':callers,'type_chain':chain,'controls':controls},indent=2))
