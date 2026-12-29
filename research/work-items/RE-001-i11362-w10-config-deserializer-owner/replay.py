#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline ELF evidence only. Run from repository root; --write records outputs."""
import bisect, hashlib, io, json, pathlib, struct, sys
import capstone, elftools
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=pathlib.Path.cwd(); PACK=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(blob).hexdigest()==SHA
elf=ELFFile(io.BytesIO(blob)); segs=[s for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
def read(a,n):
 for s in segs:
  if s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
   o=s['p_offset']+a-s['p_vaddr']; return blob[o:o+n]
 return b''
rels={r['r_offset']:dict(r.entry) for s in elf.iter_sections() if s['sh_type']=='SHT_RELA' for r in s.iter_relocations()}
def ptr(a):
 r=rels.get(a)
 return r['r_addend'] if r and r['r_info_type']==8 else int.from_bytes(read(a,8),'little')
_,fdes=eh_frame_records(blob); fdes.sort(key=lambda x:x['start']); starts=[x['start'] for x in fdes]
def owner(a):
 n=bisect.bisect_right(starts,a)-1
 return fdes[n] if n>=0 and a<fdes[n]['end'] else None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
cache={}
def insns(a):
 if a not in cache:
  f=owner(a);cache[a]=list(md.disasm(read(f['start'],f['end']-f['start']),f['start']))
 return cache[a]
A=0x14a1ed0; F=owner(A);assert F['start']==A and F['end']==0x14a7cd7
body=insns(A);assert sum(i.size for i in body)==F['end']-A
calls=[];refs=[]
for i in body:
 if i.mnemonic in ('call','jmp'):
  op=i.operands[0];row={'site':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str}
  if op.type==X86_OP_IMM:row['target']=hex(op.imm)
  elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   slot=i.address+i.size+op.mem.disp;row.update(slot=hex(slot),relocation=rels.get(slot),resolved_target=hex(ptr(slot)))
  if i.mnemonic=='call' or op.type!=X86_OP_IMM or not A<=op.imm<F['end']:calls.append(row)
 for op in i.operands:
  if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   a=i.address+i.size+op.mem.disp;b=read(a,24);p=ptr(a);n=int.from_bytes(b[8:16],'little')
   r={'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'target':hex(a),'raw24':b.hex(),'relocation':rels.get(a)}
   if 0<n<300 and p:
    val=read(p,n)
    if val and all(32<=x<127 or x in (9,10,13) for x in val):r.update(slice=val.decode(),slice_pointer=hex(p),length=n,line=int.from_bytes(b[16:20],'little'),column=int.from_bytes(b[20:24],'little'))
   if 0x400000<=a<0x600000:r['ascii80']=read(a,80).decode('ascii','backslashreplace')
   refs.append(r)
# Candidate displacement search across every executable section, validated by decoding from FDE start.
inbound=[];rejected=0;unframed=[]
for sec in elf.iter_sections():
 if not sec['sh_flags']&4 or sec['sh_type']=='SHT_NOBITS':continue
 data=sec.data();base=sec['sh_addr']
 for opcode in (b'\xe8',b'\xe9'):
  pos=-1
  while True:
   pos=data.find(opcode,pos+1)
   if pos<0:break
   if pos+5>len(data):continue
   site=base+pos
   if site+5+struct.unpack_from('<i',data,pos+1)[0]!=A:continue
   f=owner(site)
   if not f:unframed.append(hex(site));continue
   hit=next((i for i in insns(f['start']) if i.address==site and i.mnemonic in ('call','jmp') and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==A),None)
   if hit:inbound.append({'site':hex(site),'caller':hex(f['start']),'caller_end':hex(f['end']),'bytes':hit.bytes.hex(),'instruction':hit.mnemonic+' '+hit.op_str})
   else:rejected+=1
result={'target_sha256':SHA,'fde':F,'body_sha256':hashlib.sha256(read(A,F['end']-A)).hexdigest(),'instruction_count':len(body),'decoded_bytes':sum(i.size for i in body),'tools':{'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__},'calls_and_external_jumps':calls,'rip_references':refs,'incoming_direct':inbound,'incoming_relocation_pointers':[r for r in rels.values() if r['r_addend']==A],'rejected_displacement_candidates':rejected,'unframed_candidates':unframed}
# Pin the caller -> invalid-type visitor -> expected-type vtable chain.
closure=[0x14ad7c0,0x155df10,0x15609b0,0x155dc40,0x1560970,0x14a9620,0x1568b20]
result['focused_closure']=[]
for a in closure:
 f=owner(a); ii=insns(a)
 assert sum(i.size for i in ii)==f['end']-f['start']
 rows=[]
 for i in ii:
  if i.mnemonic=='call' or any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands):
   row={'site':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str}
   for o in i.operands:
    if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
     x=i.address+i.size+o.mem.disp;row.update(reference=hex(x),relocation=rels.get(x))
     b=read(x,24);p=ptr(x);n=int.from_bytes(b[8:16],'little')
     if p and 0<n<200:
      value=read(p,n)
      if value and all(32<=c<127 for c in value):row['slice']=value.decode()
   rows.append(row)
 result['focused_closure'].append({'fde':f,'sha256':hashlib.sha256(read(a,f['end']-a)).hexdigest(),'selected_instructions':rows})
fields=[]
for n,i in enumerate(body):
 for op in i.operands:
  if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   x=i.address+i.size+op.mem.disp
   if 0x463b15<=x<=0x463c2b:
    following=body[n+2]
    assert following.mnemonic=='mov' and following.operands[-1].type==X86_OP_IMM
    length=following.operands[-1].imm
    fields.append({'site':hex(i.address),'data_va':hex(x),'length_site':hex(following.address),'length':length,'field':read(x,length).decode('ascii')})
assert len(fields)==17 and len({x['field'] for x in fields})==17
result['duplicate_fields']=fields
result['expected_type']={'vtable':'0x63fe1d0','slot':'0x63fe1e8','relocation':rels[0x63fe1e8],'formatter':'0x15609b0'}
fmt=insns(0x15609b0)
lea=next(i for i in fmt if i.mnemonic=='lea');o=lea.operands[1]
string_va=lea.address+lea.size+o.mem.disp
length=next(i.operands[1].imm for i in fmt if i.mnemonic=='mov' and i.op_str.startswith('edx,'))
assert read(string_va,length)==b'struct ApiSecrets'
result['expected_type'].update(string_va=hex(string_va),length=length,text=read(string_va,length).decode())
for row in calls:
 if 'slot' in row and row['relocation'] and row['relocation']['r_info_type']!=8:
  row.pop('resolved_target',None)
  row['external_symbol']=elf.get_section_by_name('.dynsym').get_symbol(row['relocation']['r_info_sym']).name
for row in refs:
 if 'slice' in row and not row['slice'].endswith('.rs'):
  row.pop('line',None);row.pop('column',None)
result['direct_callee_extents']=[{'target':hex(a),'fde':owner(a)} for a in sorted({int(r['target'],16) for r in calls if r['instruction'].startswith('call ') and 'target' in r})]
result['fde_count']=len(fdes)
result['boundary_controls']={'entry_minus_one_not_same_fde':owner(A-1)!=F,'end_excluded':owner(F['end'])!=F,'interior_is_not_entry':owner(A+1)['start']!=A+1}
assert all(result['boundary_controls'].values())
# All raw excerpts start on instructions decoded from their owning FDE entry.
windows=[(A,A+0xc0),(0x14ad8bf,0x14ad91f),(0x14ad949,0x14ad980),(0x155df10,owner(0x155df10)['end']),(0x15609b0,owner(0x15609b0)['end']),(0x14a63d0,0x14a641e),(0x14a7167,0x14a721f)]
raw=[]
for lo,hi in windows:
 raw.append(f'WINDOW {lo:#x}..{hi:#x}')
 for i in insns(owner(lo)['start']):
  if lo<=i.address<hi:raw.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
rawtext='\n'.join(raw)+'\n'
if '--write' in sys.argv:(PACK/'raw-evidence.txt').write_text(rawtext, encoding="utf-8")
else:assert (PACK/'raw-evidence.txt').read_text(encoding="utf-8")==rawtext,'raw evidence drift'
text=json.dumps(result,indent=2,sort_keys=True)+'\n'
if '--write' in sys.argv:(PACK/'measurements.json').write_text(text, encoding="utf-8")
else:assert (PACK/'measurements.json').read_text(encoding="utf-8")==text,'measurement drift'
print('PASS: target digest, FDE, full decode, caller scan, type chain, 17 fields, boundary controls and saved evidence')
