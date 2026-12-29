#!/usr/bin/env python3
# Independently authored static evidence extractor; MIT.
import bisect, hashlib, json, struct, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
import elftools
from elftools.elf.elffile import ELFFile
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from foundation_lsda_call_site import walk_eh_frame
P=Path(__file__).resolve().parent
TARGET=Path('artifacts/node/115/hl-node')
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
b=TARGET.read_bytes()
assert hashlib.sha256(b).hexdigest()==DIGEST
with TARGET.open('rb') as f:
 e=ELFFile(f); sections=[(s.name,int(s['sh_addr']),int(s['sh_offset']),int(s['sh_size']),int(s['sh_flags'])) for s in e.iter_sections()]
 frame=e.get_section_by_name('.eh_frame')
 _, rows=walk_eh_frame(frame.data(),int(frame['sh_addr']))
 fdes=sorted((r['entry'],r['end']) for r in rows)
 rel={int(r['r_offset']):int(r['r_addend']) for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
def read(a,n):
 for name,v,o,z,flags in sections:
  if v<=a and a+n<=v+z and name!='.bss': return b[o+a-v:o+a-v+n]
 return b''
def owner(a):
 i=bisect.bisect_right(fdes,(a,1<<64))-1
 return hex(fdes[i][0]) if i>=0 and a<fdes[i][1] else None
def string(a,n=160):
 raw=read(a,n).split(b'\0')[0]
 return raw.decode('ascii') if raw and all(32<=x<127 or x in (9,10,13) for x in raw) else None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
start=0x2fd7260;end=0x2fe66a2
assert (start,end) in fdes and not any(s==start+1 for s,t in fdes)
ins=list(md.disasm(read(start,end-start),start));assert sum(i.size for i in ins)==end-start
calls=[];refs=[];paths=[]
for i in ins:
 if i.mnemonic=='call':
  row={'site':hex(i.address),'bytes':i.bytes.hex(),'operand':i.op_str}
  op=i.operands[0]
  if op.type==X86_OP_IMM:row['target']=hex(op.imm)
  elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   a=i.address+i.size+op.mem.disp;row['slot']=hex(a);row['relative_relocation_target']=hex(rel[a]) if a in rel else None
  calls.append(row)
 for op in i.operands:
  if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   a=i.address+i.size+op.mem.disp
   if i.mnemonic=='lea':
    row={'site':hex(i.address),'bytes':i.bytes.hex(),'address':hex(a),'preview_hex':read(a,24).hex()}
    s=string(a)
    if s:row['ascii_prefix']=s
    refs.append(row)
    raw=read(a,24)
    if len(raw)==24:
     ptr,n,line,col=struct.unpack('<QQII',raw);ptr=rel.get(a,ptr)
     if 0<n<512:
      val=read(ptr,n)
      if len(val)==n and b'.rs' in val:
       paths.append({'site':hex(i.address),'location':hex(a),'path_address':hex(ptr),'path':val.decode('ascii'),'line':line,'column':col,'location_bytes':raw.hex()})
# Whole executable-section byte candidates, independently decoded at each candidate;
# validate against containing FDE's linear instruction boundaries below.
callers=[]
for name,v,o,z,flags in sections:
 if not flags&4:continue
 data=b[o:o+z];pos=0
 while True:
  pos=data.find(b'\xe8',pos)
  if pos<0:break
  a=v+pos
  if pos+5<=z and a+5+struct.unpack_from('<i',data,pos+1)[0]==start:
   own=owner(a);valid=False
   if own:
    fs=int(own,16);fe=next(t for s,t in fdes if s==fs)
    valid=any(j.address==a and j.mnemonic=='call' for j in md.disasm(read(fs,fe-fs),fs))
   callers.append({'site':hex(a),'caller_fde':own,'instruction_boundary_validated':valid,'bytes':data[pos:pos+5].hex()})
  pos+=1
# Keep contextual instructions at validated FDE instruction boundaries.
context=[]
for fs,fe,ranges in [(start,end,[(0x2fd73f0,0x2fd73fe),(0x2fd78a7,0x2fd78e1),(0x2fe317c,0x2fe31d0),(0x2fe322c,0x2fe3260)]),(0x32caf70,0x32d0916,[(0x32cafed,0x32cb01c),(0x32cb09c,0x32cb0e1)])]:
 assert (fs,fe) in fdes
 for i in md.disasm(read(fs,fe-fs),fs):
  if any(a<=i.address<z for a,z in ranges):context.append({'site':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str})
table=[]
for index in range(256):
 raw=read(0x655820+4*index,4);dest=0x655820+struct.unpack('<i',raw)[0]
 if not start<=dest<end:break
 table.append({'index':index,'entry_bytes':raw.hex(),'target':hex(dest)})
assert table[0]['target']=='0x2fd78c1' and table[57]['target']=='0x2fd925a'
# Exact field slices: diagnostic LEAs followed by immediate length loads.
fields=[]
for k,i in enumerate(ins):
 if i.mnemonic!='lea':continue
 for op in i.operands:
  if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
   a=i.address+i.size+op.mem.disp
   if not 0x794000<=a<0x796000:continue
   for j in ins[k+1:k+4]:
    if j.mnemonic=='mov' and len(j.operands)==2 and j.operands[1].type==X86_OP_IMM:
     n=j.operands[1].imm
     if 0<n<100:
      raw=read(a,n)
      if all(32<=c<127 for c in raw):fields.append({'site':hex(i.address),'data_va':hex(a),'length':n,'length_instruction':hex(j.address),'length_bytes':j.bytes.hex(),'value':raw.decode()})
     break
result={'target_sha256':DIGEST,'tools':{'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__},'fde':{'start':hex(start),'end':hex(end),'size':end-start,'body_sha256':hashlib.sha256(read(start,end-start)).hexdigest(),'instruction_count':len(ins)},'context_instructions':context,'field_dispatch_table':table,'field_slices':fields,'calls':calls,'rip_lea_refs':refs,'panic_locations':paths,'direct_callers':callers}
out=json.dumps(result,indent=2,sort_keys=True)+'\n'
if '--record' in sys.argv:(P/'measurements.json').write_text(out, encoding="utf-8")
else:assert json.loads((P/'measurements.json').read_text(encoding="utf-8"))==result
print(json.dumps({'instructions':len(ins),'calls':len(calls),'refs':len(refs),'panic_locations':paths,'direct_callers':callers},indent=2))
