#!/usr/bin/env python3
import hashlib,json,sys,struct,io
from elftools.elf.elffile import ELFFile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'tools'))
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
P=Path(__file__).resolve().parent
D='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
d=Path('artifacts/node/115/hl-node').read_bytes(); assert sha(d)==D
text=ELFFile(io.BytesIO(d)).get_section_by_name(".text")
sections,hdr=unwind_index(d); _,fdes=eh_frame_records(d,sections)
indexed={(r['start'],r['fde']) for r in hdr}
bounds={r['start']:(r['end'],r['fde']) for r in fdes if (r['start'],r['fde']) in indexed}
md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
starts=[0x60f4a00,0x60fc480,0x6129a00,0x6129c10,0x612a1b0,0x612ca80,0x612cc80,0x612ce10,0x612ce30,0x612ce50,0x61c34a0]
rows=[]; compact=[]
for start in starts:
 end,fde=bounds[start]; assert text["sh_addr"]<=start<end<=text["sh_addr"]+text["sh_size"]
 raw=read_va(d,start,end-start); ins=list(md.disasm(raw,start)); addresses={i.address for i in ins}
 assert sum(i.size for i in ins)==len(raw)
 edges=[]
 for i in ins:
  if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
   direct=i.operands[0].type==X86_OP_IMM; dest=i.operands[0].imm if direct else None
   if direct and start<=dest<end: assert dest in addresses
   edges.append([hex(i.address),i.mnemonic,hex(dest) if direct else i.op_str])
  if (start in [0x612ce10,0x612ce30,0x612ce50,0x61c34a0] or
      any(lo<=i.address<hi for lo,hi in [(0x60f4c60,0x60f4c96),(0x60fc4b0,0x60fc51b),(0x612ca95,0x612cafe),(0x612ccad,0x612cccf),(0x612ccea,0x612cd33),(0x612cd6b,0x612cd99),(0x6129ac0,0x6129af8),(0x612a2f0,0x612a325),(0x6129d00,0x6129d40)])):
   compact.append(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
 rows.append(dict(start=hex(start),end=hex(end),fde_file_offset=hex(fde),body_file_offset=hex(text["sh_offset"]+start-text["sh_addr"]),length=len(raw),sha256=sha(raw),transfers=edges))
xrefs={0x60f4c77:0x612ce30,0x60fc4d9:0x612ce50,0x612a31b:0x612ca80,0x6129d3b:0x612cc80,0x612caca:0x61c34a0,0x612ce6c:0x61c34a0}
for site,dest in xrefs.items():
 i=next(md.disasm(read_va(d,site,5),site)); assert i.mnemonic=='call' and i.operands[0].imm==dest
constants=[]
for site,expected in [(0x6129aca,4.0/3.0),(0x6129ad8,1.0)]:
 i=next(md.disasm(read_va(d,site,8),site)); op=i.operands[1]; assert op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP
 va=i.address+i.size+op.mem.disp; raw=read_va(d,va,8); assert struct.unpack('<d',raw)[0]==expected
 constants.append(dict(site=hex(site),va=hex(va),bytes=raw.hex(),value=expected))
result=json.dumps(dict(target_sha256=D,functions=rows,xrefs={hex(a):hex(b) for a,b in xrefs.items()},constructor_constants=constants,normalization='none'),indent=2)+'\n'
asm='\n'.join(compact)+'\n'
if '--record' in sys.argv:
 (P/'observations.json').write_text(result); (P/'selected.asm').write_text(asm)
else:
 assert (P/'observations.json').read_text()==result
 assert (P/'selected.asm').read_text()==asm
print('PASS static: 11 indexed FDEs,',sum(r['length'] for r in rows),'bytes, CFG boundaries, 6 direct edges, 2 f64 constants')
