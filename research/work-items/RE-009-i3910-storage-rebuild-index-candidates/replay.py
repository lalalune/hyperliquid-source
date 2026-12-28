#!/usr/bin/env python3
import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,'tools')
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM
P=Path(__file__).resolve().parent
D='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b): return hashlib.sha256(b).hexdigest()
data=Path('artifacts/node/115/hl-node').read_bytes()
assert sha(data)==D
sections,hdr=unwind_index(data); _,fdes=eh_frame_records(data,sections)
indexed={(r['start'],r['fde']) for r in hdr}
bounds={r['start']:(r['end'],r['fde']) for r in fdes if (r['start'],r['fde']) in indexed}
md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
rows=[]; compact=[]
for start in [0x6145440,0x6145790,0x612a1b0]:
 end,fde=bounds[start]; raw=read_va(data,start,end-start); ins=list(md.disasm(raw,start)); addresses={i.address for i in ins}
 assert sum(i.size for i in ins)==len(raw)
 edges=[]
 for i in ins:
  if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
   direct=i.operands[0].type==X86_OP_IMM
   dest=i.operands[0].imm if direct else None
   if direct and start<=dest<end: assert dest in addresses
   edges.append([hex(i.address),i.mnemonic,hex(dest) if direct else i.op_str])
  if any(lo<=i.address<hi for lo,hi in [(0x61454ab,0x61454b7),(0x61454e7,0x6145509),(0x614553f,0x6145581),(0x61455b7,0x61455dc),(0x6145615,0x614563d),(0x6145700,0x6145713),(0x612a29a,0x612a2b2),(0x612a370,0x612a3b5),(0x612a456,0x612a46c),(0x612a4a8,0x612a4c6)]):
   compact.append(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}')
 rows.append(dict(start=hex(start),end=hex(end),fde_file_offset=hex(fde),bytes=len(raw),sha256=sha(raw),transfers=edges))
anchors={0x61454b2:'31c9',0x61454ec:'0fb6935a010000',0x614553f:'e87c2b0200',0x6145544:'80bb5801000000',0x614554d:'4883bb6001000000',0x6145577:'e8442b0200',0x61455b7:'0f118b60010000',0x6145700:'4883bb6801000000',0x612a29a:'4d85f6',0x612a29d:'740b',0x612a29f:'41807d0500',0x612a2a4:'0f85fe010000',0x612a45c:'4531f6',0x612a4a8:'488b442418'}
for a,h in anchors.items(): assert read_va(data,a,len(bytes.fromhex(h)))==bytes.fromhex(h)
xrefs=[0x614553f,0x6145577,0x6145897,0x61458cf,0x6145fe6,0x6146387,0x6146693,0x61466d5,0x61684eb]
for site in xrefs:
 i=next(md.disasm(read_va(data,site,5),site))
 assert i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==0x61680c0
result=json.dumps(dict(target_sha256=D,encoder_direct_xref_candidates=[hex(x) for x in xrefs],functions=rows,anchors={hex(a):h for a,h in anchors.items()},normalization='none'),indent=2)+'\n'
asm='\n'.join(compact)+'\n'
if '--record' in sys.argv:
 (P/'observations.json').write_text(result, encoding="utf-8"); (P/'selection.asm').write_text(asm, encoding="utf-8")
else:
 assert (P/'observations.json').read_text(encoding="utf-8")==result
 assert (P/'selection.asm').read_text(encoding="utf-8")==asm
print('PASS: 3 complete indexed FDEs, all direct CFG destinations, 14 instruction anchors and compact original disassembly')
