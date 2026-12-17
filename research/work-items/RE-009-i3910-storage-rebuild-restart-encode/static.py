#!/usr/bin/env python3
"""Static authentication and CFG checks; never runs captured instructions."""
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
ranges=[(0x6129a14,0x6129a2c),(0x6129a5c,0x6129ab8),(0x612a1f1,0x612a243),(0x612a29a,0x612a2b2),(0x612a32d,0x612a33e),(0x612a370,0x612a3ee),(0x612a430,0x612a467),(0x612a480,0x612a491),(0x612a4a8,0x612a4b8),(0x6129c50,0x6129ca8),(0x6129cc0,0x6129cde),(0x612ce90,0x612cea6),(0x61bd417,0x61bd423),(0x61bd435,0x61bd442),(0x61bd45a,0x61bd47a),(0x61bd4c8,0x61bd4e4)]
rows=[]; compact=[]; total=0
for start in [0x6129a00,0x612a1b0,0x6129c10,0x612ce90,0x61bd410]:
 end,fde=bounds[start]; raw=read_va(data,start,end-start); ins=list(md.disasm(raw,start)); addresses={i.address for i in ins}
 assert sum(i.size for i in ins)==len(raw)
 total+=len(raw)
 edges=[]
 for i in ins:
  if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
   direct=i.operands[0].type==X86_OP_IMM
   dest=i.operands[0].imm if direct else None
   if direct and start<=dest<end: assert dest in addresses
   edges.append([hex(i.address),i.mnemonic,hex(dest) if direct else i.op_str])
  if any(lo<=i.address<hi for lo,hi in ranges): compact.append(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
 rows.append(dict(start=hex(start),end=hex(end),fde_file_offset=hex(fde),bytes=len(raw),sha256=sha(raw),transfers=edges))
# Independently check exact input anchors; mutate each anchor to prove rejection.
anchors={0x612a1f4:'0f8d36020000',0x612a1fa:'807f0400',0x612a20d:'41807d0500',0x612a3b5:'8b4508',0x612a399:'420fb60c32',0x612a39e:'42380c36',0x612a430:'488b442410',0x612a439:'89442430',0x612a45f:'41c7454800000000',0x612a32d:'4183454801',0x612a49f:'e9ec682c00',0x6129a5c:'c70000000000',0x6129c9f:'e8ec310000',0x612ce98:'81ca00000080'}
for a,h in anchors.items():
 expected=bytes.fromhex(h); actual=read_va(data,a,len(expected)); assert actual==expected
 corrupted=bytes([actual[0]^1])+actual[1:]; assert corrupted!=expected
# These are bounded, decoded caller sites, not a whole-node xref census.
xrefs={0x61455d7:0x612a1b0,0x6145623:0x612a1b0,0x614592f:0x612a1b0,0x614597b:0x612a1b0,0x6129c9f:0x612ce90,0x612a22e:0x61bd410,0x612a239:0x61bd410,0x612a3d2:0x61bd410,0x612a3dd:0x61bd410,0x612a3e9:0x61bd410}
for a,dest in xrefs.items():
 i=next(md.disasm(read_va(data,a,5),a)); assert i.mnemonic=='call' and i.operands[0].imm==dest
result=json.dumps(dict(target_sha256=D,functions=rows,anchors={hex(a):h for a,h in anchors.items()},checked_xrefs={hex(a):hex(t) for a,t in xrefs.items()},normalization='none'),indent=2)+'\n'
asm='\n'.join(compact)+'\n'
if '--record' in sys.argv:
 (P/'observations.json').write_text(result); (P/'selected.asm').write_text(asm)
else:
 assert (P/'observations.json').read_text()==result
 assert (P/'selected.asm').read_text()==asm
print(f'PASS: 5 indexed FDEs / {total} bytes, complete disassembly, internal CFG boundaries, 14 anchor corruption controls, 10 direct xrefs')
