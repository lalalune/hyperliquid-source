"""Capture bounded static evidence from the pinned ELF; MIT."""
import hashlib,json,sys
from pathlib import Path
import capstone
ROOT=Path(__file__).resolve().parents[3]
P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va,relative_relocations
from elf_index import unwind_index
from fde_extents import eh_frame_records
D=ROOT/'artifacts/node/115/hl-node'
data=D.read_bytes()
assert hashlib.sha256(data).hexdigest()=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
s,h=unwind_index(data); _,f=eh_frame_records(data,s)
indexed={(x['start'],x['fde']) for x in h}
f=[x for x in f if (x['start'],x['fde']) in indexed]
ranges=[(0x44e70ce,0x44e70e3),(0x5afbb54,0x5afbb81),(0x450e330,0x450e4d3),(0x5281fe4,0x528205e),(0x52820f0,0x5282197),(0x3d3bc50,0x3d3bcb5),(0x44e7f20,0x44e8004),(0x41ae280,0x41ae3bc),(0x41ad070,0x41ad104),(0x41ad110,0x41ad372),(0x14199b0,0x1419a00),(0x141bb50,0x141bbb8)]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
rows=[]; out=[]
for a,b in ranges:
 raw=read_va(data,a,b-a); ins=list(md.disasm(raw,a)); assert sum(x.size for x in ins)==len(raw)
 fs=[x for x in f if x['start']<=a<b<=x['end']]; assert len(fs)==1
 rows.append({'va':hex(a),'end':hex(b),'bytes':raw.hex(),'fde':[hex(fs[0]['start']),hex(fs[0]['end'])]})
 out.extend(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
r=relative_relocations(data)
slots=[0x648c9e8,0x648e258,0x648e208,0x64798f0,0x648cb50,0x648a328]
record={'target_sha256':hashlib.sha256(data).hexdigest(),'windows':rows,'relocations':{hex(x):hex(r[x]) for x in slots}}
(P/'native.json').write_text(json.dumps(record,indent=2)+'\n')
(P/'observations.txt').write_text('\n'.join(out)+'\n')
print('captured',len(rows),'FDE-contained windows',sum((int(x['end'],16)-int(x['va'],16)) for x in rows),'bytes; capstone',capstone.__version__)
