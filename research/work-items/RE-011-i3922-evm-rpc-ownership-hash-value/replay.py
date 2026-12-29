#!/usr/bin/env python3
"""MIT. Static ELF evidence only; never executes target code."""
import hashlib, json, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
b=(R/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(b).hexdigest()==SHA
ss=sections(b)
def read(a,n):
 s=next(s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
 p=s['offset']+a-s['address'];return b[p:p+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
fdes={f['start']:f for f in eh_frame_records(b)[1]}
out={'target':SHA,'capstone':capstone.__version__,'fdes':[],'windows':[]}
for a in [0x1ec4460,0x298e150,0x26944d0,0x167a9c0]:
 f=fdes[a]; raw=read(a,f['end']-a)
 assert sum(i.size for i in md.disasm(raw,a))==len(raw)
 out['fdes'].append(dict(f,sha256=hashlib.sha256(raw).hexdigest()))
# Compact selected basic blocks; no whole node/function dumps.
for a,z in [(0x1ec47af,0x1ec47c9),(0x1ec4806,0x1ec4811),
 (0x298e1d4,0x298e1f0),(0x298e236,0x298e247),(0x298e278,0x298e2ce),
 (0x298e34d,0x298e399),(0x298e3c2,0x298e3f4),
 (0x298e6ee,0x298e704),(0x2694500,0x2694573),
 (0x269459d,0x26945f9),(0x167a9cb,0x167a9fc)]:
 raw=read(a,z-a); ins=list(md.disasm(raw,a));assert sum(i.size for i in ins)==len(raw)
 out['windows'].append({'start':hex(a),'end':hex(z),'instructions':[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins]})
def edge(a,target):
 i=next(md.disasm(read(a,15),a));assert (i.mnemonic,i.op_str)==('call',hex(target))
for a,t in [(0x1ec47b5,0x298e150),(0x298e285,0x26944d0),(0x2694506,0x1dbe700),(0x2694528,0x1df1480),(0x269454e,0x1dbe700),(0x2694568,0x1df1480),(0x298e2b1,0x1d77cf0)]:edge(a,t)
with (R/'artifacts/node/115/hl-node').open('rb') as f:
 rels={r['r_offset']:dict(r.entry) for r in ELFFile(f).get_section_by_name('.rela.dyn').iter_relocations()}
out['relocations']=[rels[a] for a in [0x64e08f8,0x64e1e48]]
assert [(r['r_info_type'],r['r_info_sym'],r['r_addend']) for r in out['relocations']]==[(8,0,0x5c56b60),(8,0,0x167a9c0)]
for a,slot in [(0x298e355,0x64e08f8),(0x298e388,0x64e1e48)]:
 raw=read(a,6);assert raw[:2]==b'\xff\x15' and a+6+struct.unpack('<i',raw[2:])[0]==slot
base=0x600628;raw=read(base,33*4)
table=[base+n for n in struct.unpack('<33i',raw)]
want={91:0x298e247,102:0x298e57e,110:0x298e3f4,116:0x298e46a,123:0x298e4e2}
assert table==[want.get(c,0x298e2f4) for c in range(91,124)]
out['dispatch']={'va':hex(base),'bytes':raw.hex(),'entries':{chr(c):hex(table[c-91]) for c in want}}
# Exact success projection: overlapping stores cover all 32 bytes without holes.
spans=[(1,4),(4,4),(8,8),(16,8),(24,8),(32,1)]
assert set(i for a,n in spans for i in range(a,a+n))==set(range(1,33))
# Detect plausible wrong width, wrong helper ownership, table and relocation changes.
controls=0
for a,t in [(0x1ec47b5,0x26e9e00),(0x298e285,0x2694620)]:
 try:edge(a,t)
 except AssertionError:controls+=1
 else:raise AssertionError('wrong edge accepted')
for i in range(33):
 bad=table.copy();bad[i]^=1
 assert bad!=[want.get(c,0x298e2f4) for c in range(91,124)];controls+=1
for width in [0,1,31,33,64]:
 assert read(0x2694540,4)!=bytes([0x49,0x83,0xfe,width]);controls+=1
assert read(0x2694540,4)==bytes.fromhex('4983fe20')
assert read(0x298e382,6)==bytes.fromhex('41b820000000')
out['controls']={'rejections':controls,'success_payload_bytes':32,'target_executed':False}
if '--check' in sys.argv:
 assert out==json.loads((P/'observations.json').read_text(encoding="utf-8"))
 print('PASS: 4 exact FDE hashes, 7 direct edges, 2 relocated edges, 33 dispatch entries, 40 rejection controls; static only')
else: print(json.dumps(out,indent=2))
