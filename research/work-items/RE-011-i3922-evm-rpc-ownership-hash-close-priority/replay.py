#!/usr/bin/env python3
"""MIT. Static CFG checks and independent Rust helper-outcome comparison."""
import hashlib,json,struct,subprocess,sys,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent; R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
B=R/'artifacts/node/115/hl-node'; b=B.read_bytes()
assert hashlib.sha256(b).hexdigest()==SHA
ss=sections(b)
def read(a,n):
 s=next(s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
 return b[s['offset']+a-s['address']:s['offset']+a-s['address']+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
fdes={f['start']:f for f in eh_frame_records(b)[1]}
out={'target':SHA,'capstone':capstone.__version__,'fdes':[],'windows':[]}
for a in [0x298e150,0x1d77cf0,0x2cf8390]:
 f=fdes[a];raw=read(a,f['end']-a)
 assert sum(i.size for i in md.disasm(raw,a))==len(raw)
 out['fdes'].append(dict(f,sha256=hashlib.sha256(raw).hexdigest()))
ranges=[(0x298e28a,0x298e2c9),(0x298e621,0x298e660),(0x298e6b4,0x298e6b9),
 (0x298e6cf,0x298e701),(0x1d77d9e,0x1d77de3),(0x2cf8394,0x2cf83ca)]
for a,z in ranges:
 raw=read(a,z-a);ins=list(md.disasm(raw,a));assert sum(i.size for i in ins)==len(raw)
 out['windows'].append({'start':hex(a),'end':hex(z),'instructions':[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins]})
anchors={
 0x298e2a4:('movzx','ebp, byte ptr [rsp + 8]'),
 0x298e2a9:('mov','r15, qword ptr [rsp + 0x10]'),
 0x298e2b1:('call','0x1d77cf0'),
 0x298e2b6:('test','bpl, 1'),0x298e2ba:('jne','0x298e621'),
 0x298e2c0:('test','rax, rax'),0x298e2c3:('jne','0x298e6b4'),
 0x298e621:('test','rax, rax'),0x298e624:('je','0x298e6ee'),
 0x298e62a:('mov','rcx, qword ptr [rax]'),0x298e62d:('cmp','rcx, 1'),
 0x298e631:('je','0x298e6cf'),0x298e63a:('test','rcx, rcx'),
 0x298e63d:('jne','0x298e6de'),0x298e643:('mov','rsi, qword ptr [r12 + 0x10]'),
 0x298e648:('test','rsi, rsi'),0x298e64b:('je','0x298e6de'),
 0x298e6b4:('mov','r15, rax'),0x298e6b7:('jmp','0x298e6ee'),
 0x298e6d9:('call','0x29eca70'),0x298e6de:('mov','esi, 0x28'),
 0x298e6ee:('mov','rdi, r15'),0x298e6f1:('mov','rsi, r14'),
 0x298e6f4:('call','0x2cf8390'),0x298e6f9:('mov','qword ptr [rbx + 8], rax'),
 0x298e6fd:('mov','al, 1'),0x298e6ff:('mov','byte ptr [rbx], al')}
def check(a,raw):
 i=next(md.disasm(raw,a),None)
 assert i and (i.mnemonic,i.op_str)==anchors[a]
controls=0
for a in anchors:
 raw=read(a,15);check(a,raw)
 # Replace the first opcode with INT3: verifier must reject every changed anchor.
 try:check(a,b'\xcc'+raw[1:])
 except AssertionError:controls+=1
 else:raise AssertionError('corruption accepted')
with B.open('rb') as f:
 rels={r['r_offset']:dict(r.entry) for r in ELFFile(f).get_section_by_name('.rela.dyn').iter_relocations()}
for a in [0x298e658,0x298e6e8,0x2cf83b6]:
 raw=read(a,6);assert raw[:2]==b'\xff\x15'
 assert a+6+struct.unpack('<i',raw[2:])[0]==0x64df4a0
out['release_slot']=rels[0x64df4a0]
assert (out['release_slot']['r_info_type'],out['release_slot']['r_info_sym'],out['release_slot']['r_addend'])==(8,0,104193584)
# Project only the checked branches, preserving source pointer identity.
rows=[]
for body in [0,1]:
 for present,kind,size in [(0,0,0),(1,0,0),(1,0,7),(1,1,0),(1,2,0)]:
  if body & 1:
   source=1;drop=0
   if present:
    drop=3 if kind==1 else (2 if kind==0 and size!=0 else 1)
  else:source=2 if present else 0;drop=0
  rows.append(f'{source},{drop},{int(source!=0)}')
# Controls for reversed priority and omitted release distinguish the collision case.
assert rows[6]=='1,1,1' and rows[6]!='2,0,1'
assert rows[7]=='1,2,1' and rows[7]!='1,0,1'
out['decision_rows']=rows;out['corruption_rejections']=controls
if '--record' in sys.argv:
 print(json.dumps(out,indent=2));sys.exit()
assert out==json.loads((P/'observations.json').read_text(encoding="utf-8"))
with tempfile.TemporaryDirectory(prefix='worker43-close-',dir=R/'work') as tmp:
 exe=Path(tmp)/'probe'
 for opt in ['0','2']:
  subprocess.run(['rustc','--edition=2021','-C',f'opt-level={opt}',str(P/'probe.rs'),'-o',str(exe)],check=True)
  assert subprocess.check_output([str(exe)],text=True).splitlines()==rows
print(f'PASS: 3 FDE hashes; {len(anchors)} CFG anchors and corruption controls; 3 release-slot edges; 10 ownership cases at opt-level 0 and 2; target never executed')
