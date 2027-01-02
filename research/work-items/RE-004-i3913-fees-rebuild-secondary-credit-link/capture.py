# MIT. One-time focused static capture; replay does not import other packets.
import hashlib,io,json,struct,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent;R=P.parents[2]
b=(R/'artifacts/node/115/hl-node').read_bytes();e=ELFFile(io.BytesIO(b))
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(b)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def read(a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return b[s['sh_offset']+a-s['sh_addr']:s['sh_offset']+a-s['sh_addr']+n]
 raise AssertionError(hex(a))
s=e.get_section_by_name('.eh_frame');d=s.data();base=s['sh_addr'];o=0;found=[]
while o+16<len(d):
 n,c=struct.unpack_from('<II',d,o)
 if not n:break
 if c:
  a=base+o+8+struct.unpack_from('<i',d,o+8)[0]
  if a==0x3c1a250:
   co=o+4-c;cn=struct.unpack_from('<I',d,co)[0]
   found=[dict(va=base+o,hex=d[o:o+n+4].hex()),dict(va=base+co,hex=d[co:co+cn+4].hex())]
 o+=4+n
assert found
slots=[]
for s in e.iter_sections():
 if s['sh_type']=='SHT_RELA':
  for off,info,add in struct.iter_unpack('<QQq',s.data()):
   if off in (0x64e4ea8,0x6487460):slots.append(dict(va=off,info=info,addend=add))
loc=read(0x6487460,24);ptr,n,line,col=struct.unpack('<QQII',loc)
# PIE Location pointer is represented by RELATIVE relocation.
for r in slots:
 if r['va']==0x6487460:ptr=r['addend']
chunks=[dict(va=a,hex=read(a,n).hex()) for a,n in [(0x3c1a250,411),(0x6487460,24),(ptr,n),(0x64e4ea8,8)]]
callers=[]
from capstone import Cs,CS_ARCH_X86,CS_MODE_64

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


md=Cs(CS_ARCH_X86,CS_MODE_64)
for i in md.disasm(read(0x3c1ae50,1320),0x3c1ae50):
 if i.mnemonic=='call' and i.op_str=='0x3c1a250':callers.append(dict(va=i.address,hex=i.bytes.hex()))
assert callers
chunks+=callers
prior=json.load(open(R/'research/work-items/RE-004-i3913-fees-credit-logic-wave1/records.json'), object_pairs_hook=_strict_object_pairs_264_2334)
prior=next(v for v in prior['windows'] if v['start']==0x3c1a250) if 'windows' in prior else next(v for v in prior['records'] if v['start']==0x3c1a250)
seed=json.load(open(R/'research/catalogue/seed-candidates.json'), object_pairs_hook=_strict_object_pairs_264_2334)
res=dict(target_sha256=sha(b),base=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),coordinator=subprocess.check_output(['git','rev-parse','refs/remotes/coordinator/w15'],text=True).strip(),fde=found,chunks=chunks,dynamic_relocations=slots,location=dict(path=read(ptr,n).decode(),line=line,column=col),callers=callers,prior_comparison=prior,seed_record=seed,component=next(c for c in json.load(open(R/'research/components.json'), object_pairs_hook=_strict_object_pairs_264_2334)['components'] if c['id']=='fees'))
(P/'focused.json').write_text(json.dumps(res,indent=2)+'\n')
(P/'observations.txt').write_text('\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(read(0x3c1a250,411),0x3c1a250))+'\n')
print('captured',found,slots,res['location'],callers)
