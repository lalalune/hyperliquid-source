# SPDX-License-Identifier: MIT
# One-time focused evidence extraction, static reads only. Replay does not import this file.
import hashlib,io,json,struct,sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent;R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from fde_extents import fde_extents

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


b=(R/'artifacts/node/115/hl-node').read_bytes();e=ELFFile(io.BytesIO(b))
assert hashlib.sha256(b).hexdigest()=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def read(a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
_,fs,_=fde_extents(b);fs={f['start']:f for f in fs}
ranges=[]
for a in [0x3b917f0,0x44ec410,0x3b87660,0x3b90750,0x3f13ab0,0x5bbc210,0x3ced370]:
 f=fs[a];chunks=[]
 for field in ['fde','cie']:
  va=f[field];n=struct.unpack('<I',read(va,4))[0]+4
  chunks.append(dict(kind=field,va=va,hex=read(va,n).hex()))
 ranges.append(dict(start=a,end=f['end'],unwind=chunks))
relocs=[]
for sec in e.iter_sections():
 if sec['sh_type']=='SHT_RELA':
  for rel in sec.iter_relocations():
   if rel['r_offset'] in [0x64e4e70,0x64df508,0x6474550]:
    sy=e.get_section(sec['sh_link']).get_symbol(rel['r_info_sym']).name if rel['r_info_sym'] else ''
    relocs.append(dict(slot=rel['r_offset'],type=rel['r_info_type'],addend=rel['r_addend'],symbol=sy))
w=json.load(open(R/'research/byte-windows.json'), object_pairs_hook=_strict_object_pairs_264_2334)
subset=[v for v in w['windows'] if v['start']<=0x3b917f0<v['end']]
chunks=[dict(va=0x3b917f0,hex=read(0x3b917f0,168).hex()),dict(va=0x44ec4e8,hex=read(0x44ec4e8,5).hex()),dict(va=0x3f13ab0,hex=read(0x3f13ab0,30).hex())]
d=dict(target_sha256=hashlib.sha256(b).hexdigest(),ranges=ranges,chunks=chunks,dynamic_relocations=relocs,catalogue_subset=subset,seed_status=json.load(open(R/'research/catalogue/seed-candidates.json'), object_pairs_hook=_strict_object_pairs_264_2334),component=next(x for x in json.load(open(R/'research/components.json'), object_pairs_hook=_strict_object_pairs_264_2334)['components'] if x['id']=='fees'))
(P/'focused.json').write_text(json.dumps(d,indent=2)+'\n')
