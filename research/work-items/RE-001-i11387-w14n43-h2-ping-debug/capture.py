# SPDX-License-Identifier: MIT
# One-time bounded evidence capture; replay.py does not depend on the registry.
import json,sys,struct
from pathlib import Path
from elf import Elf,sha

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


P=Path(__file__).resolve().parent
E=Elf('artifacts/node/115/hl-node','a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
x=json.load(open('research/byte-windows.json'), object_pairs_hook=_strict_object_pairs_263_2304);rows=x['windows'][:]
for p in x['shards']:
 d=json.load(open(p), object_pairs_hook=_strict_object_pairs_263_2304);rows+=d if isinstance(d,list) else d['windows']
selected=[]
for a in [0x17a6930,0x17aad90]:
 r=next(r for r in rows if r['start']==a)
 selected.append({k:r[k] for k in ['id','label','start','end','target_body_sha256','evidence','source_kind']})
overlap=[r['id'] for r in rows if r['start']<0x17a46a8 and r['end']>0x17a46a0]
assert not overlap
(P/'focused-inputs.json').write_text(json.dumps({'records':selected,'new_target_registry_overlaps':overlap},indent=2)+'\n')
obs={'target_sha256':sha(E.raw),'functions':[]}
for a in [0x17a46a0,0x17a6930,0x17aad90,0x17a4570]:
 f,pos,raw=E.fde(a);assert f['initial_location']==a
 n=f['address_range'];obs['functions'].append({'start':a,'length':n,'body':E.read(a,n).hex(),'fde_offset':pos,'fde_bytes':raw.hex()})
r=E.elf.get_section_by_name('.rela.dyn'); rels={z['r_offset']:z['r_addend'] for z in r.iter_relocations() if z['r_info_type']==8}
obs['vtables']=[]
for a in [0x641b588,0x641b530]:
 words=[rels.get(a+i,struct.unpack('<Q',E.read(a+i,8))[0]) for i in range(0,32,8)]
 obs['vtables'].append({'address':a,'words':words})
obs['strings']=[{'address':a,'value':E.read(a,n).decode()} for a,n in [(0x459e88,4),(0x49ae4f,7),(0x46eadc,1),(0x46e84e,1)]]
(P/'target.json').write_text(json.dumps(obs,indent=2)+'\n')
print('captured new callback',hex(0x17a46a0),'and focused owner/helper evidence; overlaps',overlap)
