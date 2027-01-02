# MIT. Static focused extraction; replay has no dependency on other packets.
import hashlib, io, json, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


P=Path(__file__).resolve().parent; R=P.parents[2]
b=(R/'artifacts/node/115/hl-node').read_bytes(); e=ELFFile(io.BytesIO(b))
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(b)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def read(a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']: return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(a)
prior=json.load(open(R/'research/work-items/RE-004-i3913-fees-rebuild-maximal-dispatch/focused.json'), object_pairs_hook=_strict_object_pairs_264_2334)
fde=next(f for f in prior['ranges'] if f['start']==0x3ced370)
rels=[]
for s in e.iter_sections():
 if s['sh_type']=='SHT_RELA':
  for r in s.iter_relocations():
   if r['r_offset']==0x6474550:rels.append(dict(r.entry))
# Preserve only exact relevant registered record, not the registry's changing hash.
w=json.load(open(R/'research/byte-windows/deps-wave-3929.json'), object_pairs_hook=_strict_object_pairs_264_2334)
rows=[r for r in w['windows'] if r['start'] in (0x3ced370,0x3f10fb0)]
d=dict(target_sha256=sha(b),base=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),coordinator=subprocess.check_output(['git','rev-parse','refs/remotes/coordinator/w13'],text=True).strip(),fde=fde,chunks=[dict(va=a,hex=read(a,n).hex()) for a,n in [(0x3ced370,60),(0x3f10fb0,78),(0x3f13ab0,30),(0x3b91872,7)]],callback_relocation=rels,initializer_catalogue=rows,component=next(c for c in json.load(open(R/'research/components.json'), object_pairs_hook=_strict_object_pairs_264_2334)['components'] if c['id']=='fees'),seed_record=json.load(open(R/'research/catalogue/seed-candidates.json'), object_pairs_hook=_strict_object_pairs_264_2334))
(P/'focused.json').write_text(json.dumps(d,indent=2)+'\n')
