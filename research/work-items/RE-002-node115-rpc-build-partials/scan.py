"""Compare every function of a build with the partial node115 windows in research/catalogue/byte-coverage.json (MIT).

Usage: python3 scan.py "DIR/target/release/deps/*.o" (run from the repository root). Prints each partial window
that a function of the same length equals outside its relocation fields.
"""
import sys,glob,json
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


T=open('artifacts/node/115/hl-node','rb'); TE=ELFFile(T)
def rd(va,n):
  for s in TE.iter_segments():
    if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va<s['p_vaddr']+s['p_filesz']:
      T.seek(s['p_offset']+va-s['p_vaddr']);return T.read(n)
d=json.load(open('research/catalogue/byte-coverage.json'), object_pairs_hook=_strict_object_pairs_264_2334)
want={}
for w in d['windows']:
  if w['non_relocation_difference_offsets']: want.setdefault(w['bytes'],[]).append(w)
tb={w['start']:rd(w['start'],w['bytes']) for ws in want.values() for w in ws}
hits={}
for o in glob.glob(sys.argv[1]):
  if 'no-opt' in o: continue
  if open(o,'rb').read(4)!=bytes([0x7f,0x45,0x4c,0x46]): continue
  try: e=ELFFile(open(o,'rb')); st=e.get_section_by_name('.symtab')
  except Exception: continue
  if not st: continue
  rels=None
  for sym in st.iter_symbols():
    n=sym['st_size']
    if n not in want or sym['st_shndx'] in ('SHN_UNDEF','SHN_ABS') or sym['st_info']['type']!='STT_FUNC': continue
    if rels is None:
      rels={}
      for rs in e.iter_sections():
        if isinstance(rs,RelocationSection): rels.setdefault(rs['sh_info'],[]).extend(r['r_offset'] for r in rs.iter_relocations())
    a=sym['st_value']; b=e.get_section(sym['st_shndx']).data()[a:a+n]
    rel=set()
    for r in rels.get(sym['st_shndx'],[]):
      if a<=r<a+n: rel.update(range(r-a,r-a+4))
    for w in want[n]:
      t=tb[w['start']]
      if all(b[i]==t[i] or i in rel for i in range(n)):
        hits.setdefault(w['start'],(w['id'],n,o.split('/')[-1],sym.name[:150]))
for k,v in sorted(hits.items()): print(hex(k),*v)
print(len(hits),'hits among',sum(len(v) for v in want.values()),'partial windows')
