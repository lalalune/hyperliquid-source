import sys,glob
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
T=open('artifacts/node/115/hl-node','rb'); TE=ELFFile(T)
def rd(va,n):
  for s in TE.iter_segments():
    if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va<s['p_vaddr']+s['p_filesz']:
      T.seek(s['p_offset']+va-s['p_vaddr']);return T.read(n)
pat=sys.argv[2];tg=[int(x,16) for x in sys.argv[3:]]
for o in sorted(glob.glob(sys.argv[1])):
  if 'no-opt' in o: continue
  try:
    e=ELFFile(open(o,'rb')); st=e.get_section_by_name('.symtab')
  except Exception: continue
  if not st: continue
  for sym in st.iter_symbols():
    if all(p in sym.name for p in pat.split('&')) and sym['st_size'] and sym['st_shndx'] not in ('SHN_UNDEF','SHN_ABS'):
      sec=e.get_section(sym['st_shndx']); d=sec.data(); a=sym['st_value']; n=sym['st_size']; b=d[a:a+n]
      rel=set()
      for rs in e.iter_sections():
        if isinstance(rs,RelocationSection) and rs['sh_info']==sym['st_shndx']:
          for r in rs.iter_relocations():
            if a<=r['r_offset']<a+n: rel.update(range(r['r_offset']-a,r['r_offset']-a+4))
      for t in tg:
        tb=rd(t,n); diff=[i for i in range(n) if b[i]!=tb[i] and i not in rel]
        print(hex(t),n,len(diff),diff[:8],o.split('/')[-1][-30:],sym.name)
