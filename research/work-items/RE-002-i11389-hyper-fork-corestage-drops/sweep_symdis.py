import sys,glob,capstone
from elftools.elf.elffile import ELFFile
pat=sys.argv[2]; md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
seen=set()
for o in sorted(glob.glob(sys.argv[1])):
  if 'no-opt' in o: continue
  try:
    e=ELFFile(open(o,'rb')); st=e.get_section_by_name('.symtab')
  except Exception: continue
  if not st: continue
  for sym in st.iter_symbols():
    if all(p in sym.name for p in pat.split('&')) and sym['st_size'] and sym['st_shndx'] not in ('SHN_UNDEF','SHN_ABS') and sym.name not in seen:
      seen.add(sym.name)
      d=e.get_section(sym['st_shndx']).data(); a=sym['st_value']; b=d[a:a+sym['st_size']]
      print('==',sym['st_size'],sym.name[:300])
      for i in md.disasm(b,0): print('  %3x %s %s'%(i.address,i.mnemonic,i.op_str))
