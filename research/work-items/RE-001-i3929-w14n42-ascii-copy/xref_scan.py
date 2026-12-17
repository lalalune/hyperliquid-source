from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
import struct,bisect,sys
sys.path.insert(0,"tools")
from fde_extents import eh_frame_records
with open('artifacts/node/115/hl-node','rb') as f:
 e=ELFFile(f); fs=sorted((x['start'],x['end']) for x in eh_frame_records(open('artifacts/node/115/hl-node','rb').read())[1]); starts=[a for a,b in fs]; sec=e.get_section_by_name('.text'); data=sec.data(); base=sec['sh_addr']; md=Cs(CS_ARCH_X86,CS_MODE_64)
 for i in range(len(data)-5):
  if data[i]==232 and base+i+5+struct.unpack_from('<i',data,i+1)[0]==0x2ef4190:
   va=base+i; a,b=fs[bisect.bisect_right(starts,va)-1]
   ins=list(md.disasm(data[a-base:b-base],a))
   if any(x.address==va and x.mnemonic=='call' for x in ins):
    print('CALLER',hex(a),hex(b),'call',hex(va))
    for x in ins:
     if va-50 <= x.address <=va+20: print(hex(x.address),x.mnemonic,x.op_str)
 for sec in e.iter_sections():
  if sec.name=='.rela.dyn':
   for r in sec.iter_relocations():
    if r['r_info_type']==8 and r['r_addend']==0x2ef4190:print('GOT xref',hex(r['r_offset']))

print('Scan complete: decoded E8 direct calls and R_X86_64_RELATIVE addends only; other indirect pointers unresolved.')
