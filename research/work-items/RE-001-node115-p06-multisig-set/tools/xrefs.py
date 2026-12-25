import re, struct
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
f = open('artifacts/node/115/hl-node', 'rb'); e = ELFFile(f)
slots = [r['r_offset'] for s in e.iter_sections() if isinstance(s, RelocationSection) and s.name == '.rela.dyn'
         for r in s.iter_relocations() if r['r_addend'] == 0x3bf1740]
print('R_X86_64_RELATIVE slots with addend 0x3bf1740:', [hex(x) for x in slots])
tx = e.get_section_by_name('.text'); d = tx.data(); base = tx['sh_addr']
calls = [base + m.start() for m in re.finditer(rb'\xff\x15', d)
         if base + m.start() + 6 + struct.unpack('<i', d[m.start() + 2:m.start() + 6])[0] in slots]
print('call [rip+disp32] sites through those slots:', [hex(x) for x in calls])
direct = [base + m.start() for m in re.finditer(rb'[\xe8\xe9]', d)
          if base + m.start() + 5 + struct.unpack('<i', d[m.start() + 1:m.start() + 5])[0] == 0x3bf1740]
print('direct call/jmp rel32 sites to 0x3bf1740:', [hex(x) for x in direct])
