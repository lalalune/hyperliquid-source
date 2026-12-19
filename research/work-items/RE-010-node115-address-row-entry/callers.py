#!/usr/bin/env python3
"""Direct call/jmp (E8/E9) sites in the #115 .text that reach each hex address given. Run from the repository root."""
import sys
from elftools.elf.elffile import ELFFile
exe='artifacts/node/115/hl-node'
elf=ELFFile(open(exe,'rb')); t=elf.get_section_by_name('.text'); d=t.data(); base=t['sh_addr']
import re
for a in sys.argv[1:]:
    tv=int(a,16); out=[]
    for m in re.finditer(rb'[\xe8\xe9]', d):
        i=m.start()
        if i+5>len(d): break
        rel=int.from_bytes(d[i+1:i+5],'little',signed=True)
        if base+i+5+rel==tv: out.append(hex(base+i)+('j' if d[i]==0xe9 else ''))
    print(a, out[:30])
