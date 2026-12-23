"""List .text sites that call or jump through the given GOT slots (ff 15 / ff 25 rip-relative). Static scan."""
import sys,re,struct
from elftools.elf.elffile import ELFFile
f=ELFFile(open('artifacts/node/115/hl-node','rb')); t=f.get_section_by_name('.text'); d=t.data(); base=t['sh_addr']
tg=set(int(x,16) for x in sys.argv[1:])
for m in re.finditer(b'\xff[\x15\x25]',d):
    i=m.start(); r=struct.unpack_from('<i',d,i+2)[0]; dst=base+i+6+r
    if dst in tg: print(hex(base+i),hex(dst),'call' if d[i+1]==0x15 else 'jmp')
