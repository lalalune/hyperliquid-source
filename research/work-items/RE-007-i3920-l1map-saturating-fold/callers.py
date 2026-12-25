"""List direct call/jmp sites in .text of the node binary that reach the given addresses (issue 3920)."""
import sys,struct,re
d=open(sys.argv[1],'rb').read()
from elftools.elf.elffile import ELFFile
e=ELFFile(open(sys.argv[1],'rb'))
t=e.get_section_by_name('.text'); off=t['sh_offset']; va=t['sh_addr']; sz=t['sh_size']
tx=d[off:off+sz]
targets=[int(a,16) for a in sys.argv[2:]]
for m in re.finditer(b'[\xe8\xe9]',tx):
    i=m.start()
    if i+5>len(tx): break
    r=struct.unpack_from('<i',tx,i+1)[0]
    dst=va+i+5+r
    if dst in targets: print(hex(dst),hex(va+i),'call' if tx[i]==0xe8 else 'jmp')
