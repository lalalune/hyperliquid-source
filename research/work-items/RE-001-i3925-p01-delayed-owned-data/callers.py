import sys,re,struct
from elftools.elf.elffile import ELFFile
f=open("artifacts/node/115/hl-node","rb"); e=ELFFile(f); t=e.get_section_by_name(".text")
d=t.data(); base=t["sh_addr"]
for a in sys.argv[1:]:
    tgt=int(a,16); out=[]
    for m in re.finditer(b"[\xe8\xe9]",d):
        i=m.start()
        if i+5>len(d): continue
        r=struct.unpack_from("<i",d,i+1)[0]
        if base+i+5+r==tgt: out.append(hex(base+i))
    print(a,len(out),out[:20])
