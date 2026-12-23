import numpy as np
from elftools.elf.elffile import ELFFile
e=ELFFile(open("artifacts/node/115/hl-node","rb"))
T=[0x26a0fd0,0x4529c60,0x5bd97f0]
for s in e.iter_sections():
    if s.name==".rela.dyn":
        for r in s.iter_relocations():
            if r["r_addend"] in T: print("data slot %x -> %x"%(r["r_offset"],r["r_addend"]))
t=e.get_section_by_name(".text"); base=t["sh_addr"]; d=np.frombuffer(t.data(),dtype=np.uint8)
n=len(d)-5
rel=d[1:n+1].astype(np.int64)|(d[2:n+2].astype(np.int64)<<8)|(d[3:n+3].astype(np.int64)<<16)|(d[4:n+4].astype(np.int64)<<24)
rel=np.where(rel>=2**31,rel-2**32,rel)
pos=np.arange(n)
for tg in T+[0x144fb50]:
    hit=np.nonzero(((d[:n]==0xe8)|(d[:n]==0xe9))&(base+pos+5+rel==tg))[0]
    print("rel32 call/jmp to %x from"%tg, [hex(base+int(p)) for p in hit])
