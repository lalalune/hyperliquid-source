"""Read the ELF around the 58 omitted text spans. Never load their FDEs or any LSDA."""
from bisect import bisect_right
from collections import defaultdict
from hashlib import file_digest,sha256
import json
from pathlib import Path
import re
import struct
import sys
from elftools.elf.elffile import ELFFile

P=Path(__file__).resolve().parent
ITEM=Path("research/work-items")
HOME=ITEM/"RE-009-i3910-raywave42"
sys.path.insert(0,str(ITEM/"RE-009-i3910-props-link"))
from image import Outside,TARGET,DIGEST,at_target,check,one,sha,word,instructions
sys.path.pop(0)


def load(key):
    return json.loads((P/key).read_bytes())


def save(name,values,write=False):
    b=values if type(values) in (bytes,bytearray) else (json.dumps(values,indent=2,sort_keys=True)+"\n").encode()
    if write:
        (P/name).write_bytes(b)
    check((P/name).read_bytes()==b,"changed "+name)


class View(Outside):
    def __init__(self,profile,fill):
        self.base,self.parts,self.starts,self.dyn={},{},{},{}
        self.imports,self.plt={},{}
        self.sizes,self.by_size={},defaultdict(list)
        self.hidden=sorted((a,(a+n+15)&~15) for a,n in profile.items())
        check(len(profile)==58 and sum(profile.values())==45515,"scope")
        with TARGET.open("rb") as f:
            check(file_digest(f,"sha256").hexdigest()==DIGEST,"#115")
            f.seek(0)
            elf=ELFFile(f)
            for name in (".rodata",".data.rel.ro",".got",".plt"):
                s=elf.get_section_by_name(name)
                self.base[name],self.parts[name]=s["sh_addr"],s.data()
            for name in (".rela.dyn",".rela.plt"):
                r=elf.get_section_by_name(name)
                symbols=elf.get_section(r["sh_link"])
                for slot,info,a in struct.iter_unpack("<QQq",r.data()):
                    if info==8:
                        self.dyn[slot]=a
                    if info&0xffffffff in (6,7):
                        self.imports[slot]=symbols.get_symbol(info>>32).name
            s=elf.get_section_by_name(".text")
            q=s["sh_addr"]
            buf=bytearray([fill])*s["sh_size"]
            i=0
            for a,b in self.hidden+[(q+len(buf),q+len(buf))]:
                check(i<=a-q<=b-q<=len(buf),"bad redaction")
                f.seek(s["sh_offset"]+i)
                view=memoryview(buf)[i:a-q]
                check(f.readinto(view)==len(view),"short read")
                i=b-q
            self.base[".text"],self.parts[".text"]=q,buf
            hdr=elf.get_section_by_name(".eh_frame_hdr")
            eh=elf.get_section_by_name(".eh_frame")
            b=hdr["sh_addr"]
            h=hdr.data()
            check(h[:4]==bytes.fromhex("011b033b") and b+4+word(h,4)==eh["sh_addr"]
                  and len(h)==12+8*word(h,8),"frame index")
            hidden=set()
            for i in range(12,len(h),8):
                pc=b+word(h,i)
                if pc in profile:
                    hidden.add(pc)
                    continue
                self.starts[pc]=b+word(h,i+4)
            check(hidden==set(profile),"missing start")
            bounds=tuple(a for a,b in self.hidden)
            for p,addr in sorted(self.starts.items(),key=lambda q:q[1]):
                f.seek(eh["sh_offset"]+addr+8-eh["sh_addr"])
                n,size=struct.unpack("<ii",f.read(8))
                check(p==addr+8+n and size>0,"external extent")
                j=bisect_right(bounds,p)
                check((not j or p>=self.hidden[j-1][1]) and
                      (j==len(bounds) or p+size<=bounds[j]),"overlapping FDE")
                self.sizes[p]=size
                self.by_size[size].append(p)
        self.ordered=sorted(self.sizes)
        self.got=range(self.base[".got"],self.base[".got"]+len(self.parts[".got"]),8)
        for off in range(16,len(self.parts[".plt"]),16):
            stub=self.base[".plt"]+off
            raw=self.at(stub,6,".plt")
            if raw[:2]==b"\xff\x25":
                self.plt[self.imports[at_target(raw,stub,2)]]=stub

    def bindings(self,pc,m):
        check(len(m["body"])==2*self.sizes[pc],"peer length")
        b=bytearray(self.at(pc,self.sizes[pc]))
        out={}
        for f in m["fields"]:
            k,o,d=f["kind"],f["offset"],f["addend"]
            check(k in (2,4,9),"unknown RELA")
            out[o]=pc+o+word(b,o)-d
            b[o:o+4]=bytes(4)
        check(b.hex()==m["body"],"peer compiler disagreement")
        return out

    def descriptor(self,a):
        raw=self.at(a,40,".data.rel.ro")
        drop,size,align,x,y=struct.unpack("<5Q",raw)
        check(not (a%8 or x or y or drop) and (not self.dyn.get(a) or self.dyn[a] in self.sizes)
              and a+8 not in self.dyn and a+16 not in self.dyn and align and not align&(align-1),
              "trait layout")
        return (size,align,self.dyn[a+24],self.dyn[a+32],self.dyn.get(a,0))

    def got_for(self,pc):
        return one(k for k,v in self.dyn.items() if v==pc and k in self.got)
