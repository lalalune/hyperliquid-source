"""Generic exterior view for the 22 helpers plus both disputed caller sites."""
from bisect import bisect_right
from collections import Counter,defaultdict
from hashlib import file_digest
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

P=Path(__file__).resolve().parent
ITEM=Path("research/work-items")
HOME=ITEM/"RE-009-i3910-raygroup43"
PRIOR=ITEM/"RE-002-node115-elf-root-groups"
WAVE=ITEM/"RE-009-i3923-abci-relocations-wave2-115"
RAY=ITEM/"RE-009-i3910-raywave42"
sys.path.insert(0,str(RAY))
from hidden import TARGET,DIGEST,Outside,View,check,one,word,at_target,sha
from population import catalogue
from twin import leaves,equivalent,indirect,pair_inputs

HIDDEN_CALLERS={0x2600ae0:101,0x2600b50:101}


def load(name):
    return json.loads((P/name).read_bytes())


def data(v):
    return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()


def save(name,val,write):
    raw=val if isinstance(val,(bytes,bytearray)) else data(val)
    if write:
        (P/name).write_bytes(raw)
    check((P/name).read_bytes()==raw,name)
    return sha(raw)


class Mask(View):
    def __init__(self,fill):
        self.sub={r["start"]:r["size"] for r in load("queries.json")}
        check(len(self.sub)==22 and sum(self.sub.values())==19010,"groups")
        self.excluded={**self.sub,**HIDDEN_CALLERS}
        self.hidden=sorted((a,(a+n+15)&~15) for a,n in self.excluded.items())
        self.base,self.parts,self.starts,self.dyn={},{},{},{}
        self.imports,self.plt={},{}
        self.sizes,self.by_size={},defaultdict(list)
        with TARGET.open("rb") as f:
            check(file_digest(f,"sha256").hexdigest()==DIGEST,"artifact")
            f.seek(0)
            elf=ELFFile(f)
            for name in (".data.rel.ro",".got",".plt"):
                s=elf.get_section_by_name(name)
                self.base[name],self.parts[name]=s["sh_addr"],s.data()
            for name in (".rela.dyn",".rela.plt"):
                section=elf.get_section_by_name(name)
                syms=elf.get_section(section["sh_link"])
                for addr,r,a in struct.iter_unpack("<QQq",section.data()):
                    if r==8:
                        self.dyn[addr]=a
                    if r&0xffffffff in (6,7):
                        self.imports[addr]=syms.get_symbol(r>>32).name
            s=elf.get_section_by_name(".text")
            base=s["sh_addr"]
            buf=bytearray([fill])*s["sh_size"]
            cur=base
            for a,b in self.hidden+[(base+len(buf),base+len(buf))]:
                check(cur<=a<=b<=base+len(buf),"overlapping omission")
                f.seek(s["sh_offset"]+cur-base)
                span=memoryview(buf)[cur-base:a-base]
                check(f.readinto(span)==len(span),"text read")
                cur=b
            self.base[".text"],self.parts[".text"]=base,buf
            hdr=elf.get_section_by_name(".eh_frame_hdr")
            eh=elf.get_section_by_name(".eh_frame")
            ib=hdr["sh_addr"]
            table=hdr.data()
            check(table[:4]==bytes.fromhex("011b033b") and ib+4+word(table,4)==eh["sh_addr"]
                  and len(table)==12+8*word(table,8),"unwind index")
            removed=set()
            for p,q in struct.iter_unpack("<ii",table[12:]):
                pc=ib+p
                if pc in self.excluded:
                    removed.add(pc)
                else:
                    self.starts[pc]=ib+q
            check(removed==set(self.excluded),"missing index entry")
            lower=tuple(a for a,b in self.hidden)
            for pc,addr in sorted(self.starts.items(),key=lambda kv:kv[1]):
                f.seek(eh["sh_offset"]+addr+8-eh["sh_addr"])
                delta,n=struct.unpack("<ii",f.read(8))
                check(addr+8+delta==pc and n>0,"exterior FDE")
                i=bisect_right(lower,pc)
                check((not i or pc>=self.hidden[i-1][1]) and (i==len(lower) or pc+n<=lower[i]),"overlap")
                self.sizes[pc]=n
                self.by_size[n].append(pc)
        self.ordered=sorted(self.sizes)
        self.got=range(self.base[".got"],self.base[".got"]+len(self.parts[".got"]),8)
        for off in range(16,len(self.parts[".plt"]),16):
            stub=self.base[".plt"]+off
            raw=self.at(stub,6,".plt")
            if raw[:2]==b"\xff\x25":
                self.plt[self.imports[at_target(raw,stub,2)]]=stub
