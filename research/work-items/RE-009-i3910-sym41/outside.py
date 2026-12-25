"""Caller redaction adapted from RE-009-i3910-mixed41 (MIT)."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import cache
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from,pack,iter_unpack

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = Path('artifacts/node/115/hl-node')
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY,HEX = 0x3151e90,0x3244cc0
FAMILY={BINARY:'bytes',HEX:'hex'}
FIELDS={BINARY:(454,1655),HEX:(452,1762)}
WI=Path("research/work-items")
PREVIOUS={
    BINARY:(WI/'RE-009-i3910-wave639/placed.bin',322,2066,
            "1ced6590440d5ac90acb7b9d626517d58d1efa3a9dab808f8ab54ed0547410b0"),
    HEX:(WI/'RE-009-i3910-vendor41/placed.bin',2171,2236,
        "9fc691118051aa44de7fdb141db59a61c26e378a0e6f778e4eeecb408c1900e1")}


def check(value,msg):
    if not value:
        raise ValueError(msg)


def sha(data):
    return sha256(data).hexdigest()


def canon(v):
    return (json.dumps(v,sort_keys=True,indent=1)+'\n').encode()


def one(rows,tag):
    options = sorted(set(rows))
    check(len(options)==1,tag+' count='+str(len(options)))
    return options[0]


def inputs():
    out={}
    for q,(file,off,n,h) in PREVIOUS.items():
        b=file.read_bytes()[off:off+n]
        check(len(b)==n and sha(b)==h,"previous partial link")
        for k in FIELDS[q]:
            check(b[k-1:k+4]==bytes([232,0,0,0,0]),"open PLT32 word")
        out[q]=dict(raw=b)
    return out


def i32(block,offset=0):
    return unpack_from('<i',block,offset)[0]


def operands(dis,buf,address):
    result = {}
    for i in dis.disasm(buf,address):
        for p in i.operands:
            if p.type==cs.CS_OP_MEM and p.mem.base==cs.x86.X86_REG_RIP:
                dest = i.address+i.size+p.mem.disp
                k = i.address-address+i.disp_offset
            elif p.type==cs.CS_OP_IMM and (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)):
                dest = p.imm
                k = i.address-address+i.imm_offset
                if address<=dest<address+len(buf):
                    continue
            else:
                continue
            result[k]=dest
    return result


class Outside:
    def __init__(self,fill,objects):
        check(sha(TARGET.read_bytes())==NODE,'node #115')
        self.c=objects
        self.md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        self.md.detail=True
        self.base,self.parts,self.dyn,self.imports = {},{},{},{}
        with TARGET.open('rb') as f:
            image=ELFFile(f)
            for key in ('.text','.rodata','.data.rel.ro','.got','.plt','.eh_frame_hdr','.eh_frame','.gcc_except_table'):
                s=image.get_section_by_name(key)
                self.base[key],self.parts[key]=s['sh_addr'],bytearray(s.data())
            for name in ('.rela.dyn','.rela.plt'):
                rs=image.get_section_by_name(name)
                syms=image.get_section(rs['sh_link'])
                for p,info,v in iter_unpack('<QQq',rs.data()):
                    if info==8:
                        self.dyn[p]=v
                    elif info&0xffffffff in (6,7):
                        self.imports[p]=syms.get_symbol(info>>32).name
        self.hidden=[]
        def hide(section,start,end):
            at=start-self.base[section]
            data=self.parts[section]
            check(0<=at and at<at+end-start<=len(data),'redaction interval')
            data[at:at+(end-start)]=bytes([fill])*(end-start)
            self.hidden.append((start,end))
        for p,r in objects.items():
            hide('.text',p,p+((len(r['raw'])+15)&~15))
        hdr=self.parts['.eh_frame_hdr']
        base=self.base['.eh_frame_hdr']
        check(hdr[:4]==bytes.fromhex('011b033b') and len(hdr)==12+8*i32(hdr,8),'FDE header')
        self.rows,self.starts,self.sizes,self.frames={},{},{},{}
        self.by_size=defaultdict(list)
        expected=None
        for k in range(12,len(hdr),8):
            if expected in objects:
                self.rows[expected]=base+k
                hide('.eh_frame_hdr',base+k,base+k+8)
                expected+=((len(objects[expected]['raw'])+15)&~15)
                continue
            pc=base+i32(hdr,k)
            fde=base+i32(hdr,k+4)
            check(pc not in objects,'unredacted PC '+hex(pc))
            s,cie,initial,n=unpack_from('<IIiI',self.parts['.eh_frame'],fde-self.base['.eh_frame'])
            check(initial+fde+8==pc,'outside FDE')
            self.starts[pc]=fde
            self.sizes[pc]=n
            self.by_size[n].append(pc)
            self.frames[fde]=(pc,s+4)
            expected=(pc+n+15)&~15
        check(set(self.rows)==set(objects),'missing external starts')
        self.ordered=sorted(self.starts)
        self.gaps=[]
        frames=sorted(self.frames)
        for a,b in zip(frames,frames[1:]):
            left,size=self.frames[a]
            if a+size<b:
                self.gaps.append((left,self.frames[b][0],a+size,b))
        for start,end,lo,hi in self.gaps:
            if any(start<p<end for p in objects):
                hide('.eh_frame',lo,hi)

    def lsda(self,p):
        start=self.starts[p]+17
        check(self.get(".eh_frame",start-1,1)==bytes([4]),"outside LSDA field")
        return start+i32(self.get(".eh_frame",start,4))

    def get(self,key,p,n):
        pos=p-self.base[key]
        check(0<=pos<=len(self.parts[key])-n,'section bounds '+key+' '+hex(p))
        check(all(p+n<=a or p>=b for a,b in self.hidden),'redacted read '+hex(p))
        return bytes(self.parts[key][pos:pos+n])

    def body(self,p):
        return self.get('.text',p,self.sizes[p])

    def near(self,p,count=1):
        j=bisect_left(self.ordered,p)
        return self.ordered[j-count:j]+self.ordered[j:j+count]

    @cache
    def refs(self,p):
        return operands(self.md,self.body(p),p)

    @cache
    def match(self,raw,fields):
        out=[]
        for q in self.by_size[len(raw)]:
            candidate=bytearray(self.body(q))
            for k in fields:
                candidate[k:k+4]=bytes(4)
            if raw==candidate:
                out.append(q)
        return out

