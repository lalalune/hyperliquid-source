"""Exterior of all 17 old FDE-twin registrations, selected by known start and Rust size."""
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
HOME = Path('research/work-items/RE-009-i3910-fde41')
TARGET = Path('artifacts/node/115/hl-node')
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INPUT = 'd6d1c316a67c965af8b61f4274dfba74c9e2259568d708a5cb3ab27e50e6ba65'
FOUR,LIST,FMT,DEBUG,SHELL,DROP,TRY,ERROR,FMT2 = (
    0x15382f0,0x23203c0,0x2cd4190,0x37be350,0x14cba80,0x22ff1a0,0x4ece050,0x4ece080,0x43034f0)
SMALL = (0x41d5360,0x4775fa0,0x4775fe0,0x543c610,0x44e7ee0,0x44e86d0,0x581f810,0x581fe80)
ROOTS = (FOUR,LIST,FMT,DEBUG,SHELL,DROP,TRY,ERROR,FMT2,*SMALL)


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
    buf = (HERE/'compiler.json').read_bytes()
    check(sha(buf)==INPUT,'input digest')
    parts = {int(k,16):x for k,x in json.loads(buf).items()}
    check(set(parts)==set(ROOTS),'group mismatch')
    for r in parts.values():
        code = r['raw'] = bytes.fromhex(r['unlinked'])
        check(sha(code)==r['source']['body_sha256'],'source digest')
        for k,h,v in r['fields']:
            check(h in (2,4,9) and v==-4 and code[k:k+4]==bytes(4),'unlinked operand')
    return parts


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

        # The compiler model gives a 25-byte exception table and 4-byte alignment.
        # Anchor the hidden extent to the next intact frame, not to a subject FDE.
        prior,after,_,_=one((g for g in self.gaps if g[0]<DROP<g[1]),"drop gap")
        self.limits=(self.lsda(prior),self.lsda(after))
        hide(".gcc_except_table",self.limits[1]-28,self.limits[1])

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

    def peers(self,p):
        obj=self.c[p]
        return self.match(obj['raw'],tuple(k for k,h,v in obj['fields']))

    def incoming(self,targets):
        obj=set(targets)
        results=defaultdict(list)
        base=self.base['.text']
        text=self.parts['.text']
        for m in re.finditer(rb'(?=[\xe8\xe9]|[\x8b\x8d\x6f\x74\xef\xdb\xeb\xff\x28\x10][\x05\x0d\x15\x1d\x25\x2d\x35\x3d])',text):
            i=m.start()
            pos=i+(1 if text[i] in (0xe8,0xe9) else 2)
            if pos+4>len(text):
                continue
            dest=base+pos+4+i32(text,pos)
            if dest not in obj:
                continue
            j=bisect_right(self.ordered,base+pos)-1
            if j<0:
                continue
            p=self.ordered[j]
            k=base+pos-p
            if k+4<=self.sizes[p] and self.refs(p).get(k)==dest:
                results[dest].append((p,k))
        return results
