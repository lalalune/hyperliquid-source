"""Compare physical outputs across the ring-to-tree transition, offline."""
import random
import sys
from pathlib import Path
from struct import pack, pack_into, unpack_from
from importlib.util import module_from_spec, spec_from_file_location

import cascade as c
base=Path(__file__).resolve().parent.parent
spec=spec_from_file_location('bulk',base/'tree-bulk-3577680/check.py')
bulk=module_from_spec(spec)
spec.loader.exec_module(bulk)

def insert(image,key,row):
    c.end=len(image)
    mem=image+bytearray(139264-len(image))
    mem[135872:135936]=row
    step=c.dispatch
    code=c.root.code
    step(code,0x3cd286e,0x3cd2943,mem,r15=0,r14=key,rbx=135176,rcx=0)
    tag,header,actual,leaf=unpack_from('<4Q',mem,135176)
    assert (tag,header,actual)==(0,8,key) and leaf
    step(code,0x34f7161,0x34f7c46,mem,rsi=135200,rdx=key,rcx=135872,
         rsp=136576,rdi=135280,r8=135184)
    step(code,0x3708ecd,0x3708f83,mem,rsi=135184,r14=135184,r15=135872,rbx=135672,rsp=135272)
    return mem[:c.end]

# Caller flow adapted from residual-promotion-3cd2731/check.py.
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM

mask = (1 << 64) - 1
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
code = {}
with open("artifacts/node/115/hl-node", "rb") as f:
    for start, end in [(0x42062fa,0x42064f5),(0x3cd2723,0x3cd2737)]:
        f.seek(start-4096)
        for i in cs.disasm(f.read(end-start),start):
            def decode(o):
                if o.type == CS_OP_IMM:
                    return o.imm
                if o.type == CS_OP_REG:
                    name = i.reg_name(o.reg)
                    return "r"+name[1:] if name.startswith("e") else name
                a = o.mem
                return (i.reg_name(a.base), i.reg_name(a.index), a.scale, a.disp, o.size)
            code[i.address] = i.address+i.size,i.mnemonic,[decode(o) for o in i.operands]
assert code[0x42064cc][2]==[0x3cd9410]
assert code[0x3cd2726][1:] == ("je",[0x3cd27c3])
assert code[0x3cd2731][1:] == ("jbe",[0x3cd27c3])
op,limit=code[0x3cd272c][2]
assert op==("r15",None,1,24,8)

def trace(rows,source,h,count):
    length=len(source)
    mem=bytearray(8192)
    for j,entry in enumerate(source):
        addr=1024+72*((h+j)%length)
        mem[addr:addr+72]=entry
    pack_into('<Q',mem,544,count)
    r={None:0,"rsp":0,"rbx":512,"rdi":length,"rcx":1024,"rdx":h,"rsi":length,"r8":0}
    def pointer(a):
        return r[a[0]]+r[a[1]]*a[2]+a[3]
    def value(a):
        if isinstance(a,int):
            return a & mask
        if isinstance(a,str):
            return r[a]
        p=pointer(a)
        return int.from_bytes(mem[p:p+a[4]],"little")
    pc=0x42062fa
    image=None
    for _ in range(6000):
        if pc in (0x42064fc,0x42064f5):
            assert image is not None
            image[32:40]=mem[544:552]
            return image
        pc,m,args=code[pc]
        a=args[0]
        if m=="call":
            assert a==0x3cd9410 and r["rsi"]==512
            k,p=r["rdx"],r["rcx"]
            row=bytes(mem[p:p+64])
            if image is None and len(rows)>limit:
                run=b''.join(pack('<Q',i)+rows[i] for i in sorted(rows))
                image=bulk.bulk(run,unpack_from('<Q',mem,544)[0])
            if image is None:
                assert k not in rows
                rows[k]=row
            else:
                image=insert(image,k,row)
            continue
        if m in ("je","jne","jmp"):
            if m=="jmp" or (m=="je")==zf:
                pc=a
            continue
        b=args[1] if len(args)>1 else None
        if m in ("cmp","test"):
            cf=value(a)<value(b)
            zf=value(a)==value(b) if m=="cmp" else (value(a)&value(b))==0
            continue
        if m=="lea":
            v=pointer(b)
        elif m in ("mov","movups","movaps","cmove","cmovb"):
            if (m=="cmove" and not zf) or (m=="cmovb" and not cf):
                continue
            v=value(b)
        else:
            assert m in ("add","dec","inc","neg")
            v=value(a)
            v=(-v if m=="neg" else v+(value(b) if m=="add" else 1 if m=="inc" else -1))&mask
            zf=v==0
        if isinstance(a,str):
            r[a]=v
        else:
            p=pointer(a)
            mem[p:p+a[4]]=v.to_bytes(a[4],"little")
    raise AssertionError("loop bound")

rng=random.Random(3916)
def entry(key,size):
    return pack('<QI',key,rng.randrange(2))+rng.randbytes(12)+pack('<q',size)+rng.randbytes(40)

data,expected=bytearray(),bytearray()
cases=updates=0
for n in (1,33,60,63,64):
    for length in sorted({65-n,64,max(65-n,32)}):
        for count in (0,mask-1,mask,17):
            for pattern in range(4):
                h=rng.randrange(length)
                dst=[entry(200+2*i,1) for i in range(n)]
                keys=[range(length),range(201,201+2*length,2),
                      range(mask-length+1,mask+1),sorted(rng.sample(range(1,400,2),length))][pattern]
                source=[entry(k,[0,-1,1,-(1<<63)][(i+pattern)%4]) for i,k in enumerate(keys)]
                data+=pack('<QBB',count,n,rng.randrange(n))+b''.join(dst)
                data+=bytes([length,h])+b''.join(source)
                rows={unpack_from('<Q',x)[0]:x[8:] for x in dst}
                expected+=trace(rows,source,h,count)
                cases+=1
                updates+=n+length-64
bulk.compare(sys.argv[1],data,expected)
print('cases',cases,'promoted updates',updates,'leaf splits',len(c.slots),'internal splits',len(c.internal))
