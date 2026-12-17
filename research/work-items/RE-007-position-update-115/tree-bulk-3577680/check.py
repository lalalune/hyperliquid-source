"""Static operand propagation for the sorted, live run. No ELF execution."""
from pathlib import Path
from struct import pack, pack_into
import random, subprocess, sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'tree-search-3cd2883'))
from trace import decode

code=decode(0x3577691,0x3577d45)
code.update(decode(0x35255e1,0x352584f))
code.update(decode(0x3cd2856,0x3cd286e))
for _,_,args in code.values():
    for i,o in enumerate(args):
        if isinstance(o,tuple) and len(o)==2 and o[0] in ('ax','cx'):
            args[i]=('r'+o[0],o[1])

# Adapted from tree-search-3cd2883/trace.py
def propagate(code, pc, stop, mem, **r):
    r[None]=0
    def ptr(o):
        return (r[o[0]]+r[o[1]]*o[2]+o[3]) % (1<<64)
    def val(o):
        if isinstance(o,int):
            return o
        if len(o)==2:
            return r[o[0]] % (1<<(8*o[1]))
        p=ptr(o)
        assert p+o[-1]<=len(mem)
        return int.from_bytes(mem[p:p+o[-1]],"little")
    for _ in range(10000):
        if pc==stop:
            return r
        pc,m,args=code[pc]
        r["rip"]=pc
        if m=="nop":
            continue
        a=args[0]
        b=args[1] if len(args)>1 else None
        if m in ("jmp","jne","je","jb","jae","jbe"):
            if (m=="jmp" or (m=="jne" and not z) or (m=="je" and z) or (m=="jb" and c)
                or (m=="jae" and not c) or (m=="jbe" and (z or c))):
                pc=a
            continue
        if m=="call":
            if a==0x35255d0:
                assert r["rsi"] in range(1,6)
                propagate(code,a+17,0x352590e,mem,rsp=25000,rdi=r["rdi"],rsi=r["rsi"])
                continue
            target=val(a) if len(a)==2 else ptr(a)
            if target==0x64df480:
                global end
                r["rax"]=end
                assert r["rdi"] in (808,904)
                end+=r["rdi"]
                continue
            if target==0x64df4a0:
                continue
            assert target in (0x64df508,0x64df568)
            dest,src,n=r["rdi"],r["rsi"],r["rdx"]
            assert max(dest,src)+n<=len(mem)
            mem[dest:dest+n]=mem[src:src+n]
            continue
        width=1<<(8*a[-1])
        if m in ("test","cmp"):
            c=m=="cmp" and val(a)<val(b)
            z=val(a)==val(b) if m=="cmp" else val(a)&val(b)==0
            continue
        if m=="mov" and isinstance(b,tuple) and len(b)==5 and b[0]=="rip":
            x=ptr(b)
            assert x in (0x64df508,0x64df568)
        elif m=="lea":
            x=ptr(b)
        elif m in ("mov","movzx","movups","movaps"):
            x=val(b)
        elif m=="and":
            x=val(a)&val(b)
            c,z=False,x==0
        elif m=="xor":
            assert a==b
            x=0
            c,z=False,True
        else:
            u=val(a)
            v=1 if m in ("inc","dec") else val(b)
            if m=="shl":
                x=u<<v
            elif m in ("add","inc"):
                x=u+v
            else:
                assert m in ("sub","dec")
                x=u-v
            if m not in ("inc","dec"):
                c=x<0 or x>=width
            z=x%width==0
        x%=width
        if len(a)==2:
            # Narrow registers in these blocks are only read at their written width.
            r[a[0]]=x
        else:
            p=ptr(a)
            assert p+a[-1]<=len(mem)
            mem[p:p+a[-1]]=x.to_bytes(a[-1],"little")
    raise AssertionError("path exceeded bound")

def bulk(rows,active):
    global end
    end=40+808
    mem=bytearray(32768)
    mem[32:40]=pack('<Q',active)
    mem[10000:10000+len(rows)]=rows
    pack_into('<Q',mem,20024,40)
    pack_into('<I',mem,19008,3)
    pack_into('<4Q',mem,19072,10000,10000,len(rows)//72,10000+len(rows))
    propagate(code,0x3577691,0x3577d45,mem,rdi=20024,rsi=19000,rdx=20040,rsp=22000)
    propagate(code,0x3cd2856,0x3cd286e,mem,rsp=20000,r15=0,rbp=1<<63)
    return mem[:end]

def compare(probe,data,expected):
    out=subprocess.check_output([probe],input=data)
    if out!=expected:
        i=next((i for i,(a,b) in enumerate(zip(out,expected)) if a!=b),min(len(out),len(expected)))
        raise AssertionError((i,out[i:i+8].hex(),expected[i:i+8].hex()))
    print('exact bytes',len(out))

if __name__=='__main__':
    rng=random.Random(3916)
    data,expected=bytearray(),bytearray()
    for n in range(1,65):
        for count in (0,1,1<<63,2**64-1):
            keys=sorted(rng.getrandbits(64) for _ in range(n))
            keys[0]=0
            if n>1: keys[-1]=2**64-1
            rows=b''.join(pack('<QI',k,rng.randrange(2))+rng.randbytes(60) for k in keys)
            data+=pack('<BQ',n,count)+rows
            expected+=bulk(rows,count)
    compare(sys.argv[1],data,expected)
    print('256 sorted runs, all lengths 1..64, four counts')
