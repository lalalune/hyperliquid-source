from struct import pack, unpack_from, pack_into
import sys, random
import physical as ph
from trace import decode

code=decode(0x390ecab,0x390f04a)
assert code[0x390ee90][0]+code[0x390ee90][2][1][3]==0x64df4a0
assert code[0x390ed86][0]+code[0x390ed86][2][1][3]==0x64df4a0
assert code[0x390edcc][0]+code[0x390edcc][2][0][3]==0x64df4a0
for pc in (0x390ee90,0x390ed86):
    code[pc][2][1]=0x64df4a0
# Successful forward next, synthetic stack after prologue. Intercept frees.
def propagate(events,code, pc, stop, mem, **r):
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
    for _ in range(1000):
        if pc==stop:
            return r
        pc,m,args=code[pc]
        r["rip"]=pc
        if "nop" in m:
            continue
        a=args[0]
        b=args[1] if len(args)>1 else None
        if m in ("jmp","jne","je","jb","jae","jbe"):
            if (m=="jmp" or (m=="jne" and not z) or (m=="je" and z) or (m=="jb" and c)
                or (m=="jae" and not c) or (m=="jbe" and (z or c))):
                pc=a
            continue
        if m=="call":
            assert (val(a) if len(a)==2 else ptr(a))==0x64df4a0 and r["rdx"]==0
            events.append((0,r["rdi"],r["rsi"],0))
            continue
        width=1<<(8*a[-1])
        if m in ("test","cmp"):
            c=m=="cmp" and val(a)<val(b)
            z=val(a)==val(b) if m=="cmp" else val(a)&val(b)==0
            continue
        if m=="cmove" and not z: continue
        if m=="lea":
            x=ptr(b)
        elif m in ("mov","cmove","movzx","movups"):
            x=val(b)
        elif m=="seta":
            x=int(not c and not z)
        elif m in ("xor","xorps"):
            assert a==b
            x=0
            c,z=False,True
        else:
            u=val(a)
            v=1 if m in ("inc","dec") else val(b)
            if m=="and": x=u&v
            elif m=="shl":
                x=u<<v
            elif m in ("add","inc"):
                x=u+v
            else:
                assert m in ("dec","sub","sbb")
                x=u-v-int(m=="sbb" and c)
            if m!="inc":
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

def drain(image):
    root,height,n=unpack_from('<3Q',image,8)
    it=len(image)
    mem=image+bytearray(256)
    pack_into('<9Q',mem,it,int(bool(root)),0,root,height,int(bool(root)),0,root,height,n)
    events=[]
    for _ in range(n+1):
        propagate(events,code,0x390ecab,0x390ef5d,mem,rdi=it+96,rsi=it,rsp=it+160)
        node,h,j=unpack_from('<3Q',mem,it+96)
        if not node:
            assert _==n
            break
        key,=unpack_from('<Q',mem,node+0x2c8+8*j)
        events.append((node,h,j,key))
    return events

if __name__=='__main__':
    rng=random.Random(3916)
    data,expected=bytearray(),bytearray()
    rows=pivots=frees=0
    for n in [0,*range(1,65),80,128,256,512,900]:
        image=bytearray(pack('<5Q',1<<63,0,0,0,0))
        if n:
            image=ph.bulk.bulk(b''.join(ph.entry(2*k,-k) for k in range(min(n,64))),0)
        for k in rng.sample(range(64,n),max(0,n-64)):
            image=ph.insert(image,2*k,ph.entry(k,k)[8:])
        data+=pack('<Q',len(image))+image
        for node,h,j,key in drain(image):
            expected+=pack('<4Q',node,h,j,key)
            if node:
                rows+=1
                pivots+=int(h>0)
                expected+=image[node+64*j:node+64*j+64]
            else:
                frees+=1
    ph.bulk.compare(sys.argv[1],data,expected)
    print(dict(images=70,rows=rows,pivots=pivots,releases=frees))
