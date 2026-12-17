"""Extend the first-root replay over the cascading splits of 0x34f7150."""
from pathlib import Path
from struct import unpack_from
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"tree-root-3708ee4"))
import check as root

root.code.update(root.decode(0x34f727c,0x34f758f))
root.code.update(root.decode(0x34f7b17,0x34f7c46))
# Resolve the memcpy GOT load to the slot itself for call interception.
assert root.code[0x34f738f][0]+root.code[0x34f738f][2][1][3]==0x64df508
root.code.update(root.decode(0x34f758f,0x34f7b17))
root.code.update(root.decode(0x34f7c5b,0x34f7e86))
aliases={"di":"rdi","cl":"rcx","dx":"rdx","al":"rax","bp":"rbp","cx":"rcx"}
for _,_,args in root.code.values():
    for j,a in enumerate(args):
        if isinstance(a,tuple) and len(a)==2 and a[0] in aliases:
            args[j]=(aliases[a[0]],a[1])

ordinary=root.propagate
slots=[]
def dispatch(code,pc,stop,mem,**regs):
    if pc==0x34f7161:
        leaf,_,slot=unpack_from("<3Q",mem,regs["rsi"])
        if unpack_from("<H",mem,leaf+0x322)[0]==11:
            slots.append(slot)
            regs["rax"]=0
            return split(code,pc,stop,mem,**regs)
    return ordinary(code,pc,stop,mem,**regs)


# Derived from the sibling tree-search trace.py. Only reached instructions
# are supported. Allocations are deterministic successful calls.
def split(code, pc, stop, mem, **r):
    global end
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
    for _ in range(5000):
        if pc==stop:
            return r
        if pc==0x34f7630:
            internal.append((unpack_from("<Q",mem,16)[0],r["rbx"],r["r15"]))
        if pc==0x34f75dd:
            edges.add((r["rbp"],r["r15"]))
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
            target=val(a) if len(a)==2 else ptr(a)
            if target==0x64df480:
                addr=end
                assert r["rdi"] in (808,904)
                end+=r["rdi"]
                assert end<=131072
                r["rax"]=addr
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
        if pc in (0x34f7396,0x34f7705):
            assert ptr(b)==0x64df508
            x=0x64df508
        elif pc in (0x34f7cab,0x34f7887):
            assert ptr(b)==0x64df568
            x=ptr(b)
        elif m=="sete":
            x=int(z)
        elif m=="and":
            x=val(a)&val(b)
            c,z=False,x==0
        elif m=="adc":
            x=val(a)+val(b)+int(c)
            c,z=x>=width,x%width==0
        elif m=="not":
            x=~val(a)
        elif m=="cmove":
            x=val(b) if z else val(a)
        elif m=="lea":
            x=ptr(b)
        elif m in ("mov","movzx","movups","movaps"):
            x=val(b)
        elif m=="seta":
            x=int(not c and not z)
        elif m=="xor":
            assert a==b
            x=0
            c,z=False,True
        else:
            u=val(a)
            v=1 if m=="inc" else val(b)
            if m=="shl":
                x=u<<v
            elif m in ("add","inc"):
                x=u+v
            else:
                assert m in ("sub","sbb")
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

def series(keys, total):
    global steps,end
    header = root.pack("<4Q", 1, 0, 0xfeed, total)
    inputs.extend(header + root.pack("<H",len(keys)))
    image = bytearray(header)
    for index, key in enumerate(keys):
        steps += 1
        row = root.pack("<I", index % 2) + bytes((index*13+i)%256 for i in range(60))
        inputs.extend(root.pack("<Q",key)+row)
        end=len(image)
        mem = image + bytearray(139264-len(image))
        mem[135872:135936] = row
        dispatch(root.code,0x3cd286e,0x3cd2943,mem,r15=0,r14=key,rbx=135176,rcx=0)
        tag, base, field, leaf = unpack_from("<4Q",mem,135176)
        if tag:
            dispatch(root.code,0x3cd9435,0x3cd957f,mem,rsp=135168,r14=135872,rbx=135972)
        else:
            assert (base,field)==(8,key)
            args = dict(rsi=135184,r14=135184,r15=135872,rbx=135672,rsp=135272)
            if not leaf:
                reg = dispatch(root.code,0x3708e94,0x3708eec,mem,**args)
                assert reg["rdi"]==0x328 and len(image)==32
                reg["rax"]=len(image)
                del reg[None]
                image.extend(bytes(reg["rdi"]))
                dispatch(root.code,0x3708ef2,0x3708f83,mem,**reg)
            else:
                dispatch(root.code,0x34f7161,0x34f7c46,mem,rsi=135200,rdx=key,rcx=135872,
                          rsp=136576,rdi=135280,r8=135184)
                dispatch(root.code,0x3708ecd,0x3708f83,mem,**args)
            dispatch(root.code,0x3cd9579,0x3cd957f,mem,rbx=135972)
        if end>len(image):
            image.extend(bytes(end-len(image)))
        image[:] = mem[:len(image)]
        expected.extend(image+mem[135972:136036])

inputs=bytearray()
expected=bytearray()
steps=0
edges=set()
internal=[]
compared=0
def compare():
    global compared
    out=subprocess.check_output([sys.argv[1]],input=inputs)
    assert len(out)==len(expected), (len(out),len(expected))
    if out!=expected:
        i=next(i for i,(a,b) in enumerate(zip(out,expected)) if a!=b)
        raise AssertionError((compared+i,out[i],expected[i]))
    compared+=len(out)
    inputs.clear()
    expected.clear()

for j in range(12):
    keys=[100*i for i in range(82)]
    extra=[700*j+i for i in range(1,7+(j==11))]
    series(keys+extra+keys[::-1]+extra,0)
assert {j for n,j in edges if n==11}==set(range(12))
assert len(internal)==12
print("full parent (height, pivot, local insertion)",internal)
for stride in [1,649,173]:
    keys=[(i*stride)%650 for i in range(650)]
    series(keys+[0,48,342,649],0)
    print("stride",stride,"height",unpack_from("<Q",expected,len(expected)-end-64+16)[0],"bytes",end)
    compare()
assert max(h for h,_,_ in internal)>=2
print("steps",steps,"leaf splits",len(slots),"internal splits",len(internal),"bytes",compared)
