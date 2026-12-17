"""Static residual data flow. Model successful keyed insert at the call boundary."""
import sys
from struct import pack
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

def row(k,s):
    return bytes((k+j)%256 for j in range(16))+pack("<qQQQQ",s,mask,k,1<<63,k^33)+bytes([k%256])*8

def trace(n,length,h,count):
    rows={2*j+2:row(2*j+2,1) for j in range(n)}
    mem=bytearray(4096)
    for j,(k,s) in enumerate(zip([0,3,7,101,mask-2,mask],[0,-1,-(1<<63),1,0,42])):
        base=1024+72*((h+j)%6)
        mem[base:base+72]=pack("<Q",k)+row(k,s)
    mem[544:552]=pack("<Q",count)
    r={None:0,"rsp":0,"rbx":512,"rdi":6,"rcx":1024,"rdx":h,"rsi":length,"r8":0}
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
    tree=False
    for _ in range(500):
        if pc in (0x42064fc,0x42064f5):
            return int.from_bytes(mem[544:552],"little"),int(tree),b"".join(pack("<Q",k)+rows[k] for k in sorted(rows))
        pc,m,args=code[pc]
        a=args[0]
        if m=="call":
            assert a==0x3cd9410 and r["rsi"]==512
            k,p=r["rdx"],r["rcx"]
            assert k not in rows
            tree |= len(rows)>limit
            rows[k]=bytes(mem[p:p+64])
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

total=trees=live=0
for line in sys.stdin:
    n,l,h,c,out,t,data=line.rstrip("\n").split(" ")
    case=tuple(map(int,(n,l,h,c)))
    expected=trace(*case)
    assert expected[:2]==(int(out),int(t)),(case,expected[:2],out,t)
    assert expected[2]==bytes.fromhex(data),(case,"payload mismatch")
    total+=1
    trees+=int(t)
    live+=len(expected[2])
assert total==1008
print(dict(total=total,trees=trees,live_bytes=live))
