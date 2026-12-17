"""Offline data flow for the selected basic blocks, with synthetic memory."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM

def decode(start, end):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    code = {}
    with open("artifacts/node/115/hl-node","rb") as f:
        f.seek(start-4096)
        for i in cs.disasm(f.read(end-start),start):
            def operand(o):
                if o.type == CS_OP_IMM:
                    return o.imm
                if o.type == CS_OP_REG:
                    name = i.reg_name(o.reg)
                    if name.startswith("e"):
                        name = "r"+name[1:]
                    if name.startswith("r") and name[-1] in "bdw" and name[-2].isdigit():
                        name = name[:-1]
                    return (name,o.size)
                a = o.mem
                return (i.reg_name(a.base),i.reg_name(a.index),a.scale,a.disp,o.size)
            code[i.address]=(i.address+i.size,i.mnemonic,[operand(o) for o in i.operands])
    return code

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
    for _ in range(1000):
        if pc==stop:
            return r
        pc,m,args=code[pc]
        r["rip"]=pc
        if m=="nop":
            continue
        a=args[0]
        b=args[1] if len(args)>1 else None
        if m in ("jmp","je","jb","jae","jbe"):
            if (m=="jmp" or (m=="je" and z) or (m=="jb" and c)
                or (m=="jae" and not c) or (m=="jbe" and (z or c))):
                pc=a
            continue
        if m=="call":
            assert ptr(a)==0x64df568
            dest,src,n=r["rdi"],r["rsi"],r["rdx"]
            assert max(dest,src)+n<=len(mem)
            mem[dest:dest+n]=mem[src:src+n]
            continue
        width=1<<(8*a[-1])
        if m in ("test","cmp"):
            c=m=="cmp" and val(a)<val(b)
            z=val(a)==val(b) if m=="cmp" else val(a)&val(b)==0
            continue
        if m=="lea":
            x=ptr(b)
        elif m in ("mov","movzx","movups"):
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
