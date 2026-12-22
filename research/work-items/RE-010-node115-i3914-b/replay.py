"""Static transfer of selected instructions over synthetic records. No native ELF execution."""
from pathlib import Path
import hashlib, itertools, subprocess
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_REG

assert __debug__
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
path = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
print("RE-010 #3914 node115", digest)
fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a,b,*_ = line.split()
    fde[int(a,16)] = int(b,16)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
code = {}
slots = {0x64dfff8:0x64efc80,0x64e0000:0x64efcb0,0x64e6478:0x36ca5b0,
         0x64e6ac0:0x37141b0,0x64e0160:0x14cf1d0}
with path.open("rb") as f:
    elf = ELFFile(f)
    section = elf.get_section_by_name(".text")
    for a in [0x54ccef0,0x149e4b0,0x57c8f60,0x5378220,0x5373ab0,0x37141b0,0x14cf1d0]:
        b = fde[a]
        f.seek(section["sh_offset"]+a-section["sh_addr"])
        raw = f.read(b-a)
        ins = list(md.disasm(raw,a))
        assert sum(i.size for i in ins)==len(raw)
        print(hex(a),hex(b),len(ins),"instructions")
        code.update({i.address:i for i in ins})
    rel = elf.get_section_by_name(".rela.dyn")
    sym = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        k = r["r_offset"]
        if k in slots:
            assert r["r_info_type"]==8 and r["r_addend"]==slots.pop(k)
            print(hex(k),"RELATIVE",hex(r["r_addend"]))
        elif k in (0x64df508,0x64dfb50):
            assert sym.get_symbol(r["r_info_sym"]).name == {0x64df508:"memcpy",0x64dfb50:"memcmp"}[k]
            slots[k] = None
assert slots == {0x64df508:None,0x64dfb50:None}
for pc in (0x54cd0fe,0x57c8f77,0x5378533,0x37141c7,0x53784a6,0x53788fe,0x5378a81,
           0x5378abd,0x5378af2,0x5378b1a,0x5373ac1,0x5373ac7,0x5373c7b,
           0x5373c85,0x5373c88,0x5373d7a,0x5373d80,0x14cf4de):
    i=code[pc]
    print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
assert code[0x5373c88].op_str=="0x36c7f70"
assert code[0x5373d80].address+6+code[0x5373d80].disp==0x64e0160

# Predecode operands once. Register writes honor subregister widths.
alias = {}
for root, parts in zip("abcd",["al","bl","cl","dl"]):
    for name in [parts,root+"x","e"+root+"x"]:
        alias[name]="r"+root+"x"
for root in ("si","di","bp","sp"):
    alias[root+"l"]=alias["e"+root]="r"+root
for n in range(8,16):
    for suffix in "bdw":
        alias[f"r{n}{suffix}"]=f"r{n}"

def decode(i):
    def operand(o):
        if o.type==CS_OP_REG:
            x=i.reg_name(o.reg)
            return alias.get(x,x),o.size
        if o.type==CS_OP_IMM:
            return o.imm,o.size
        m=o.mem
        return (i.reg_name(m.base),i.reg_name(m.index),m.scale,m.disp),o.size
    return i.mnemonic,[operand(o) for o in i.operands],i.address+i.size

ops={pc:decode(i) for pc,i in code.items()}
ctx,user,action,node,pair,row=0x10000,0x20000,0x30000,0x40000,0x50000,0x60000
key=bytes(range(1,33))
identity=bytes(range(100,120))
mask=(1<<64)-1

def trace(chain,table,resolved,eligible,counts,state):
    mem=bytearray(0x110000)
    reg=dict(rsp=0x100000,rdi=0x90000,rsi=ctx,rdx=user,rcx=action)
    def put(a,v,n=8):
        mem[a:a+n]=v.to_bytes(n,"little")
    def get(a,n=8):
        return int.from_bytes(mem[a:a+n],"little")
    def addr(x):
        base,index,scale,disp=x
        return (reg.get(base,0)+reg.get(index,0)*scale+disp)&mask
    def read(o):
        x,n=o
        if isinstance(x,str): return reg.get(x,0)&((1<<(8*n))-1)
        if isinstance(x,int): return x
        p=addr(x)
        if p in (0x64dfff8,0x64e0000,0x64dfb50):
            return {0x64dfff8:0x70000,0x64e0000:0x71000,0x64dfb50:0x64dfb50}[p]
        assert p+n<=len(mem),hex(p)
        return get(p,n)
    def write(o,v):
        x,n=o
        bits=(1<<(8*n))-1
        if isinstance(x,str):
            reg[x]=(v&bits)|((reg.get(x,0)&~bits) if n<4 else 0)
        else:
            put(addr(x),v&bits,n)

    desc=0x70000 if chain==3 else 0x71000
    put(ctx+0x170a,chain,1)
    put(ctx+0x4ad0,77)
    put(ctx+0x48b0+24,1<<63)
    mem[user:user+20]=identity
    put(action,21)
    if table:
        put(desc,node)
        put(node+0xe6,1,2)
        # Equal prefix, last byte orders the leaf. Two internal-root fixtures.
        mem[node+8:node+28]=identity
        mem[node+27]+={1:-1,2:0,3:1,4:-1,5:1}[table]
        if table>=4:
            put(desc+8,1)
            put(node+0xe8+8*(table==4),node+512)
            put(node+512+0xe6,1,2)
            mem[node+520:node+540]=identity
    put(row,21 if state==3 else 134)
    events=[]
    pc=0x54ccef0
    saved=[]
    checks=0
    for _ in range(1700):
        if pc==0x54cd209:
            assert get(0x90000,2)==149
            return events+["reject"]
        if pc==0x537a827: return events
        if pc==0x5378b27: return events+["promote"]
        if pc==0x5379d60 and "entry" in events: return events+["skip"]
        m,args,nxt=ops[pc]
        reg["rip"]=nxt
        a,b=(args+[None,None])[:2]
        if m in ("mov","movabs","movzx","movaps","movups","movdqa","movdqu"):
            write(a,read(b))
        elif m=="lea": write(a,addr(b[0]))
        elif m=="push":
            reg["rsp"]-=8
            put(reg["rsp"],read(a))
        elif m=="pop":
            write(a,get(reg["rsp"]))
            reg["rsp"]+=8
        elif m=="ret":
            nxt=saved.pop()
            reg["rsp"]+=8
        elif m in ("cmp","sub","test","xor","add","inc","neg"):
            x,y=read(a),read(b) if b else 1
            width=8*a[1]
            if m=="neg": x,y=0,x
            y%=1<<width
            v={"cmp":x-y,"sub":x-y,"neg":x-y,"test":x&y,"xor":x^y,
               "add":x+y,"inc":x+1}[m]%(1<<width)
            zero,below,sign=v==0,x<y,v>=(1<<(width-1))
            if m not in ("cmp","test"): write(a,v)
        elif m in ("cmove","cmovae"):
            if zero if m=="cmove" else not below: write(a,read(b))
        elif m in ("sets","setg","setne"):
            write(a,int({"sets":sign,"setg":not sign and not zero,"setne":not zero}[m]))
        elif m=="cdqe": reg["rax"]=((reg["rax"]&0xffffffff)^0x80000000)-0x80000000
        elif m.startswith("j"):
            if {"je":zero,"jne":not zero,"jg":not sign and not zero,"jb":below,
                "jae":not below,"ja":not below and not zero,"jmp":True}[m]:
                nxt=read(a)
        elif m=="call":
            target=addr(a[0]) if isinstance(a[0],tuple) else read(a)
            di,si,dx,cx,r8,r9=[reg.get(k,0) for k in ("rdi","rsi","rdx","rcx","r8","r9")]
            if target in (0x149e4b0,0x57c8f60,0x5378220):
                if target==0x5378220:
                    assert (si,r8,r9)==(ctx+0x48b0,ctx+0x4a78,desc)
                    assert get(dx)==21
                    events.append("tracker")
                saved.append(nxt)
                reg["rsp"]-=8
                nxt=target
            elif target==0x64dfb50:
                assert dx==20 and mem[di:di+20]==identity
                if pc==0x53784a6 and events[-1]!="short": events.append("short")
                reg["rax"]=((identity>mem[si:si+20])-(identity<mem[si:si+20]))&mask
            elif target==0x64e6478:
                assert (si,dx,cx)==(ctx+0x4a78,user,77)
                events.append({0x70000:"A",0x71000:"B"}[reg["r15"]])
                put(di,418 if resolved else 0,2)
                if resolved: mem[di+2:di+34]=key
            elif target==0x64df508: mem[di:di+dx]=mem[si:si+dx]
            elif target==0x542ddb0: mem[di:di+240]=mem[si:si+240]
            elif target in (0x5630000,0x53dbda0): pass
            elif target==0x64e6ac0:
                assert di==ctx+0x4a78 and mem[si:si+32]==key
                events.append("long")
                reg["rax"]=eligible
            elif target==0x4e41510:
                p=get(di+72)
                kind=get(p,1)
                expected=[key,identity][kind]
                assert mem[p+1:p+1+len(expected)]==expected
                events.append(["count32","count20"][kind])
                reg["rax"]=counts[kind]
            elif target==0x4dca560:
                assert si==ctx+0x48b0+24
                events.append("entry")
            elif target==0x4da5820: reg["rax"]=row
            elif target==0x4dcc0a0:
                assert si==row+240 and get(dx)==21
            elif target==0x4da6910: reg["rax"]=pair
            elif target==0x5373ab0:
                assert (di,si,dx,cx)==(pair,ctx+0x4a78,ctx+0x48b0+56,desc)
                events.append("after" if checks else "before")
                reg["rax"]=state==(1 if checks else 2)
                checks+=1
            elif target in (0x4dd7410,0x4dd0ad0):
                short=target==0x4dd7410
                assert di==pair+32*short and mem[si:si+len(expected)]==expected
                events.append("insert20" if short else "insert32")
            else: raise ValueError(hex(pc),hex(target))
        elif m not in ("nop","xchg"): raise ValueError(hex(pc),m)
        pc=nxt
    raise ValueError("path budget")

root=Path(__file__).parent
exe="work/i3914-b-model"
subprocess.run(["rustc","+1.95.0","--edition=2021","-O",str(root/"model.rs"),"-o",exe],check=True)
expected=subprocess.check_output([exe],text=True).splitlines()
cases=list(itertools.product([2,3],range(6),range(2),range(2),
    [(0,0),(2199,2199),(2200,2199),(2199,2200),(2200,2200)],range(4)))
actual=[" ".join(trace(*case)) for case in cases]
assert len(actual)==len(expected)
for i,(x,y) in enumerate(zip(actual,expected)):
    assert x==y,(cases[i],x,y)
print("matched",len(actual),"distinct traces",len(set(actual)))
for i in [0,162,203,221,229,230,231,950]:
    print(cases[i],actual[i])

# Change one byte in a private instruction copy and rerun the same fixtures.
for pc,offset,delta in [(0x537853b,1,1),(0x53788fe,2,1),(0x5378af9,1,1),
                        (0x5378a79,4,0x20)]:
    orig=code[pc]
    raw=bytearray(orig.bytes)
    raw[offset]^=delta
    bad,=md.disasm(bytes(raw),pc)
    assert bad.size==orig.size
    ops[pc]=decode(bad)
    changed=abi=0
    for case,want in zip(cases,expected):
        try:
            got=" ".join(trace(*case))
        except AssertionError:
            assert pc==0x5378a79
            abi+=1
        else:
            changed+=got!=want
    ops[pc]=decode(orig)
    assert changed+abi>0
    print("control",hex(pc),orig.bytes.hex(),bad.bytes.hex(),bad.mnemonic,bad.op_str,
          "trace differences",changed,"ABI rejects",abi)
