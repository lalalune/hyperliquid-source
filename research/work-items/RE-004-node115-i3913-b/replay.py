"""Interpret only the reached integer, branch and payload-copy operations."""
from pathlib import Path
import hashlib
import struct
import subprocess
import tempfile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_REG, CS_OP_MEM

packet = Path(__file__).resolve().parent
elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
assert elf[0x44f07a:0x44f07a+30]==b"\x0einvalid type: \xc0\x0b, expected \xc0\0"
assert elf[0x44a7ff:0x44a7ff+31]==b"\x0finvalid length \xc0\x0b, expected \xc0\0"
tracker, schedule = 0x3393070, 0x337dc30
format_error = 0x3046740
ends = {tracker:0x3396772, schedule:0x33816d9, 0x2f932a0:0x2f93f36,
        0x2f8e920:0x2f8f01c, 0x36a54a0:0x36a5536, 0x36a4ac0:0x36a4b43,
        0x2f7fe90:0x2f7feed, format_error:0x30467da}
# Verify pcrel sdata4 FDE fields against the pinned ELF itself.
rows = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]
for row in rows:
    start,end,_,section,fde,*_ = row.split()
    a = int(start,16)
    if a in ends:
        field = int(fde,16)+8
        disp,n = struct.unpack_from("<iI",elf,field)
        assert section == ".text" and field+disp == a and a+n == ends[a] == int(end,16)
        print("FDE", start,end,fde)
        ends[a] = -ends[a]
assert all(b<0 for b in ends.values())
md = Cs(CS_ARCH_X86,CS_MODE_64)
md.detail = True
code = {}
for a,b in ends.items():
    for ins in md.disasm(elf[a-4096:-b-4096],a):
        code[ins.address] = ins
    assert ins.address+ins.size == -b
rel = {a:v for a,k,v in struct.iter_unpack("<QQq",elf[0x6be8:0x16a8b0]) if k==8}
def expected(table):
    a = rel[table+24]
    seq = list(md.disasm(elf[a-4096:a-4096+25],a))
    assert seq[2].op_str=="rax, qword ptr [rax + 0x18]" and seq[3].mnemonic=="lea"
    ptr = seq[3].address+seq[3].size+seq[3].operands[1].mem.disp
    return elf[ptr:ptr+seq[4].operands[1].imm].decode()

aliases = {}
for group in ("rax eax ax al","rbx ebx bx bl","rcx ecx cx cl","rdx edx dx dl",
              "rsi esi si sil","rdi edi di dil","rbp ebp bp bpl","rsp esp sp spl",
              *(f"r{i} r{i}d r{i}w r{i}b" for i in range(8,16))):
    for name in group.split():
        aliases[name] = group.split()[0]
src, state, out = 0x20000000,0x30000000,0x40000000
seen = set()
edges = set()
def trace(data):
    mem = {}
    regs = dict.fromkeys(aliases.values(),0)
    regs.update(rdi=out,rsi=state,rsp=0x50000008)
    def put(p,v,n=8):
        mem.update(enumerate((v% (1<<(8*n))).to_bytes(n,"little"),p))
    def get(p,n=8):
        if p in rel and n==8: return rel[p]
        if 0x63f2ba0<=p<0x64eea20: return int.from_bytes(elf[p-8192:p-8192+n],"little")
        if 0<=p<0x1418254:
            return int.from_bytes(elf[p:p+n],"little")
        return int.from_bytes(bytes(mem[p+j] for j in range(n)),"little")
    mem.update(enumerate(data,src))
    put(state+16,src)
    put(state+24,len(data))
    put(state+32,1+(64<<16))
    def reg(k):
        name = ins.reg_name(k)
        return regs[aliases.get(name,name)] if k else 0
    def addr(o):
        m=o.mem
        return reg(m.base)+reg(m.index)*m.scale+m.disp
    def read(o):
        if o.type==CS_OP_MEM:
            return get(addr(o),o.size)
        return (reg(o.reg) if o.type==CS_OP_REG else o.imm) % (1<<(8*o.size))
    def write(o,v):
        mask=(1<<(8*o.size))-1
        if o.type==CS_OP_MEM:
            put(addr(o),v,o.size)
        else:
            name=ins.reg_name(o.reg)
            regs[aliases.get(name,name)]=(v&mask) | (reg(o.reg)&~mask if o.size<4 else 0)
    pc=tracker
    put(regs["rsp"],0)
    msg=None
    token=int.from_bytes(bytes(range(32)),"little")
    for _ in range(600):
        if pc==0:
            break
        ins=code[pc]
        seen.add(pc)
        op=ins.mnemonic
        args=ins.operands
        x,y=(args+[None,None])[:2]
        nxt=pc+ins.size
        regs["rip"]=nxt
        if op=="push":
            regs["rsp"]-=8
            put(regs["rsp"],read(x))
        elif op in ("pop","ret"):
            val=get(regs["rsp"])
            regs["rsp"]+=8
            if op=="ret":
                nxt=val
            else:
                write(x,val)
        elif op=="lea":
            write(x,addr(y))
        elif op=="movsxd":
            write(x,struct.unpack("<i",read(y).to_bytes(4,"little"))[0])
        elif op in ("mov","movabs","movzx","movups","movaps","movupd","movapd"):
            write(x,read(y))
        elif op in ("rol","bswap"):
            assert op=="bswap" or (x.size==2 and read(y) in (8,16))
            if op=="bswap" or read(y)==8:
                write(x,int.from_bytes(read(x).to_bytes(x.size,"little"),"big"))
        elif op in ("test","cmp","sub","add","dec","inc","and","xor"):
            a,b=read(x),read(y) if y else 1
            mod=1<<(8*x.size)
            v={"test":a&b,"cmp":a-b,"sub":a-b,"add":a+b,"dec":a-1,
               "inc":a+1,"and":a&b,"xor":a^b}[op]
            zero=v%mod==0
            sign=v%mod>=mod//2
            if y:
                carry=v<0 or v>=mod
            if op not in ("cmp","test"):
                write(x,v)
        elif op.startswith("j"):
            if {"jmp":True,"je":zero,"jne":not zero,"js":sign,
                "ja":not carry and not zero,"jae":not carry,"jb":carry}[op]:
                nxt=read(x)
        elif op=="call":
            target=read(x)
            edges.add((pc,target))
            if target==format_error:
                # Stop at fmt::Arguments. Give its opaque result a distinct byte per lane.
                fmt,argv=regs["rsi"],regs["rdx"]
                value,desc=get(argv),get(argv+16)
                if fmt==0x44f07a:
                    assert get(value,1)==1
                    msg=f"invalid type: integer `{get(value+8)}`, expected "+expected(get(desc+8))
                else:
                    assert fmt==0x44a7ff
                    table=get(desc)
                    ptr=rel[table]
                    msg=f"invalid length {get(value)}, expected "+elf[ptr:ptr+get(table+8)].decode()
                put(regs["rdi"],token,32)
                regs["rax"]=regs["rdi"]
            else:
                assert target in ends
                regs["rsp"]-=8
                put(regs["rsp"],nxt)
                nxt=target
        else:
            raise ValueError(ins)
        pc=nxt
    assert pc==0 and regs["rax"]==out and get(out)==1<<63
    used=get(state+16)-src
    assert get(state+24)==len(data)-used
    if msg is None:
        assert get(out+8,1)==1
        msg="short-body" if get(out+16)==0x2500000003 else "short-header"
    else:
        assert get(out+8,32)==token, "payload"
    return f"{used} {get(state+34,2)} {msg}"

def vectors():
    for prefix in (b"", b"\x91"):
        for width, marker in zip((1,2,4), (196,197,198)):
            tag=prefix+bytes([marker])
            if not prefix:
                for k in range(width):
                    yield tag+bytes(k)
                yield tag+(2).to_bytes(width,"big")+b"x"
            yield tag+bytes(width)+b"tail"
            for b in range(256):
                yield tag+(1).to_bytes(width,"big")+bytes([b])+b"tail"
            if width>1:
                yield tag+(257).to_bytes(width,"big")+bytes(range(256))+b"xy"
    yield bytes.fromhex("9fc403c40100ff")

cases=list(vectors())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    binary=Path(tmp)/"model"
    subprocess.run(["rustc","+1.95.0","--edition=2021","-Adead_code",
                    packet/"model.rs","-o",binary],check=True)
    model=subprocess.check_output([binary],text=True,input="".join(data.hex()+"\n" for data in cases)).splitlines()
assert len(model)==len(cases)
for data,want in zip(cases,model):
    got=trace(data)
    assert got==want,(data,got,want)
    if len(data)<6 or data.hex() in ("c4007461696c","91c4007461696c","91c401ff7461696c","c401ff7461696c","9fc403c40100ff"):
        print(data.hex(),"target",got,"Rust",want)
for pc,target in sorted(edges):
    print(hex(pc),code[pc].bytes.hex(),"->",hex(target))
print(len(cases),"agree;",len(seen),"distinct instructions")

# Mutate only a decoded instruction in the analysis copy, never the file.
def perturb(pc, index, value):
    original=code[pc]
    raw=bytearray(original.bytes)
    raw[index]=value
    replacement,=md.disasm(bytes(raw),pc)
    print("control",hex(pc),original.op_str,"=>",replacement.op_str)
    code[pc]=replacement
    return original

saved=perturb(0x339442f,-1,16)
sample=bytes.fromhex("c50001ff")
observed=trace(sample)
assert observed=="3 64 short-body"
code[saved.address]=saved
assert trace(sample).startswith("4 64 invalid type")
print(sample.hex(),observed,"detected")
saved=perturb(0x3395f13,2,0x43)
try:
    trace(bytes.fromhex("91c401ff"))
except AssertionError as e:
    assert str(e)=="payload"
    print("91c401ff duplicated low 16 bytes detected")
else:
    raise AssertionError("missed corruption")
code[saved.address]=saved
