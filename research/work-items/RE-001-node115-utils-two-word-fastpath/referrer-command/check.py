"""RE-001. Offline ELF projections for the two command-12 consumers."""
import runpy
from pathlib import Path
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

packet = Path(__file__).resolve().parent
base = runpy.run_path(str(packet.parent / "argv-parser/check.py"))
globals().update({k:base[k] for k in "sha native image rel struct extents md".split()})
if not (__debug__ and sha(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
md.detail = True
print("RE-001 #115", sha(image))
extents({0x2ae41e0:0x2ae6d66, 0x2cde430:0x2ce0dd1, 0x564a680:0x564a6e5,
         0x422e410:0x422e72c, 0x273bb10:0x273bd19, 0x231ef30:0x231f23b,
         0x2daff70:0x2db0089, 0x26a4970:0x26a4e0d, 0x2a9ff60:0x2aa0ce8,
         0x2c86fc0:0x2c86ffe, 0x247cc70:0x247cd3b, 0x24fbeb0:0x24fbfb6})
high = 1 << 63

def decode(a,z,change=0,show=True):
    buf = bytearray(native(a,z-a))
    if a <= change < z:
        buf[change-a] ^= 1
    code = list(md.disasm(bytes(buf),a))
    if not (sum(i.size for i in code)==z-a):
        raise AssertionError()
    if show and not change:
        for i in code:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    return code

def edge(i):
    op = i.operands[-1]
    if op.type == X86_OP_IMM:
        return op.imm
    if not (i.reg_name(op.mem.base) == "rip"):
        raise AssertionError()
    return i.address+i.size+op.mem.disp

def command(init,start,table,case,end,parent,drop,change=0):
    pre = decode(init,start,change,False)
    keep = {"rbp","r14"} if parent=="rbx" else {"r15"}
    writes = [i for i in pre if keep.intersection(i.reg_name(r) for r in i.regs_access()[1])]
    for i in writes:
        if not change:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    if not (all(i.mnemonic not in ("jmp","ret") for i in pre)):
        raise AssertionError()
    if not (writes[0].operands[1].imm % (2**64)==high):
        raise AssertionError()
    if parent=="rbx":
        if not ([i.op_str for i in writes]==["rbp, 0x8000000000000000","r14, [rbp + 1]"]):
            raise AssertionError()
    else:
        if not ([i.op_str for i in writes]==["r15, 0x8000000000000000"]):
            raise AssertionError()
    t = decode(start,start+49,change)
    if not (edge(t[7])==table):
        raise AssertionError()
    if not ([i.op_str for i in t[:6]+t[8:]]==[
        f"rax, [{parent} + 0xc0]","rax, qword ptr [rax]","rcx, rax","rcx, 2","edx, 0xc",
        "rdx, rcx","rdx, dword ptr [rcx + rdx*4]","rdx, rcx","rdx"]):
        raise AssertionError()
    if not ([i.mnemonic for i in t]=="lea mov mov sub mov cmovae lea lea movsxd add jmp".split()):
        raise AssertionError()
    entries = struct.unpack_from("<ii",image,table+40)
    if not ([table+n for n in entries]==[case,0x2ae464d if parent=="rbx" else 0x2cde722]):
        raise AssertionError()
    if not change:
        print(hex(table+40),image[table+40:table+48].hex(),[hex(table+n) for n in entries])
    frame,stack=0x10000,0x20000
    m={frame+200+j*8:key for j,key in enumerate("icap input ilen ocap output olen".split())}
    r={parent:frame,"rsp":stack,**({"r14":high+1} if parent=="rbx" else {"r15":high})}
    calls=[]
    for i in decode(case,end,change):
        def address(o):
            if not (not o.mem.index):
                raise AssertionError()
            return r[i.reg_name(o.mem.base)]+o.mem.disp
        def value(o):
            if o.type==X86_OP_REG:
                return r[i.reg_name(o.reg)]
            if not (o.type==X86_OP_IMM or address(o) in m):
                raise AssertionError()
            return o.imm if o.type==X86_OP_IMM else m[address(o)]
        a,*rest=i.operands
        dst=i.reg_name(a.reg) if a.type==X86_OP_REG else None
        if i.mnemonic=="call":
            target=edge(i)
            if a.type==X86_OP_MEM:
                if not (target==0x64e73d0):
                    raise AssertionError()
                target=rel[target]
            calls.append(target)
            if len(calls)==1:
                if not ((r["rdi"],r["rsi"])==("input","ilen")):
                    raise AssertionError()
            elif len(calls)==2:
                if not ((m[r["rdi"]],r["rsi"],r["rdx"],r["rcx"],r["r8d"])==(high+1,"state","output","olen",0)):
                    raise AssertionError()
                if not (r["rdi"]-stack==(208 if parent=="rbx" else 400)):
                    raise AssertionError()
            else:
                if not (r["rdi"]=="state"):
                    raise AssertionError()
            for k in "rax rdi rsi rdx rcx r8d".split():
                r.pop(k,None)
            if len(calls)==1:
                r["rax"]="state"
        elif i.mnemonic=="inc":
            r[dst]+=1
        elif i.mnemonic=="xor":
            if not (i.op_str=="r8d, r8d"):
                raise AssertionError()
            r[dst]=0
        else:
            if not (i.mnemonic in ("mov","lea")):
                raise AssertionError()
            b,=rest
            v=address(b) if i.mnemonic=="lea" else value(b)
            if dst:
                r[dst]=v
            else:
                m[address(a)]=v
    if not (calls==[0x564a680,0x273bb10,drop] and m[frame+529]==0):
        raise AssertionError()

def sequence(a,z,expected,change=0):
    code=decode(a,z,change)
    if not ("|".join((i.mnemonic+" "+i.op_str).strip() for i in code)==expected):
        raise AssertionError()
    return code

def route(change=0):
    command(0x2ae4233,0x2ae4586,0x60411c,0x2ae5c15,0x2ae5c87,"rbx",0x2a9ff60,change)
    command(0x2cde4d4,0x2cde64b,0x60bfc0,0x2cdfcd9,0x2cdfd4c,"r13",0x2c86fc0,change)
    setup,=decode(0x564a685,0x564a68c,change)
    if not (edge(setup)==0x64767d8):
        raise AssertionError()
    sequence(0x564a68c,0x564a69e,"call 0x422e410|test al, 1|jne 0x564a69e|mov rax, rdx|add rsp, 0x10|pop rbx|ret",change)
    sequence(0x273bb1e,0x273bb29,"mov r14, rcx|mov rbx, rdx|test r8d, r8d|je 0x273bb9d",change)
    sequence(0x273bb9d,0x273bbf7,
        "xor r12d, r12d|movabs rax, 0x8000000000000000|inc rax|cmp qword ptr [rdi], rax|jne 0x273bb45|"
        "mov qword ptr [rsp + 8], rsi|movups xmm0, xmmword ptr [rsi + 0x970]|movups xmmword ptr [rsp + 0x10], xmm0|"
        "lea rax, [rsp + 8]|mov qword ptr [rsp + 0x20], rax|lea r13, [rsp + 0x50]|lea rbp, [rsp + 0x10]|"
        "mov rdi, r13|mov rsi, rbp|call 0x231ef30|mov rdi, rbp|mov rsi, r13|call 0x2daff70|"
        "mov qword ptr [rsp + 8], rbp|test r12, r12|je 0x273bc5b",change)
    loc,=decode(0x273bc5b,0x273bc62,change)
    if not (edge(loc)==0x642cd18 and loc.reg_name(loc.operands[0].reg)=="rcx"):
        raise AssertionError()
    sequence(0x273bc62,0x273bca6,
        "lea rdi, [rsp + 8]|mov rsi, rbx|mov rdx, r14|call 0x26a4970|movabs rbx, 0x8000000000000000|"
        "test rax, rax|je 0x273bc89|mov rcx, qword ptr [rax]|mov rdi, rax|call qword ptr [rcx]|"
        "cmp qword ptr [rsp + 0x10], rbx|jne 0x273bc9c|lea rdi, [rsp + 0x18]|call 0x247cc70|"
        "jmp 0x273bcc5|lea rdi, [rsp + 0x10]|call 0x24fbeb0",change)

route()
for pos in (0x2ae4314,0x2ae45aa,0x2ae5c24,0x2ae5c57,0x2ae5c7b,0x2cdfd19,0x2cdfd40,
            0x2cdfd48,0x564a68d,0x273bb28,0x273bbb1,0x273bbba,0x273bbde,0x273bbe9,
            0x273bbf6,0x273bc5e,0x273bc6e,0x273bc80,0x273bc96,0x273bca2):
    try:
        route(pos)
    except AssertionError:
        print("rejected",hex(pos))
    else:
        raise AssertionError(hex(pos))
print("2 command routes, 20 corruptions rejected")
location=0x642cd18
n,line,col=struct.unpack_from("<QII",image,location-8192+8)
name=image[rel[location]:rel[location]+n]
if not ((name,line,col)==(b"info_server/src/save_l4_snapshots.rs",51,45)):
    raise AssertionError()
print("RELATIVE",hex(location),hex(rel[location]),name,line,col)
