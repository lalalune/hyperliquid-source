"""Static, bounded interpretation of the epoch cleanup path. No ELF execution."""
from pathlib import Path
from hashlib import sha256
import subprocess as sp
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG
from elftools.elf.elffile import ELFFile

P = Path(__file__).parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DROP, STEP, FREE = 0x393a980, 0x390bd10, 0x635de30
TAG, SP, ROOT = 1 << 63, 0x80000, 0x20000
if not __debug__:
    raise RuntimeError("assertions required")
assert sha256(NODE.read_bytes()).hexdigest() == SHA
print(SHA)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
with NODE.open("rb") as f:
    elf = ELFFile(f)
    section = elf.get_section_by_name(".text")
    from elftools.dwarf.callframe import CallFrameInfo
    eh = elf.get_dwarf_info().eh_frame_sec
    reader = CallFrameInfo(eh.stream, eh.size, eh.address,
                           elf.get_dwarf_info().structs, for_eh_frame=True)
    fdes = {}
    for va in (0x12a6f88, 0x11eebc8, 0x1228370, 0x122494c, 0x1227c9c):
        h = reader._parse_entry_at(va - eh.address).header
        fdes[h.initial_location] = h.address_range
    for start,size in [(0x44d7f10,1234),(0x368a570,1884),(DROP,1920),(STEP,938),(0x3935fe0,730)]:
        assert fdes[start] == size
        f.seek(section["sh_offset"] + start - section["sh_addr"])
        raw = f.read(size)
        ins = list(md.disasm(raw,start))
        assert sum(i.size for i in ins) == size
        print(hex(start),size,sha256(raw).hexdigest())
        code.update((i.address,i) for i in ins)
    rela = elf.get_section_by_name(".rela.dyn")
    assert any(r["r_offset"]==0x64df4a0 and r["r_info_type"]==8 and
               r["r_addend"]==FREE for r in rela.iter_relocations())

for site,target in [(0x44d8105,0x368a570),(0x368aa54,0x3935fe0),(0x368aad4,DROP),(0x393a99b,STEP),(0x393a9e8,STEP)]:
    i = code[site]
    assert i.mnemonic=="call" and i.operands[0].imm==target
    print(hex(site),i.bytes.hex(),"->",hex(target))

def run(case, patch=None, status=1, second_len=0):
    mem = {}
    expected_ptrs = []
    def put(addr,x,n=8):
        mem.update((addr+j,(x>>(8*j))&255) for j in range(n))
    def get(addr,n=8):
        return sum(mem[addr+j]<<(8*j) for j in range(n))
    put(0x64df4a0,FREE)
    for offset in range(0x90,0xd8,8):
        put(SP+offset,0xaaaaaaaaaaaaaaaa)
    put(SP+0x40,status,1)
    put(SP+0x28,0 if case=="absent" else ROOT)
    put(SP+0x30,0)
    put(SP+0x38,int(case not in ("absent","vacated")))
    put(ROOT+0x2c0,0)
    put(ROOT+0x2ca,get(SP+0x38),2)
    left,right = 0x30000,0x40000
    if case in ("leaf","split"):
        split = case=="split"
        for addr,ptr,height,count in [(ROOT,left,int(split),12 if split else 1),
                                     (ROOT+32,right,0,1)]:
            for j,x in enumerate((TAG,ptr,height,count)):
                put(addr+8*j,x)
        put(left+0x160,0)
        put(left+0x482,1,2)
        put(right,0)
        put(right+0x322,1,2)
        if split:
            for j,n in enumerate((6,5)):
                child = 0x50000+j*0x1000
                put(left+0x488+j*8,child)
                put(child+0x160,left)
                put(child+0x480,j,2)
                put(child+0x482,n,2)
                expected_ptrs.append(child)
        expected_ptrs.extend([left,right])
    elif case not in ("absent","vacated"):
        a,b = {"rings":(3,5),"first":(7,0),"second":(0,2)}[case]
        for addr,ptr,cap in [(ROOT,left,a),(ROOT+32,right,b)]:
            put(addr,cap)
            put(addr+8,ptr)
            put(addr+16,0)
            put(addr+24,second_len if ptr==right else 0)
            if cap:
                expected_ptrs.append(ptr)
    if case!="absent":
        expected_ptrs.append(ROOT)

    regs = dict(rsp=SP,rbp=TAG,r15=TAG,r14=14,r13=13,r12=12,rbx=11)
    events,steps = [],[]
    checked = False
    saved = {k:regs[k] for k in ("r14","r15","rbp","r12","r13")}
    pc = 0x368a7db
    def reg(k):
        name = i.reg_name(k)
        if name.startswith("e"):
            return "r"+name[1:]
        if name.startswith("r") and name[-1] in "dw":
            return name[:-1]
        return name
    def address(o):
        m = o.mem
        return (m.disp + (regs[reg(m.base)] if m.base else 0)
                + (regs[reg(m.index)]*m.scale if m.index else 0))
    def read(o):
        if o.type==X86_OP_IMM:
            return o.imm
        if o.type==X86_OP_REG:
            return regs[reg(o.reg)] % (1<<(8*o.size))
        return get(address(o),o.size)
    def write(o,x):
        if o.type==X86_OP_REG:
            assert o.size>=4
            regs[reg(o.reg)] = x % (1<<(8*o.size))
        else:
            put(address(o),x,o.size)
    for _ in range(5000):
        if pc==0x368a612:
            assert code[pc].mnemonic=="ud2" and not events and not steps
            return "ud2",steps
        if pc==0x368aad9:
            assert checked == (not status)
            assert all(regs[k]==v for k,v in saved.items())
            assert [p for p,s in events]==expected_ptrs
            assert get(SP+0x90)==get(SP+0xd0)==0
            assert regs["rsp"]==SP
            return [s for p,s in events],steps
        i = patch if patch and patch.address==pc else code[pc]
        pc += i.size
        regs["rip"]=pc
        op,args = i.mnemonic,i.operands
        if op=="nop" or (op=="xchg" and i.op_str=="ax, ax"):
            continue
        if op=="ret":
            pc=get(regs["rsp"])
            regs["rsp"]+=8
            continue
        d = args[0]
        if op=="push":
            v=read(d)
            regs["rsp"]-=8
            put(regs["rsp"],v)
        elif op=="pop":
            write(d,get(regs["rsp"]))
            regs["rsp"]+=8
        elif op=="call":
            dest=read(d)
            if dest==FREE:
                assert regs["rdx"]==0
                events.append((regs["rdi"],regs["rsi"]))
                for k in "rax rcx rdx rsi rdi r8 r9 r10 r11 xmm0".split():
                    regs[k]=0xdeadbeef
            else:
                assert dest in (DROP,STEP,0x3935fe0)
                if dest==0x3935fe0:
                    checked=True
                if dest==STEP:
                    steps.append(get(regs["rsi"]+64))
                regs["rsp"]-=8
                put(regs["rsp"],pc)
                pc=dest
        elif op=="lea":
            write(d,address(args[1]))
        elif op in ("mov","movabs","movzx","movups"):
            write(d,read(args[1]))
        elif op in ("xor","xorps"):
            assert d.reg==args[1].reg
            write(d,0)
            z,c=True,False
        elif op in ("jmp","je","jne","jb","jae","ja"):
            if op=="jmp" or {"je":z,"jne":not z,"jb":c,"jae":not c,"ja":not c and not z}[op]:
                pc=read(d)
        elif op in ("cmove","cmovb","cmovne","cmovae"):
            if {"cmove":z,"cmovb":c,"cmovne":not z,"cmovae":not c}[op]:
                write(d,read(args[1]))
        elif op=="imul":
            write(d,read(args[1])*read(args[2]))
        elif op in ("test","cmp","add","sub","inc","dec","and","shl"):
            a=read(d)
            b=read(args[1]) if len(args)>1 else 1
            if op in ("test","and"):
                x,c=a&b,False
            elif op in ("cmp","sub","dec"):
                x=a-b
                if op!="dec":
                    c=a<b
            elif op=="shl":
                x=a<<b
            else:
                x=a+b
                if op=="add":
                    c=x>=1<<(8*d.size)
            z=x%(1<<(8*d.size))==0
            if op not in ("test","cmp"):
                write(d,x)
        else:
            raise ValueError((hex(i.address),op))
    raise RuntimeError("step bound")

exe="work/i3917-b-model"
sp.run(["rustc","+1.95.0","-O",P/"model.rs","-o",exe],check=True)
results={}
for line in sp.check_output([exe],text=True).splitlines():
    name,*sizes=line.split()
    actual,steps=run(name)
    results[name]=list(map(int,sizes))
    print(name,"rust",results[name],"target",actual,"remaining",steps)
    assert actual==results[name]
assert len(results)==7
i=code[0x393ac49]
bad=next(md.disasm(bytes(i.bytes[:-1])+bytes([96]),i.address))
actual,_=run("rings",bad)
assert actual!=results["rings"]
print("corrupt",hex(i.address),bad.bytes.hex(),actual,"rejected")

for status,length in [(0,0),(0,1),(1,1)]:
    actual,steps=run("rings",status=status,second_len=length)
    print("rings status",status,"second length",length,"target",actual,"remaining",steps)
    assert actual==("ud2" if length and not status else results["rings"])
