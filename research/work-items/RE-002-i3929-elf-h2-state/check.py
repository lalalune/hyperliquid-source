"""Follow Counts::transition_after into h2's State, Inner and Cause formatters."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import sys

if not __debug__:
    raise RuntimeError("assertions required")
base = Path("research/work-items/RE-002-i3929-elf-h2-store")
sys.path.insert(0,str(base))
with contextlib.redirect_stdout(io.StringIO()) as out:
    prior = runpy.run_path(str(base/"check.py"))
assert out.getvalue()==(base/"offline.log").read_text(encoding="utf-8")
u, t, md, bound, symbols, read, slot, disp, ref, method, table, compare, template, bodies = (
    prior[k] for k in "u t md bound symbols read slot disp ref method table compare template bodies".split())
print("node #115",u.SHA256)
old = set(bodies)
f = 0x17a1950
o,s = bound[0x17a1ed9]
assert t.fdes[f]["end"]==0x17a20e8 and "transition_after" in o.section_name(s)
print("caller",o.name,s,hex(f),hex(t.fdes[f]["end"]))
ins = {i.address:i for i in prior["code"][f]}
def field(ip):
    k = ip-f
    return o.relocations(s)[k],disp(f,k)


# Every reference into the mutable callsite is a PC32 to the same section.
site,meta = 0x64f18b8,0x6419408
assert slot(site)==meta and slot(meta+64)==site and prior["word"](meta+56)==1
assert f"open {f:#x} {site:#x} path" in prior["previous"]
csites = [(k,x) for k,x in o.relocations(s).items() if disp(f,k) in (site,site+16)]
assert len(csites)==4
for k,x in csites:
    co,cs,offset,_ = ref(o,x)
    assert co==o and offset==disp(f,k)-site and "__CALLSITE" in co.symbol(x[1])
    print("site",hex(f+k),cs,offset,hex(disp(f,k)))
assert len({ref(o,x)[:2] for _,x in csites})==1 and co.section(cs)==read(".data",site,24)
mo,ms,offset,_ = ref(co,co.relocations(cs)[0])
assert not offset and mo.section(ms)==read(".data.rel.ro",meta,120)
assert ref(mo,mo.relocations(ms)[64])[:3]==(co,cs,0)
assert struct.unpack_from("<I",mo.section(ms),12)[0]==211
print("metadata",hex(meta),mo.section(ms).hex(),sorted(mo.relocations(ms)))

# Check both branches through the boolean construction and all seven pairs.
for start,end in [(0x17a1b00,0x17a1be8),(0x17a1c16,0x17a1d51)]:
    assert start in ins and end in ins
    print("code",hex(start),hex(end),t.body(start,end-start).hex())
for ip,expected in {
    0x17a1961:"rbx, rsi",0x17a1964:"r11, rdi",0x17a1b20:"r14, r11",0x17a1b2f:"r11, r14",
    0x17a1b93:"rdi, rsi, 0x130",0x17a1bab:"dword ptr [rdx + 0x114], ecx",
    0x17a1bc6:"byte ptr [rdx + 0x50], 6",0x17a1bca:"r9b",0x17a1bce:"rsi, rsi",
    0x17a1bd1:"r10b",0x17a1bd5:"r10b, r9b",0x17a1bd8:"0x17a1c16",
    0x17a1bda:"qword ptr [rdx + 0x88], 0",0x17a1be2:"r9b",0x17a1be6:"0x17a1c19",
    0x17a1c16:"r9d, r9d",0x17a1c19:"byte ptr [rsp + 0xe], r9b",
    0x17a1c1e:"sil, 1",0x17a1c22:"byte ptr [rsp + 0xf], sil"}.items():
    assert ins[ip].op_str==expected,(hex(ip),ins[ip].op_str)
assert [ins[a].mnemonic for a in ins if 0x17a1bc6<=a<=0x17a1be6]==[
    "cmp","setae","test","setne","or","jne","cmp","sete","jmp"]
assert all(ins[a].operands[0].imm==0x17a20af for a in (0x17a1b89,0x17a1ba2,0x17a1bb1))

assert [ins[a].op_str for a in ins if 0x17a1b41<=a<=0x17a1b65]==[
    "rcx, qword ptr [rax + 0x38]","rcx, rcx","0x17a1fd6","rdx, qword ptr [rax + 0x30]",
    "xmm0, xmmword ptr [rax + 0x40]","qword ptr [rsp + 0x10], rdx",
    "qword ptr [rsp + 0x18], rcx","xmmword ptr [rsp + 0x20], xmm0","qword ptr [rsp + 0x30], 0"]
assert prior["word"](meta+56)==1
field_name = slot(meta+48)
assert read(".rodata",slot(field_name),prior["word"](field_name+8))==b"message"
assert ins[0x17a1b3a].op_str.startswith("rax, qword ptr [rip") and field(0x17a1b3d)[1]==site
assert all(ins[a].op_str==operand for a,operand in [
    (0x17a1b6e,"rdx, qword ptr [rbx]"),(0x17a1b71,"esi, dword ptr [rbx + 8]"),
    (0x17a1b74,"ecx, dword ptr [rbx + 0xc]"),(0x17a1b85,"qword ptr [rdx + 0x10], rsi"),
    (0x17a1b8f,"rdx, qword ptr [rdx + 8]"),(0x17a1b9a,"rsi, qword ptr [rdx + rdi]"),
    (0x17a1b9e,"rsi, 2"),(0x17a1ba8,"rdx, rdi")])

# Model pointer values separately from stack offsets. The two paths have
# identical pointers after the join and differ only in the bool at RSP+14.
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP
sp,entry,counts = -0x10000,-0x20000,-0x30000
regs = {"rsp":sp,"rax":meta,"rdx":entry,"r11":counts}
mem = {}
for a,i in ins.items():
    if not (0x17a1bb7<=a<0x17a1bc6 or 0x17a1c27<=a<0x17a1d4c):
        continue
    assert i.mnemonic in ("mov","lea","add")
    d,v = i.operands
    if v.type==X86_OP_IMM:
        value = v.imm
    elif v.type==X86_OP_REG:
        value = regs[i.reg_name(v.reg)]
    else:
        assert not v.mem.index
        value = (a+i.size if v.mem.base==X86_REG_RIP else regs[i.reg_name(v.mem.base)])+v.mem.disp
        if i.mnemonic=="mov":
            assert value==0x64df6c8
            value = slot(value)
    if d.type==X86_OP_REG:
        r = i.reg_name(d.reg)
        regs[r] = value+(regs[r] if i.mnemonic=="add" else 0)
    else:
        assert i.reg_name(d.mem.base)=="rsp" and not d.mem.index and d.size==8
        mem[d.mem.disp] = value
assert regs["rdi"]==sp+0xc8 and ins[0x17a1d4c].op_str=="0x5d004c0"
assert [mem[i] for i in (0xc8,0xd8,0xe0)]==[1,sp+0x100,meta]
assert [mem[i] for i in (0x100,0x108,0x110)]==[sp+0xe8,1,meta+48]
assert [mem[i] for i in (0xe8,0xf0,0xf8)]==[sp+16,sp+0xb8,0x6418ca0]
assert [mem[0xb8],mem[0xc0]]==[0x432ad6,sp+0x40]
assert [(mem[k],mem[k+8]) for k in range(64,176,16)]==[
    (entry+0x114,0x17a2380),(entry+0x50,0x17a24b0),(sp+14,0x17a0900),(sp+15,0x17a0900),
    (entry+0x88,0x1689420),(counts+40,0x1689420),(counts+24,0x1689420)]
print("stack",*(f"{k:x}={v:x}" for k,v in sorted(mem.items())))
raw,count = template(mem[0xb8])
assert count==7 and prior["literal"](o,field(0x17a1cb7)[0],mem[0xb8],len(raw))==raw
vtab,vrel = table(o,field(0x17a1cf0)[0],mem[0xf8],32,[24])
assert slot(mem[0xf8]+24)==0x5d00090 and "Value" in vtab.symbol(vrel[24][1])

def follow(obj,x,va):
    if x[0]==9:
        assert x[2]==-4
        target = slot(va)
        body = method(*symbols[obj.symbol(x[1])][0])
    else:
        target = va
        body = method(*ref(obj,x))
    print("method",hex(va),hex(target),obj.symbol(x[1]))
    compare(*body,target)
    return body


for a in (0x17a1c3e,0x17a1c4f,0x17a1c65,0x17a1c88):
    follow(o,*field(a))

todo = [(0x17a24b0,*method(*ref(o,field(0x17a1c4f)[0])))]
visited = set()
literal_bytes = set()
while todo:
    va,obj,sec = todo.pop()
    if va in visited:
        continue
    visited.add(va)
    for k,x in obj.relocations(sec).items():
        dest = disp(va,k)
        if x[0] in (4,9):
            body = follow(obj,x,dest)
            if dest==0x1797770:
                todo.append((dest,*body))
            continue
        d,i,h,n = ref(obj,x)
        if dest==0x485b8c:
            assert not h and d.section(i)==bytes(28)
            labels = []
            for off,r in sorted(d.relocations(i).items()):
                assert off==len(labels)*4
                assert d.place(r)[0]==sec
                labels.append(d.place(r)[1]-off)
            addresses = [va+v for v in labels]
            assert va==0x17972c0 and len(labels)==7
            compiled = struct.pack("<7i",*(a-dest for a in addresses))
            assert read(".rodata",dest,28)==compiled
            assert read(".rodata",dest+4,28)!=compiled
            ops = {a:(m,z) for a,_,m,z in md.disasm_lite(t.body(va,929),va)}
            assert all(a in ops for a in addresses)
            assert [ops[a][0] for a in sorted(ops) if 0x17972d3<=a<=0x17972f5]==[
                "movzx","sub","movzx","mov","cmovae","movzx","lea","movsxd","add","jmp"]
            assert ops[0x17972d7]==("sub","al, 6") and ops[0x17972dc]==("mov","ecx, 6")
            assert ops[0x17972e1]==("cmovae","ecx, eax")
            assert ops[0x17972ee]==("movsxd","rax, dword ptr [rcx + rax*4]")
            assert ops[0x17972f2]==("add","rax, rcx") and ops[0x17972f5]==("jmp","rax")
            print("index",t.body(0x17972d3,0x17972f7-0x17972d3).hex())
            names = ("Idle","ReservedLocal","ReservedRemote","Open","HalfClosedLocal","HalfClosedRemote","Closed")
            for arm,name in zip(addresses,names,strict=True):
                ip = arm
                while ops[ip][0]!="lea" or not ops[ip][1].startswith("rsi, [rip"):
                    assert ops[ip][0] in ("lea","mov","add") and ip-arm<32
                    ip = min(a for a in ops if a>ip)
                string = disp(va,ip+3-va)
                assert read(".rodata",string,len(name))==name.encode()
                assert ops[ip+7][0]=="mov" and int(ops[ip+7][1].split(", ")[1],0)==len(name)
                print("arm",hex(arm),hex(ip),hex(string),name)
            print("switch",hex(dest),compiled.hex(),*(hex(a) for a in addresses))
            continue
        if d.relocations(i):
            v,slots = table(obj,x,dest,48 if dest==0x64078f8 else 32,
                            [24,32,40] if dest==0x64078f8 else [24])
            if dest!=0x64078f8:
                ptr = slot(dest+24)
                todo.append((ptr,*follow(v,slots[24],ptr)))
            continue
        n = n or len(d.section(i))-h
        assert n<=32
        prior["literal"](obj,x,dest,n)
        literal_bytes.update(range(dest,dest+n))
print("formatters",*(hex(a) for a in sorted(visited)),"literal bytes",len(literal_bytes))
new = set(bodies)-old
print("additional comparisons",len(new),sum(len(bodies[a][0]) for a in new),
      sum(bodies[a][1] for a in new),sum(bodies[a][2] for a in new))
assert len(new)==10 and len(literal_bytes)==161
assert visited=={0x17a24b0,0x17972c0,0x1797730,0x1797770,0x1797c10}
assert slot(0x6417a38)!=slot(0x6417a58)
assert not u.same_code(bodies[0x1797c10][0],[(20,4),(27,4)],t.body(0x1797730,54))
print("passed: seven arms, shifted table excluded, distinct peer methods, seven arguments")
