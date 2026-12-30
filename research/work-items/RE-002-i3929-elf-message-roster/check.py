"""Last nine path witnesses in the bounded single-message set."""
from pathlib import Path
import contextlib
import io
import runpy
from hashlib import sha256

import capstone

root = Path("research/work-items")
previous = root/"RE-002-i3929-elf-write-zero"
with contextlib.redirect_stdout(io.StringIO()) as output:
    prev = runpy.run_path(str(previous/"check.py"))
assert output.getvalue() == (previous/"offline.log").read_text(encoding="utf-8")
u,t,md,read,disp,slot,ref,fork,function,literal,data,bodies,old,word,vtable = (
    prev[k] for k in "u t md read disp slot ref fork function literal data bodies old word vtable".split())
vendor = prev["prior"]["prior"]["vendor"]
bodies.clear()
print("node #115",u.SHA256)
rows=[(0x14f8a80,0x64e0868,0x14f94a1,0x14f95ba,0x4325d8),
(0x172bf50,0x64e04c0,0x172c1bb,0x172c2ad,0x440db9),
(0x175c220,0x64e0878,0x175c86b,0x175c952,0x480e4b),
(0x2e2ade0,0x64e0878,0x2e2b42b,0x2e2b512,0x6173b1),
(0x2e2a450,0x64e8848,0x2e2aa1d,0x2e2ab04,0x6173b1),
(0x2a1c6b0,0x64e6fe0,0x2a1cc72,0x2a1cd83,0x44e3c5),
(0x2afeb00,0x64e75a0,0x2afee43,0x2afef3f,0x443c1c),
(0x2b018e0,0x64e75f8,0x2b01dc5,0x2b01f0d,0x4457a2),
(0x2e277c0,0x64e8810,0x2e281bc,0x2e282df,0x44d446)]
# CGU, section, site, literal, vtable, dispatch, formatter field,
# literal size, stack offset of formatted value, method destination.
operands = [
    (15,144,686,845,899,962,833,19,0x90,0x1689420),
    (1,193,622,745,787,862,733,52,0xa0,0x1689420),
    (15,147,1614,1724,1768,1843,0,31,0,0),
    (15,147,1614,1724,1768,1843,0,31,0,0),
    (14,135,1488,1598,1642,1717,0,31,0,0),
    (9,205,1505,1626,1683,1776,1614,31,8,0x17a4a00),
    (1,118,838,968,1013,1088,953,31,0x78,0x5ca84b0),
    (8,175,2777,2819,2879,2972,2807,57,0x38,0x16896b0),
    (14,106,1057,1236,1273,1336,1224,18,0x90,0x1689420),
]


def event(code,start,end,site,lit,size,offset,formatter):
    sp = -65536
    regs = {"rsp":sp,"r12":"count","r14":"level","rbp":"receiver"}
    mem = {sp+0x1a8:"headers-a",sp+0x190:"headers-b"}
    enabled = False
    for ip,i in code.items():
        if not start<=ip<end:
            continue
        op = i.mnemonic
        if op=="call":
            if ip==0x2b01e47:
                assert i.op_str=="qword ptr [rax + 0x28]"
                assert (regs["rdi"],regs["rax"])==("data","table")
                result="method+40"
            else:
                assert not enabled and regs["rdi"]==slot(site)
                if i.op_str=="rbx":
                    assert regs["rbx"]==0x5cffdc0
                else:
                    assert disp(ip+2)==0x64df760
                enabled=True
                result="enabled"
            regs={k:v for k,v in regs.items() if k in ("rsp","rbp","rbx","r12","r13","r14","r15")}
            regs["al"]=result
            continue
        if op=="je" and code.get(ip-i.size-3) and code[ip-i.size-3].mnemonic=="test":
            test=code[ip-i.size-3].op_str
            if test in ("rax, rax","rcx, rcx"):
                assert regs[test[:3]]==1
        if op in ("test","je","ja","cmp","jae","jne","nop","movzx"):
            continue
        if op=="lea" and i.op_str.endswith(" - 1]"):
            continue
        dst,src = i.operands
        dest = i.reg_name(dst.reg) if dst.type==capstone.x86.X86_OP_REG else None
        if src.type==capstone.x86.X86_OP_IMM:
            value=src.imm
        elif src.type==capstone.x86.X86_OP_REG:
            value=regs[i.reg_name(src.reg)]
        else:
            name=i.reg_name(src.mem.base)
            assert not src.mem.index and not src.mem.segment
            base=ip+i.size if name=="rip" else regs[name]
            if base=="receiver":
                value={0:"data",8:"table"}[src.mem.disp]
            elif base=="level":
                assert ip==0x2e281f0
                value="level-value"
            else:
                va=base+src.mem.disp
                if op=="lea":
                    value=va
                elif va<0:
                    value=mem[va]
                else:
                    value=(word(va),word(va+8)) if src.size==16 else word(va)
        if op=="add":
            if ip==0x14f9517:
                assert (regs[dest],value)==("headers-a","headers-b")
                regs[dest]="sum"
            else:
                assert ip==0x2b01e4a and value==48
                regs[dest]+=value
            continue
        assert op in ("mov","lea","movups","movdqu","movaps","movdqa"),(hex(ip),op)
        if dest:
            regs[dest]=value
        else:
            assert i.reg_name(dst.mem.base)=="rsp" and not dst.mem.index
            for j,v in enumerate(value if dst.size==16 else (value,)):
                mem[sp+dst.mem.disp+8*j]=v
    assert enabled and code[end].mnemonic=="call" and code[end].op_str=="0x5d004c0"
    meta=slot(site)
    e=regs["rdi"]
    assert mem[e]==1 and mem[e+24]==meta
    vs=mem[e+16]
    assert mem[vs+8]==1 and mem[vs+16]==meta+48
    entry=mem[vs]
    key,msg,vt=mem[entry],mem[entry+8],mem[entry+16]
    assert [mem[key+k] for k in range(0,40,8)]==[slot(meta+48),1,site,slot(meta+72),0]
    assert mem[msg]==lit and slot(vt+24)==0x5d00090
    if formatter:
        args=mem[msg+8]
        assert mem[args]==sp+offset and mem[args+8]==formatter
        if start in (0x14f94a1,0x2b01dc5,0x2e281bc):
            assert mem[sp+offset]=={0x14f94a1:"sum",0x2b01dc5:"method+40",0x2e281bc:"count"}[start]
    else:
        assert mem[msg+8]==2*size+1
    return vt,(e-sp,vs-sp,entry-sp,key-sp,msg-sp)


resolved=set()
for idx,((f,g,start,end,lit),fields) in enumerate(zip(rows,operands,strict=True)):
    cg,s,site_k,lit_k,vt_k,dispatch_k,fmt_k,size,off,fmt = fields
    (a,b),=[(a,b) for a,b,name in (fork if idx<4 else vendor)
            if b==s and a.name.endswith(f"cgu.{cg:02d}.rcgu.o")]
    site=slot(g)
    meta=slot(site)
    assert f"open {f:#x} {site:#x} " in old and disp(start+3)==g
    assert word(meta+56)==1 and read(".rodata",slot(slot(meta+48)),7)==b"message"
    raw=t.body(f,t.fdes[f]["end"]-f)
    code={i.address:i for i in md.disasm(raw,f)}
    assert sum(i.size for i in code.values())==len(raw)
    vt,positions=event(code,start,end,site,lit,size,off,fmt)
    try:
        event(code,start,end,site,lit+1,size,off,fmt)
    except AssertionError:
        pass
    else:
        raise AssertionError("shifted template accepted")
    print("event",hex(f),len(raw),sha256(raw).hexdigest(),hex(g),hex(site),hex(start),hex(end),
          hex(vt),*(hex(x) for x in positions),t.body(start,end+5-start).hex())
    print("object",a.name,b,a.section_name(b),len(a.section(b)),sha256(a.section(b)).hexdigest(),*fields)
    r=a.relocations(b)
    assert r[site_k][0]==9 and r[lit_k][0]==r[vt_k][0]==2
    assert r[dispatch_k][0]==4 and "get_default" in a.symbol(r[dispatch_k][1])
    m,n,z=ref(a,r[site_k],4)
    assert not z
    link=data(m,n,site,24,[0],".data")
    l,q,z=ref(m,link[0])
    assert not z
    cells=data(l,q,meta,120,[16,32,48,64,72,80,96])
    assert ref(l,cells[64])==(m,n,0) and slot(meta+64)==site
    for j in (16,32,80,96):
        literal(l,cells[j],slot(meta+j),word(meta+j+8),0)
    literal(a,r[lit_k],lit,size)
    vtable(a,r[vt_k],vt,[24])
    if fmt:
        function(a,r[fmt_k],fmt)
    if idx in (2,3):
        assert a.section(144)==a.section(147)
        other=a.relocations(144)
        assert set(other)==set(r) and [k for k in r if r[k]!=other[k]]==[361]
        dest=disp(f+361)
        alt,sec,w=ref(a,other[361],4)
        assert not w and len(alt.section(sec))==925 and t.fdes[dest]["end"]==dest+969
        print("rejected",hex(f),361,hex(dest),925,969,a.symbol(other[361][1]))
    if idx in (1,2,3,4):
        for j,dest in ((site_k,g),(lit_k,lit),(vt_k,vt),(dispatch_k,0x5d004c0)):
            assert disp(f+j)==dest
        prev["prior"]["compare"](a,b,f)
        for j,x in sorted(r.items()):
            if x[0]!=4:
                continue
            dest=disp(f+j)
            try:
                m,n,h=ref(a,x,4)
            except (KeyError,ValueError):
                print("external",hex(f),j,hex(dest),a.symbol(x[1]))
                continue
            assert not h
            n_src=len(m.section(n))
            n_dst=t.fdes[dest]["end"]-dest
            if n_src!=n_dst or dest in (0x5d004c0,0x172a5d0):
                print("held",hex(f),j,hex(dest),n_src,n_dst,a.symbol(x[1]))
            else:
                function(a,x,dest)
        print("operands",hex(f),*(f"{j}/{disp(f+j):#x}" for j in sorted(r)))
    else:
        assert len(raw)!=len(a.section(b))
    resolved.add((f,site))
assert len(resolved)==9
print("totals",len(bodies),len({x[0] for x in bodies.values()}),sum(len(x[0]) for x in bodies.values()),
      sum(x[1] for x in bodies.values()),sum(x[2] for x in bodies.values()))

# Reconcile by FDE/site key. The earlier logs remain separate evidence.
def logged(packet,tag):
    lines=(root/("RE-002-i3929-elf-"+packet)/"offline.log").read_text(encoding="utf-8").splitlines()
    return [line.split() for line in lines if line.startswith(tag+" ")]


def owner(ip):
    f=max(a for a in t.fdes if a<=ip)
    assert ip<t.fdes[f]["end"]
    return f


def pair(addr,site):
    assert t.body(addr,1)==b"\xe8" and disp(addr+1)==0x5d004c0
    return owner(addr),site


initial = {(int(x[1],16),int(x[2],16)) for x in map(str.split,old.splitlines()) if x[0] in ("event","join")}
pending = {(int(x[1],16),int(x[2],16)) for x in map(str.split,old.splitlines()) if x[0]=="open"}
assert len(initial)==861 and len(pending)==51 and initial.isdisjoint(pending)
roster=initial|pending
for f,site in roster:
    meta=slot(site)
    assert f in t.fdes and slot(meta+64)==site and word(meta+56)==1
    assert word(slot(meta+48)+8)==7 and read(".rodata",slot(slot(meta+48)),7)==b"message"


def account(name,group,count):
    assert len(group)==count and group<=pending, (name,group-pending)
    pending.difference_update(group)
    print("account", name, count, len(pending), *(f"{f:#x}/{site:#x}" for f,site in sorted(group)))


account("h2-store",{(int(x[1],16),int(x[3],16)) for x in logged("h2-store","event")},19)
# Body-unwind README identifies these five dispatch addresses.
account("body-unwind",{pair(ip,slot(g)) for ip,g in [
    (0x14de89c,0x64e0408),(0x16d1235,0x64e0408),(0x2b07d3a,0x64e0408),
    (0x2b07c6c,0x64e0410),(0x2b07e4b,0x64e0420)]},5)
account("h2-state",{(owner(int(x[1],16)),int(x[4],16)) for x in logged("h2-state","site") if x[3]=="0"},1)
account("event-keys",{pair(int(x[6],16),int(x[1],16)) for x in logged("event-keys","event")} |
        {(int(x[1],16),0x64f3058) for x in logged("event-keys","error")},5)
for name,count in (("pipe-reset",4),("write-zero",8)):
    account(name,{pair(int(x[3],16),int(x[1],16)) for x in logged(name,"event")},count)
account("message-roster",resolved,9)
assert not pending
print("roster",len(roster),len({f for f,_ in roster}),len({site for _,site in roster}))
