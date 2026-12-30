"""Resolve two switch-dependent event keys and three error paths."""
from collections import defaultdict, deque
import contextlib
import io
from pathlib import Path
import runpy
import struct

import capstone

base = Path("research/work-items/RE-002-i3929-elf-header-tables")
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(base/"check.py"))
assert log.getvalue() == (base/"offline.log").read_text(encoding="utf-8")
u,t,read,disp,slot,ref,fork,compare = (
    prior[k] for k in "u t read disp slot ref fork compare".split())
print("node #115",u.SHA256)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail=True
old=Path("research/work-items/RE-002-i3929-elf-tracing-events/offline.log").read_text(encoding="utf-8")


def word(a):
    if a in t.slots:
        return slot(a)
    return struct.unpack("<Q",read(".data.rel.ro",a,8))[0]


def paths(f,start,end,switches):
    assert t.fdes[f]['end']==end
    code={i.address:i for i in md.disasm(t.body(f,end-f),f)}
    assert sum(i.size for i in code.values())==end-f
    pred=defaultdict(set)
    indirect=set()
    for a,i in code.items():
        if i.mnemonic not in ("ret","jmp","ud2","int3"):
            pred[a+i.size].add(a)
        if i.mnemonic.startswith("j"):
            if i.op_str.startswith("0x"):
                pred[int(i.op_str,16)].add(a)
            else:
                indirect.add(a)
    assert indirect==set(switches)
    for ip,(base,n) in switches.items():
        assert disp(ip-11)==base
        assert [code[ip-k].mnemonic for k in (14,7,3,0)]==["lea","movsxd","add","jmp"]
        assert "*4]" in code[ip-7].op_str
        table=read(".rodata",base,4*n)
        targets=[base+x for x in struct.unpack("<%di"%n,table)]
        extra=base+struct.unpack("<i",read(".rodata",base+4*n,4))[0]
        if base in (0x466048,0x47f28c):
            assert base+4*n in [b for b,_ in switches.values()]
        else:
            assert not f<=extra<end
        print("next",hex(base+4*n),hex(extra),extra in code)
        for a in targets:
            assert a in code
            pred[a].add(ip)
        print("table",hex(base),hex(ip),t.body(ip-14,16).hex(),table.hex(),*(hex(a) for a in targets))
    succ=defaultdict(set)
    for dst,ips in pred.items():
        for ip in ips:
            succ[ip].add(dst)
    live=set()
    queue=[f]
    while queue:
        ip=queue.pop()
        if ip not in live:
            live.add(ip)
            queue.extend(succ[ip])
    assert start in live
    for ips in pred.values():
        ips.intersection_update(live)
    todo=deque([(start,())])
    seen=set()
    defs={}
    while todo:
        a,path=todo.popleft()
        if a in seen:
            continue
        seen.add(a)
        assert pred[a],hex(a)
        for ip in sorted(pred[a]):
            i=code[ip]
            regs={i.reg_name(r) for r in i.regs_access()[1]}
            assert i.mnemonic=="call" or not regs.intersection({"rsp","esp","sp","spl"})
            if regs.intersection({"rbx","ebx","bx","bl","bh"}):
                assert i.mnemonic=="lea" and i.op_str=="rbx, [rsp + 0x120]",(hex(ip),i.op_str)
                defs[ip]=(ip,)+path
            else:
                todo.append((ip,(ip,)+path))
    print("defs",hex(start),len(seen),len(defs),*(hex(a) for a in sorted(defs)))
    assert len(defs)==(13 if f==0x151d0f0 else 1)
    one=defs[0x1520719 if f==0x151d0f0 else 0x173bf93]
    if f==0x151d0f0:
        assert one[one.index(0x152091a)+1]==0x1520956
    else:
        assert one[one.index(0x173bfae)+1]==0x173c12f
        assert one[one.index(0x173c17d)+1]==0x173c1d8
    print("path",*(hex(a) for a in one))
    return code

def trace(code,start,dispatch,meta,site,vt,offset,regs):
    sp=-0x10000
    regs["rsp"]=sp
    mem={}
    for ip,i in code.items():
        if not start<=ip<dispatch:
            continue
        if i.mnemonic=="test":
            assert i.op_str=="rcx, rcx" and regs["rcx"]==1
            continue
        if i.mnemonic=="je":
            assert regs["rcx"]==1
            continue
        dst,src=i.operands
        assert i.mnemonic in ("mov","lea","movups","movupd")
        if src.type==capstone.x86.X86_OP_IMM:
            v=src.imm
        elif src.type==capstone.x86.X86_OP_REG:
            v=regs[i.reg_name(src.reg)]
        else:
            assert not src.mem.index and not src.mem.segment
            v=(ip+i.size if src.mem.base==capstone.x86.X86_REG_RIP else regs[i.reg_name(src.mem.base)])+src.mem.disp
            if i.mnemonic!="lea":
                v=(word(v),word(v+8)) if src.size==16 else word(v)
        if dst.type==capstone.x86.X86_OP_REG:
            regs[i.reg_name(dst.reg)]=v
        else:
            assert i.reg_name(dst.mem.base)=="rsp" and not dst.mem.index
            for j,x in enumerate(v if dst.size==16 else (v,)):
                mem[sp+dst.mem.disp+j*8]=x
    e=regs["rdi"]
    assert mem[e]==1 and mem[e+24]==meta
    vs=mem[e+16]
    assert mem[vs+8]==1 and mem[vs+16]==meta+48
    ent=mem[vs]
    key,msg=mem[ent],mem[ent+8]
    assert mem[ent+16]==vt and key==sp+offset
    assert [mem[key+k] for k in range(0,40,8)]==[word(meta+48),1,site,word(meta+72),0]
    return mem,e,vs,ent,key,msg,sp


for f,start,end,switches in [
 (0x151d0f0,0x1520ef9,0x152251d,{0x151e583:(0x466048,9),0x152091a:(0x46606c,4)}),
 (0x173be30,0x173c261,0x173d39c,{0x173bfae:(0x47f28c,4),0x173c17d:(0x47f29c,4)})]:
    code=paths(f,start,end,switches)
    if f==0x151d0f0:
        assert code[0x151e4be].op_str=="r14d, 9"
        assert code[0x151e4c8].op_str=="r14d, 0xb"
        assert code[0x15206ed].op_str=="word ptr [rsp + 0x2d0], 0x101"
        assert code[0x1520721].op_str=="ebp, byte ptr [rsp + 0x2d0]"
        assert code[0x1520729].op_str=="bpl, 4" and code[0x1520908].op_str=="eax, bpl"
        got,site,meta,lit,n,vt,dispatch=0x64e0cf8,0x64f1c30,0x641ad50,0x466370,25,0x63fc9c0,0x1520fd4
        fn,field,source_site,source_vt,source_dispatch="handle_poll2_result",2161,2050,2220,2301
    else:
        assert code[0x173bf9b].op_str=="rax, qword ptr [rsp + 0x60]"
        assert code[0x173c12f].op_str=="rcx, rax" and code[0x173c16c].op_str=="rax, rcx"
        got,site,meta,lit,n,vt,dispatch=0x64e16e8,0x64f3988,0x645fa00,0x47f3ea,51,0x640de08,0x173c32e
        fn,field,source_site,source_vt,source_dispatch="h2..client..ClientTask",1123,1052,1176,1263
    assert disp(start+3)==got and slot(got)==site and slot(site)==meta and slot(meta+64)==site
    assert word(meta+56)==1 and word(word(meta+48)+8)==7
    assert read(".rodata",slot(slot(meta+48)),7)==b"message"
    assert [word(vt+k) for k in range(0,32,8)]==[0,16,8,0x5d00090]
    assert code[dispatch].op_str=="0x5d004c0"
    assert f"open {f:#x} {site:#x} argument" in old
    mem,e,vs,ent,key,msg,sp=trace(code,start,dispatch,meta,site,vt,0x120,{"rbx":-0x10000+0x120})
    try:
        trace(code,start,dispatch,meta,site,vt,0x120,{"rbx":-0x10000+0x128})
    except AssertionError:
        print("rejected shifted key",hex(site))
    else:
        raise AssertionError("wrong key survived")
    assert mem[msg]==lit and mem[msg+8]==2*n+1
    print("event",hex(site),hex(meta),hex(vt),hex(lit),n,hex(dispatch),
          *(hex(x-sp) for x in (e,vs,ent,key,msg)))
    print("raw",hex(start),t.body(start,dispatch+5-start).hex())
    matches=[(o,s) for o,s,name in fork if fn in name and field in o.relocations(s)
             and o.relocations(s)[field][0]==2]
    (o,s),=matches
    rel=o.relocations(s)
    print("source",o.name,s,o.section_name(s),len(o.section(s)),len(t.body(f,end-f)))
    assert len(o.section(s))!=end-f
    assert rel[source_site][0]==9 and rel[source_dispatch][0]==4
    assert "get_default" in o.symbol(rel[source_dispatch][1])
    obj,sec,h=ref(o,rel[source_site],4)
    assert h==0 and obj.section(sec)==read(".data",site,24)
    d,r,z=ref(obj,obj.relocations(sec)[0])
    assert z==0 and d.section(r)==read(".data.rel.ro",meta,120)
    assert ref(d,d.relocations(r)[64])==(obj,sec,0)
    a,b,z=ref(o,rel[source_vt],4)
    assert z==0 and a.section(b)==read(".data.rel.ro",vt,32)
    assert "Value" in a.symbol(a.relocations(b)[24][1])
    l,q,z=ref(o,rel[field],4)
    assert z>=0 and l.section(q)[z:z+n]==read(".rodata",lit,n)
    assert read(".rodata",lit+1,n)!=l.section(q)[z:z+n]
    if f==0x173be30:
        # Two PC32 uses refer to distinct offsets in a single switch section.
        tbl,sec1,h1=ref(o,rel[356],4)
        assert h1==0 and ref(o,rel[817],4)==(tbl,sec1,16)
        cells=tbl.relocations(sec1)
        assert sorted(cells)==list(range(0,32,4))
        labels=[]
        for off,x in sorted(cells.items()):
            co,cs,dest=ref(tbl,x,-(off%16))
            assert x[0]==2 and co==o and cs==s
            labels.append(dest)
        assert labels==[369,756,733,751,830,830,884,915]
        print("client-tables",sec1,*labels)
    elif f==0x151d0f0:
        tbl,sec1,h1=ref(o,rel[29],4)
        assert h1==0 and sorted(tbl.relocations(sec1))==[0,4,8,12]
        print("result-table",sec1,*(x[2]-off for off,x in sorted(tbl.relocations(sec1).items())))
    print("compiled",source_site,field,source_vt,source_dispatch,sec,r,b,q,z,read(".rodata",lit,n).hex())

# The three shared event paths use distinct Value tables. R12 holds the site
# across __is_enabled on the normal return edge.
(o,s),=[(o,s) for o,s,name in fork if "poll_read_body" in name and len(o.section(s))==2009]
rel=o.relocations(s)
got,site=0x64e03b0,0x64f3058
assert slot(got)==site
meta=slot(site)
obj,sec,h=ref(o,rel[838],4)
assert h==0 and obj.section(sec)==read(".data",site,24)
d,r,z=ref(obj,obj.relocations(sec)[0])
assert z==0 and d.section(r)==read(".data.rel.ro",meta,120)
assert ref(d,d.relocations(r)[64])==(obj,sec,0)
assert slot(meta+64)==site and word(meta+56)==1
assert read(".rodata",slot(slot(meta+48)),word(slot(meta+48)+8))==b"message"
fmt=slot(0x64df4b0)
assert fmt==0x5ca84b0 and "io5error" in o.symbol(rel[953][1])
a,b,h=ref(o,rel[953],4)
assert h==0
compare(a,b,fmt)
l,q,h=ref(o,rel[968],4)
literal=b"\x1cincoming body decode error: \xc0\0"
assert l.section(q)[h:h+len(literal)]==read(".rodata",0x443c1c,len(literal))==literal
assert "get_default" in o.symbol(rel[1088][1])
assert "__is_enabled" in o.symbol(rel[872][1])
v,vs,z=ref(o,rel[1013],4)
assert z==0 and "Value" in v.symbol(v.relocations(vs)[24][1])
print("poll",o.name,s,hex(site),hex(meta),hex(fmt),literal.hex())
for f,n,vt in [(0x14dc5d0,2006,0x63fa5a0),(0x172aad0,2009,0x640d770),(0x2aff2e0,2006,0x6445cb0)]:
    assert f"open {f:#x} {site:#x} path" in old
    assert t.fdes[f]["end"]==f+n
    body=t.body(f,n)
    code={i.address:i for i in md.disasm(body,f)}
    assert sum(i.size for i in code.values())==n
    assert v.section(vs)==read(".data.rel.ro",vt,32) and slot(vt+24)==0x5d00090
    assert [disp(f+k) for k in (838,872,953,968,1013,1088)]==[
        got,0x64df760,0x64df4b0,0x443c1c,vt,0x5d004c0]
    assert code[f+835].op_str.startswith("r12, qword ptr [rip")
    assert code[f+870].mnemonic=="call" and code[f+876].op_str=="al, al"
    assert code[f+878].mnemonic=="je" and code[f+884].op_str=="rax, qword ptr [r12]"
    assert all("r12" not in [i.reg_name(r) for r in i.regs_access()[1]]
               for a,i in code.items() if f+842<=a<f+884)
    assert code[f+1087].op_str=="0x5d004c0"
    mem,e,set_addr,ent,key,msg,sp=trace(code,f+884,f+1087,meta,site,vt,0x28,{"r12":site})
    assert mem[msg]==0x443c1c and mem[msg+8]==sp+0xa0
    arg=mem[msg+8]
    assert mem[arg]==sp+0x78 and mem[arg+8]==fmt
    print("error",hex(f),n,hex(vt),*(hex(x-sp) for x in (e,set_addr,ent,key,msg,arg)),body[835:1092].hex())
    if n==2009:
        mask={j for k in rel for j in range(k,k+4)}
        assert all(x[0] in (2,4,9) for x in rel.values())
        bad=[j for j,(x,y) in enumerate(zip(o.section(s),body)) if x!=y and j not in mask]
        assert bad==[1958] and disp(f+1963)==0x17263b0
        print("miss",hex(f+1958),o.section(s)[1957:1967].hex(),body[1957:1967].hex(),
              *(f"{k}/{x[0]}" for k,x in sorted(rel.items())))
