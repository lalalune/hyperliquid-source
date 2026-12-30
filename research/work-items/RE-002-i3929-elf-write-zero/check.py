"""Resolve both write-zero sites and their shared dispatch in three callers."""
import contextlib
from hashlib import sha256
import io
from pathlib import Path
import runpy
import struct

import capstone

base = Path("research/work-items/RE-002-i3929-elf-pipe-reset")
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(base/"check.py"))
assert log.getvalue() == (base/"offline.log").read_text(encoding="utf-8")
u,t,md,read,disp,slot,ref,fork,function,literal,location,data,bodies,old,word,vtable = (
    prior[k] for k in "u t md read disp slot ref fork function literal location data bodies old word vtable".split())
bodies.clear()
prior["records"].clear()
print("node #115",u.SHA256)
def helpers(o,r,remaining,iterator,fold):
    a,rr = function(o,r[1601],remaining)
    _,ir = function(o,r[1924],iterator)
    assert not ir
    m,fr = function(o,r[1934],fold)
    assert ref(a,rr[140],4) == ref(o,r[1934],4) and disp(remaining+140)==fold
    assert sorted(rr)==[140,158,164,171,177] and sorted(fr)==[44,215,357,363,370,376]
    for mod,rel,f,offsets in ((a,rr,remaining,(158,171)),(m,fr,fold,(357,370))):
        for j in offsets:
            va = disp(f+j)
            location(mod,rel[j],va)
            got = disp(f+j+6)
            assert got in (0x64df520,0x64df848)
            print("overflow",hex(f),j,hex(va),hex(got),hex(slot(got)))
            function(mod,rel[j+6],slot(got))
    table,sec,h = ref(m,fr[44],4)
    assert h==0 and ref(m,fr[215],4)==(table,sec,16)
    cells = table.relocations(sec)
    assert sorted(cells)==list(range(0,32,4)) and len(table.section(sec))==32
    va = disp(fold+44)
    assert disp(fold+215)==va+16
    code = {i.address for i in md.disasm(t.body(fold,380),fold)}
    raw = read(".rodata",va,32)
    for j,x in cells.items():
        src,b,h = ref(table,x,-(j%16))
        assert x[0]==2 and (src,b)==ref(o,r[1934],4)[:2]
        dst = va+(j//16)*16+struct.unpack_from("<i",raw,j)[0]
        assert dst==fold+h and dst in code
        print("arm",hex(va+j),x[2],h,hex(dst))
    assert va+struct.unpack_from("<i",raw,16)[0] != fold+237
    assert va+16+struct.unpack_from("<i",raw,16)[0] == fold+237
    print("switch",hex(va),raw.hex())


def prefix(code):
    # Normal path through the TCP write and the zero-count branch.
    ip = 0x2e292dd
    assert code[ip].op_str=="rbx, [rsp + 0x78]"
    path = []
    while ip != 0x2e29509:
        assert ip not in path
        path.append(ip)
        i = code[ip]
        if ip != path[0]:
            assert not {i.reg_name(k) for k in i.regs_access()[1]} & {"rbx","ebx","bx","bh","bl"}
        if i.mnemonic=="jmp" or ip in (0x2e292ff,0x2e2936e):
            ip = i.operands[0].imm
        else:
            ip += i.size
    assert 0x2e29345 in path and 0x2e29495 in path
    print("rbx",*(hex(x) for x in path))


def trace(code,start,dispatch,site,vt,calls):
    # Only the enabled, nonempty-field and non-overflow branch is evaluated.
    sp = -0x10000
    vendor = dispatch == 0x2e285f6
    event = sp+(0x18 if vendor else 0x28)
    flat = site in (0x64f34c0,0x64f23c8)
    extra = dispatch == 0x2e29788
    regs = {"rsp":sp}
    if extra and flat:
        prefix(code)
        regs["rbx"] = sp+0x78
    mem = {sp+0x48:"base",sp+0xb0:"buf",sp+(0x70 if extra else 0x90):"queue"}
    if vendor:
        mem = {sp+0x70:"base",sp+0xa0:"buf",sp+0x78:"queue"}
    path = []
    ip = start
    call_index = 0
    while ip != dispatch:
        assert ip not in path
        path.append(ip)
        i = code[ip]
        ip += i.size
        if i.mnemonic == "jmp":
            ip = i.operands[0].imm
            continue
        if i.mnemonic=="lea" and i.op_str.endswith(" - 1]"):
            continue
        if i.mnemonic == "je" and call_index == 1:
            if code[path[-2]].op_str == "rax, rax":
                assert regs["rax"]==1
        if i.mnemonic in ("je","jae","jb","test","cmp","movzx"):
            continue
        if i.mnemonic == "call":
            addr = disp(ip-4) if "rip" in i.op_str else i.operands[0].imm
            assert addr == calls[call_index]
            if call_index == 0:
                assert regs["rdi"]==slot(site) and addr==0x64df760
            elif not flat:
                assert regs["rdi"]=="buf"
            elif call_index==1:
                assert regs["rdi"]==event and regs["rsi"]=="queue"
            else:
                assert regs["rdi"]==event and regs["esi"]==0
            regs = {k:v for k,v in regs.items() if k in ("rsp","rbx","rbp","r12","r13","r14","r15")}
            regs["rax"] = ("enabled","iter","sum")[call_index] if flat else ("enabled","remaining")[call_index]
            call_index += 1
            continue
        dst,src = i.operands
        dest = i.reg_name(dst.reg) if dst.type==capstone.x86.X86_OP_REG else None
        if i.mnemonic=="xor":
            assert i.op_str=="esi, esi"
            regs["esi"]=0
            continue
        if src.type==capstone.x86.X86_OP_IMM:
            value = src.imm
        elif src.type==capstone.x86.X86_OP_REG:
            value = regs[i.reg_name(src.reg)]
        else:
            assert not src.mem.index and not src.mem.segment
            name = i.reg_name(src.mem.base)
            base = ip if name=="rip" else regs[name]
            if base=="base":
                value = {48:"length",56:"position"}[src.mem.disp-(64 if vendor else 0)]
            else:
                addr = base+src.mem.disp
                if i.mnemonic=="lea":
                    value=addr
                elif addr<0:
                    value=mem[addr]
                else:
                    value=(word(addr),word(addr+8)) if src.size==16 else word(addr)
        if i.mnemonic=="sub":
            assert (regs[dest],value)==("length","position") and code[ip].mnemonic=="jb"
            regs[dest]="delta"
        elif i.mnemonic=="add":
            if dest=="r15":
                assert value==48
                regs[dest]+=value
            else:
                assert (regs[dest],value)==("sum","delta") and code[ip].mnemonic=="jb"
                regs[dest]="sum+delta"
        else:
            assert i.mnemonic in ("lea","mov","movups")
            if dest:
                regs[dest]=value
            else:
                assert i.reg_name(dst.mem.base)=="rsp" and not dst.mem.index
                for j,v in enumerate(value if dst.size==16 else (value,)):
                    mem[sp+dst.mem.disp+8*j]=v
    assert call_index==len(calls)
    meta=slot(site)
    assert regs["rdi"]==event and mem[event]==1 and mem[event+24]==meta
    vs=mem[event+16]
    assert vs==sp+(0x58 if vendor else 0x78 if extra else 0x70) and mem[vs+8]==1 and mem[vs+16]==meta+48
    entry=mem[vs]
    key,msg=mem[entry],mem[entry+8]
    assert mem[entry+16]==vt and slot(vt+24)==0x5d00090
    assert [mem[key+j] for j in range(0,40,8)]==[slot(meta+48),1,site,slot(meta+72),0]
    assert mem[msg]==0x4335d6
    args=mem[msg+8]
    assert mem[args+8]==0x1689420 and mem[args]==sp+(0x98 if vendor else 0xa0)
    assert mem[mem[args]]==("sum+delta" if flat else "remaining")
    assert code[dispatch].op_str=="0x5d004c0"
    print("event",hex(site),hex(start),hex(dispatch),hex(vt),*(hex(k-sp) for k in (vs,entry,key,msg,args)),
          *(hex(k) for k in calls))
    print("raw",*(code[ip].bytes.hex() for ip in path+[dispatch]))


fork_rows = [
    (0x14f7200,4713,0x63fb0b8,0x14f7f4b,0x14f80b2,0x14f81c4,0x14fbbb0,0x152e360,0x159a9e0),
    (0x175a970,4758,0x640f3f0,0x175b6db,0x175b842,0x175b954,0x175d760,0x16e75c0,0x1725530),
    (0x2e28870,4501,0x6451d80,0x2e29509,0x2e29675,0x2e29788,0x2e414e0,0x24cdb40,0x25169f0),
]

vendor_rows = [(0x2e277c0,4263,0x6451d80,0x2e284c1,0x2e2838f,0x2e285f6,
                0x2e415a0,0x24cdb40,0x2517130)]
for builds,section,normal_got,normal_site,flat_got,flat_site,rows in [
    (fork,108,0x64e0810,0x64f3478,0x64e0808,0x64f34c0,fork_rows),
    (prior["prior"]["vendor"],106,0x64e8818,0x64f2380,0x64e8820,0x64f23c8,vendor_rows),
]:
    (o,s), = [(a,b) for a,b,name in builds if "poll_flush" in name and len(a.section(b))==2349 and b==section]
    r = o.relocations(s)
    print("source",o.name,s,o.section_name(s),len(o.section(s)),sha256(o.section(s)).hexdigest())
    assert len(o.section(s)) == 2349
    for k,g,site in [(1489,normal_got,normal_site),(1789,flat_got,flat_site)]:
        assert r[k][0] == 9 and slot(g) == site
        a,b,h = ref(o,r[k],4)
        assert not h
        meta = slot(site)
        edge = data(a,b,site,24,[0],".data")
        m,n,h = ref(a,edge[0])
        assert not h
        cells = data(m,n,meta,120,[16,32,48,64,72,80,96])
        assert ref(m,cells[64]) == (a,b,0) and slot(meta+64) == site
        for j in (16,32,80,96):
            literal(m,cells[j],slot(meta+j),word(meta+j+8),0)
        assert word(meta+56)==1 and read(".rodata",slot(slot(meta+48)),7)==b"message"
        print("callsite",k,o.symbol(r[k][1]),hex(g),hex(site),hex(meta))
    assert ref(o,r[1641],4) == ref(o,r[1987],4)
    assert ref(o,r[1678],4) == ref(o,r[2024],4)
    assert r[1629] == r[1975] and "get_default" in o.symbol(r[2091][1])
    assert literal(o,r[1641],0x4335d6,45) == b"\x19write returned zero, but \xc0\x10 bytes remaining\0"
    function(o,r[1629],slot(0x64df6c8))


    for f,n,vt,flat,normal,end,rem,it,fold in rows:
        assert t.fdes[f]["end"]==f+n
        body=t.body(f,n)
        print("caller",hex(f),hex(t.frame(f)["fde"]),n,sha256(body).hexdigest())
        code={i.address:i for i in md.disasm(body,f)}
        assert sum(i.size for i in code.values())==n
        helpers(o,r,rem,it,fold)
        vtable(o,r[1678],vt,[24])
        for start,site,calls in [(normal,normal_site,[0x64df760,rem]),(flat,flat_site,[0x64df760,it,fold])]:
            assert disp(start+3)==(normal_got if site==normal_site else flat_got)
            assert f"open {f:#x} {site:#x} path" in old
            trace(code,start,end,site,vt,calls)
            try:
                trace(code,start,end,site,vt,calls[:-1]+[calls[-1]+1])
            except AssertionError:
                print("rejected shifted callee",hex(start))
            else:
                raise AssertionError("shifted callee survived")
records=prior["records"]
print("records",len(records),sum(n for n,_ in records.values()),sum(c for _,c in records.values()))
print("totals",len(bodies),len({x[0] for x in bodies.values()}),sum(len(x[0]) for x in bodies.values()),
      sum(x[1] for x in bodies.values()),sum(x[2] for x in bodies.values()),sum(len(x[0])==x[1] for x in bodies.values()))
