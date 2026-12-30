"""Connect Hyper PipeToSendStream event operands to h2 results on node #115."""
from collections import defaultdict
import contextlib
from hashlib import sha256
import io
from pathlib import Path
import runpy
import struct

import capstone

base = Path("research/work-items/RE-002-i3929-elf-header-tables")
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(base/"check.py"))
assert log.getvalue() == (base/"offline.log").read_text(encoding="utf-8")
u, t, read, disp, slot, ref, fork, compare, bodies = (
    prior[k] for k in "u t read disp slot ref fork compare bodies".split())
bodies.clear()
print("node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
old = (base.parent/"RE-002-i3929-elf-tracing-events/offline.log").read_text(encoding="utf-8")
(o, s), = [(a, b) for a, b, name in fork if "PipeToSendStream" in name and len(a.section(b)) == 2310]
r = o.relocations(s)
print("caller", o.name, s, o.section_name(s), len(o.section(s)), sha256(o.section(s)).hexdigest())
print("fields", *(f"{k}/{x[0]}/{x[2]}" for k,x in sorted(r.items())))


def obj(a, x, adjust=4):
    m, n, h = ref(a, x, adjust)
    assert not h
    return m, n


def function(a, x, va, adjust=4):
    m, n = obj(a, x, adjust)
    with contextlib.redirect_stdout(io.StringIO()) as output:
        compare(m, n, va)
    for row in output.getvalue().splitlines():
        print(row.rstrip())
    print("edge", hex(va), a.symbol(x[1]))
    return m, m.relocations(n)


def literal(a, x, va, size, adjust=4):
    m, n, h = ref(a, x, adjust)
    b = m.section(n)[h:h+size]
    assert h >= 0 and len(b) == size and b == read(".rodata", va, size)
    if b == read(".rodata", va+1, size):
        assert size == 1
        print("ambiguous-shift", hex(va))
    print("literal", hex(va), n, h, b.hex())
    return b


records = {}


def data(a, n, va, size, offsets, section=".data.rel.ro"):
    fields = a.relocations(n)
    assert sorted(fields) == offsets
    assert all(x[0] == 1 for x in fields.values())
    assert [k for k in range(size) if va+k in t.slots] == offsets
    assert a.section(n) == read(section, va, size)
    records[va] = (size,len(fields))
    print("data", hex(va), n, a.section(n).hex(), *(f"{k}/{slot(va+k):#x}" for k in offsets))
    return fields


def word(va):
    if va in t.slots:
        return slot(va)
    return struct.unpack("<Q", read(".data.rel.ro", va, 8))[0]


def location(a, x, va):
    m, n = obj(a, x)
    cells = data(m, n, va, 24, [0])
    literal(m, cells[0], slot(va), word(va+8), 0)


def vtable(a, x, va, offsets):
    m, n = obj(a, x)
    cells = data(m, n, va, offsets[-1]+8, offsets)
    for k,y in cells.items():
        function(m, y, slot(va+k), 0)


# Compare the two producer families independently, including their poison
# vtables and exception cleanups. The drop target is also a direct call.
def producer(k, f):
    a, fields = function(o, r[k], f)
    reset = k == 168
    pc = (460,467,474,561,573,580,628,649) if reset else (296,303,310,402,414,421,449,470)
    text, vt, loc, debug, fmt, store, cleanup, drop = pc
    targets = {j:disp(f+j) for j in fields}
    print("producer", hex(f), *(f"{j}/{va:#x}" for j,va in sorted(targets.items())))
    if reset:
        assert targets[166] == 0x17962a0
        function(a, fields[166], targets[166])
        print("output", hex(f+170), t.body(f+170, 28).hex(), t.body(f+312, 3).hex())
    literal(a, fields[text], targets[text], 43)
    literal(a, fields[fmt], targets[fmt], 36)
    for j in (loc, store):
        location(a, fields[j], targets[j])
    vtable(a, fields[vt], targets[vt], [0,24])
    assert slot(targets[vt]) == targets[drop]
    assert "PoisonError" in a.symbol(fields[drop][1])
    for j in (debug, cleanup, drop):
        function(a, fields[j], targets[j])
    for j,x in fields.items():
        if x[0] == 9:
            va = targets[j]
            if va in (0x64dfe90, 0x64e06b0, 0x64e06b8):
                print("external-or-held", j, hex(va), t.slots.get(va), a.symbol(x[1]))
            else:
                function(a, x, slot(va))


for f in (0x14e8970, 0x170a8a0, 0x248f460):
    producer(168, f)
producer(426, 0x1799030)
assert ref(o, r[53], 4) == ref(o, r[168], 4)
assert ref(o, r[2086], 4) == ref(o, r[426], 4)
assert slot(0x64e0400) == 0x2e90400
function(o, r[205], slot(0x64e0400))
print("state", hex(0x179637e), t.body(0x179637e,17).hex())

# Follow both metadata cycles and the shared field array and Callsite object.
for k, got, site in [(616,0x64e05d0,0x64f35c8), (1422,0x64e05e0,0x64f35f8)]:
    assert slot(got) == site and r[k][0] == 9
    a, n = obj(o, r[k])
    link = data(a, n, site, 24, [0], ".data")
    m, z = obj(a, link[0], 0)
    meta = slot(site)
    cells = data(m, z, meta, 120, [16,32,48,64,72,80,96])
    assert ref(m, cells[64]) == (a,n,0) and slot(meta+64) == site
    for off in (16,32,80,96):
        literal(m, cells[off], slot(meta+off), word(meta+off+8), 0)
    assert word(meta+56) == 1
    field = slot(meta+48)
    b, i = obj(m, cells[48], 0)
    name = data(b, i, field, 16, [0])
    assert word(field+8) == 7 and literal(b, name[0], slot(field), 7, 0) == b"message"
    v, i = obj(m, cells[72], 0)
    vt = slot(meta+72)
    for off,x in data(v, i, vt, 48, [24,32,40]).items():
        function(v, x, slot(vt+off), 0)

for k, got in [(704,0x64df6c8), (732,0x64e0418), (1531,0x64e0210)]:
    a, fields = function(o, r[k], slot(got))
    for j,x in fields.items():
        va = disp(slot(got)+j)
        if x[0] == 9:
            function(a, x, slot(va))
        elif va == 0x64078f8:
            vtable(a, x, va, [24,32,40])
        elif k != 1531 or j not in (29,40):
            size = {704:{20:200},732:{11:4,32:5},1531:{89:6,142:1,187:2,299:2,329:1}}[k][j]
            literal(a, x, va, size)
# Recheck the previously identified reason names from this caller's own object.
m, n = obj(a, fields[40])
lengths = disp(0x17a4a00+29)
names = disp(0x17a4a00+40)
assert (lengths,names) == (0x499e80,0x6419fc0)
sizes = struct.unpack("<14Q", literal(a, fields[29], lengths, 112))
entries = data(m, n, names, 112, list(range(0,112,8)))
for i,size in enumerate(sizes):
    literal(m, entries[8*i], slot(names+8*i), size, 0)
assert t.body(0x17a4a14,6).hex() == "4983fd0e7331"
assert sizes[0] == 8 and sizes[-1] == 17
assert read(".rodata",slot(names),8) == b"NO_ERROR"
assert read(".rodata",slot(names+104),17) == b"HTTP_1_1_REQUIRED"
assert literal(o,r[1543],0x44e3c5,31) == b"\x1cstream received RST_STREAM: \xc0\0"
assert literal(o,r[747],0x442dae,34) == b"\x11send body chunk: \xc0\x0c bytes, eos=\xc0\0"

# These are the three terminal error helpers seen on cold branches.
for k,got in [(2150,0x64df770),(2168,0x64df490),(2306,0x64df4c0)]:
    f = slot(got)
    function(o,r[k],f)
    tail = list(md.disasm(t.body(f,t.fdes[f]["end"]-f),f))
    assert tail[-1].mnemonic == "call" and tail[-1].address+tail[-1].size == t.fdes[f]["end"]
    assert not any(i.mnemonic == "ret" for i in tail)
    print("terminal",hex(got),hex(f),tail[-1].bytes.hex())

# Two signed relative dispatches per caller. The object has adjacent
# subtables with PC32 addends relative to each subtable's own base.
table, sec = obj(o,r[1750])
assert ref(o,r[293],4) == (table,sec,16) and len(table.section(sec)) == 32
cells = table.relocations(sec)
assert sorted(cells) == list(range(0,32,4))
source = {i.address:i for i in md.disasm(o.section(s),0)}
arms = {}
for off,x in cells.items():
    a, n, h = ref(table,x,-(off%16))
    assert x[0] == 2 and (a,n) == (o,s)
    arms[off] = source[h].mnemonic,source[h].op_str
    print("label", off, x[2], h, *arms[off])


def graph(f, length, base):
    assert t.fdes[f]["end"] == f+length
    raw = t.body(f,length)
    print("fde",hex(f),hex(t.frame(f)["fde"]),length,sha256(raw).hexdigest())
    code = {i.address:i for i in md.disasm(raw,f)}
    assert sum(i.size for i in code.values()) == length
    edges = defaultdict(set)
    jumps = []
    for ip,i in code.items():
        if i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip") and disp(ip+2) in (0x64df770,0x64df490,0x64df4c0):
            print("diverge",hex(ip),hex(disp(ip+2)),hex(slot(disp(ip+2))))
            continue
        if i.mnemonic not in ("ret","jmp","ud2","int3"):
            edges[ip].add(ip+i.size)
        if i.mnemonic.startswith("j"):
            if i.op_str.startswith("0x"):
                edges[ip].add(int(i.op_str,16))
            else:
                jumps.append(ip)
    first, second = jumps
    for ip,b in ((first,base+16),(second,base)):
        assert disp(ip-11) == b
        assert t.body(ip-14,3).hex() == "488d0d" and t.body(ip-7,9).hex() == "486304814801c8ffe0"
        data_bytes = read(".rodata",b,16)
        targets = [b+x for x in struct.unpack("<4i",data_bytes)]
        assert targets[0] == targets[1] and len(set(targets)) == 3
        assert all(dst in code for dst in targets)
        for j,dst in enumerate(targets):
            ins = code[dst]
            expected = arms[b-base+4*j]
            actual = ins.mnemonic,ins.op_str.replace("r13","r12") if f == 0x175e530 else ins.op_str
            assert actual == expected
        edges[ip].update(targets)
        print("switch",hex(ip),hex(b),data_bytes.hex(),*(hex(dst) for dst in targets))
        if ip == first:
            extra = b+struct.unpack("<i",read(".rodata",b+16,4))[0]
            assert extra not in code
            print("extra",hex(extra))
    pred = defaultdict(set)
    seen, todo = set(), [f]
    while todo:
        ip = todo.pop()
        if ip in seen:
            continue
        seen.add(ip)
        for dst in edges[ip]:
            pred[dst].add(ip)
            todo.append(dst)
    return code,pred


def reaching(code,pred,start,reg,expected):
    todo, seen, defs = [start],set(),set()
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        assert pred[a], hex(a)
        for ip in pred[a]:
            i = code[ip]
            writes = {i.reg_name(x) for x in i.regs_access()[1]}
            assert i.mnemonic == "call" or not writes.intersection(("rsp","esp","sp","spl"))
            if any(reg+suffix in writes for suffix in ("","d","w","b")):
                defs.add(ip)
            else:
                todo.append(ip)
    assert defs == {expected}, (hex(start), reg, list(map(hex,defs)))
    print("definition",hex(start),reg,hex(expected),len(seen))


# Walk just the straight-line successful construction, retaining stack
# aliases and checking both the message arguments and their function slots.
def event(code,start,dispatch,site,key,vt,reason):
    sp = -65536
    regs = {"rsp":sp}
    mem = {}
    if key == 0x38:
        regs["r15"] = sp+key
    if reason:
        regs["r14"] = site
    else:
        mem[sp+0x28] = "poll_data+24"
    for ip,i in code.items():
        if not start <= ip < dispatch:
            continue
        if i.mnemonic == "test":
            assert i.op_str == "rcx, rcx" and regs["rcx"] == 1
            continue
        if i.mnemonic == "je":
            assert regs["rcx"] == 1 and code[ip-3].mnemonic == "test"
            continue
        assert i.mnemonic in ("mov","lea","movups")
        dst,src = i.operands
        if src.type == capstone.x86.X86_OP_IMM:
            v = src.imm
        elif src.type == capstone.x86.X86_OP_REG:
            v = regs[i.reg_name(src.reg)]
        else:
            assert not src.mem.index and not src.mem.segment
            reg = i.reg_name(src.mem.base)
            addr = (ip+i.size if reg == "rip" else regs[reg])+src.mem.disp
            if i.mnemonic == "lea":
                v = addr
            else:
                assert src.size in (8,16)
                v = tuple(mem[p] if p < 0 else word(p) for p in range(addr,addr+src.size,8))
                if src.size == 8:
                    v = v[0]
        if dst.type == capstone.x86.X86_OP_REG:
            regs[i.reg_name(dst.reg)] = v
        else:
            assert i.reg_name(dst.mem.base) == "rsp" and not dst.mem.index
            assert dst.size in (8,16)
            for j,x in enumerate(v if dst.size == 16 else (v,)):
                mem[sp+dst.mem.disp+8*j] = x
    meta = slot(site)
    e = regs["rdi"]
    vs = mem[e+16]
    ent = mem[vs]
    msg = mem[ent+8]
    args = mem[msg+8]
    assert (mem[e],mem[e+24],mem[vs+8],mem[vs+16]) == (1,meta,1,meta+48)
    assert mem[ent] == sp+key and mem[ent+16] == vt
    assert [mem[sp+key+k] for k in range(0,40,8)] == [slot(meta+48),1,site,slot(meta+72),0]
    if reason:
        assert mem[msg] == 0x44e3c5 and mem[args] == sp+reason and mem[args+8] == 0x17a4a00
    else:
        assert mem[msg] == 0x442dae and mem[sp+0x118] == "poll_data+24"
        assert [mem[args+j] for j in range(0,32,8)] == [sp+0x118,0x1689420,sp+15,0x16896b0]
    assert code[dispatch].mnemonic == "call" and code[dispatch].op_str == "0x5d004c0"
    assert slot(vt+24) == 0x5d00090
    print("event",hex(site),hex(start),hex(dispatch),hex(vt),*(hex(x-sp) for x in (e,vs,ent,msg,args)),
          t.body(start,dispatch+5-start).hex())


for f,n,b,vt,reset,start,dispatch in [
    (0x14e4320,2309,0x464df8,0x63fa5a0,0x14e8970,0x14e48da,0x14e49b3),
    (0x2a1bda0,2309,0x6013a0,0x6444078,0x248f460,0x2a1c35a,0x2a1c433),
    (0x175e530,2324,0x480ddc,0x640f3f0,0x170a8a0,0x175eb1f,0x175ebfc),
]:
    code,pred = graph(f,n,b)
    special = f == 0x175e530
    key, reason = (0x38,0x10) if special else (0x48,8)
    call = f+(170 if special else 167)
    assert code[call].op_str == hex(reset) and disp(f+53) == reset
    assert code[call+5].op_str == f"eax, byte ptr [rsp + {key:#x}]"
    assert code[call+10].op_str == "eax, 6"
    branch = code[call+13]
    assert branch.mnemonic == "jne" and int(branch.op_str,16) == start-84
    assert code[start-84].op_str == "eax, 5" and code[start-81].mnemonic == "jne"
    assert code[start-75].op_str == f"ebx, dword ptr [rsp + {key+4:#x}]"
    assert code[start-71].op_str == ("dword ptr [rsp + 0x10], ebx" if special else "dword ptr [rsp + 8], ebx")
    assert code[start-47].op_str.startswith("r14, qword ptr [rip") and disp(start-44) == 0x64e05e0
    assert disp(start-12) == 0x64df760 and code[start-8].op_str == "al, al"
    assert code[start-6].mnemonic == "je"
    assert disp(call+1) == reset and code[call].mnemonic == "call"
    assert pred[start-84] == {branch.address}
    assert code[start-84].mnemonic == "cmp" and code[call+10].mnemonic == "cmp"
    assert code[start-75].mnemonic == code[start-71].mnemonic == "mov"
    assert code[start-47].mnemonic == "mov"
    assert disp(start+65) == 0x64e0210 and disp(start+77) == 0x44e3c5
    assert disp(start+(129 if special else 125)) == vt
    reaching(code,pred,start,"r14",start-47)
    if special:
        assert code[0x175e5aa].op_str == "r15, [rsp + 0x38]" and code[call-14].op_str == "rdi, r15"
        for ip in (call-14,start,0x175e765):
            reaching(code,pred,ip,"r15",0x175e5aa)
    else:
        assert code[call-16].op_str == "rdi, [rsp + 0x48]"
    print("producer-path",hex(call),t.body(call-(14 if special else 16),33).hex(),t.body(start-84,84).hex())
    assert f"open {f:#x} 0x64f35f8 path" in old
    vtable(o,r[1591],vt,[24])
    event(code,start,dispatch,0x64f35f8,key,vt,reason)
    try:
        event(code,start,dispatch,0x64f35f8,key,vt,reason+4)
    except AssertionError:
        print("rejected shifted reason",hex(f))
    else:
        raise AssertionError("wrong reason pointer")

assert "open 0x175e530 0x64f35c8 argument" in old
assert disp(0x175e5fd) == 0x64e0400 and code[0x175e5ed].op_str == "rdi, [rsp + 0xf0]"
assert code[0x175e63b].op_str == "rax, [rsp + 0x108]"
assert t.body(0x175e643,11).hex() == "0f1000488d4424280f1100"
assert pred[0x175e6b1] == {0x175e66a,0x175e6ad,0x175e6af}
assert code[0x175e667].mnemonic == "sete" and code[0x175e662].op_str == "qword ptr [r13 + 8], 0"
assert code[0x175e6a8].op_str == "0x1799030" and code[0x175e6af].mnemonic == "xor"
assert code[0x175e6b1].op_str == "byte ptr [rsp + 0xf], al"
assert disp(0x175e768) == 0x64e05d0 and disp(0x175e759) == 0x64df760
assert ref(o,r[801],4) == ref(o,r[1591],4)
assert all("get_default" in o.symbol(r[k][1]) for k in (888,1684))
print("chunk", t.body(0x175e5ed,0x175e6c4-0x175e5ed).hex(),t.body(0x175e730,0x35).hex())
event(code,0x175e765,0x175e87e,0x64f35c8,0x38,0x640f3f0,0)
assert disp(0x175e7c0) == 0x64df6c8 and disp(0x175e7dc) == 0x64e0418
assert disp(0x175e7eb) == 0x442dae
assert r[801][0] == r[1591][0] == 2
assert len({p for va,(n,_) in records.items() for p in range(va,va+n)}) == sum(n for n,_ in records.values())
print("unique-records",len(records),sum(n for n,_ in records.values()),sum(c for _,c in records.values()))
print("totals",len(bodies),len({x[0] for x in bodies.values()}),
      sum(len(x[0]) for x in bodies.values()),sum(x[1] for x in bodies.values()),
      sum(x[2] for x in bodies.values()),sum(len(x[0])==x[1] for x in bodies.values()))
