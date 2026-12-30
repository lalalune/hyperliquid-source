"""Follow two Hyper event callers through tracing Value and fmt::Debug vtables."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("assertions required")

node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115", digest)
secs = {s["name"]: s for s in sections(node)}
ends = {f["start"]: f["end"] for f in fde_extents(node)[1]}
dr = ".data.rel.ro"


def read(name, va, n):
    sec = secs[name]
    delta = va-sec["address"]
    assert 0 <= delta <= sec["size"]-n
    i = sec["offset"]+delta
    return node[i:i+n]


rela = secs[".rela.dyn"]
entries = list(struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"])))
ptr = {s: d for s, k, d in entries if k == 8}
out = Path(sys.argv[1]) / "release/deps"


def function(crate, needle):
    found = []
    for p in sorted(out.glob("hl_hf_probe-*."+crate+"*.rcgu.o.rcgu.o")):
        obj = ELFFile(BytesIO(p.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if (needle in s.name and s["st_info"]["type"] == "STT_FUNC"
                    and s["st_size"] and isinstance(s["st_shndx"], int)):
                sec = obj.get_section(s["st_shndx"])
                assert s["st_value"] == 0 and s["st_size"] == sec.data_size
                found.append((obj, sec, s.name))
    item, = found
    return item


def relocations(obj, sec):
    symbols = obj.get_section_by_name(".symtab")
    rel = obj.get_section_by_name(".rela"+sec.name)
    for f in rel.iter_relocations():
        sym = symbols.get_symbol(f["r_info_sym"])
        j = sym["st_shndx"]
        target = obj.get_section(j) if isinstance(j, int) else None
        yield (f["r_offset"], f["r_info_type"], f["r_addend"], sym.name or target.name,
               target, sym["st_value"])


def compare(a, obj, sec, label):
    b = sec.data()
    t = read(".text", a, ends[a]-a)
    assert len(b) == len(t)
    print("FDE", hex(a), hex(ends[a]), label)
    print("build", b.hex())
    print("node", t.hex())
    mask = set()
    edges = {}
    for i,k,h,name,target,off in relocations(obj,sec):
        assert k in (2,4,9) and 0 <= i <= len(b)-4
        assert b[i:i+4] == bytes(4) and not mask.intersection(range(i,i+4))
        mask.update(range(i,i+4))
        dest = a+i+struct.unpack_from("<i",t,i)[0]-h
        if k == 9:
            assert dest in ptr and read(".got", dest, 8) == bytes(8)
        if k == 4:
            assert dest in ends or name == "_Unwind_Resume"
        print(i,k,h,hex(dest),hex(ptr[dest]) if k == 9 else "-",name)
        edges[i] = name, dest, target, off
    def matches(candidate):
        return len(candidate) == len(t) and all(
            i in mask or x == y for i,(x,y) in enumerate(zip(t,candidate)))
    dif = {i for i,(x,y) in enumerate(zip(t,b)) if x!=y}
    assert matches(b) and dif and 0 not in mask
    assert not matches(bytes([b[0]^1])+b[1:]) and not matches(b[:-1])
    print("bytes raw unmasked fields", len(t), len(t)-len(dif), len(t)-len(mask), len(edges))
    return edges


def vtable(obj, section, address):
    raw = section.data()
    assert raw == struct.pack("<4Q", 0,16,8,0) == read(dr,address,32)
    (i,k,h,name,_,off), = relocations(obj,section)
    assert (i,k,h,off) == (24,1,0,0)
    assert address+24 in ptr and read(dr,address+8,32) != raw
    print("vtable", hex(address), raw.hex(), name, hex(ptr[address+24]))
    return name, ptr[address+24]


record = 0x5d00090
debug = 0x1688720
formats = []
for a,frag,c,m,table,location,v,p,loc in [
    (0x2e7d610,"13get_host_port17h",0x64f2ce0,0x645a180,0x645a210,0x645a1f8,794,749,901),
    (0x2e8c660,"7fulfill17h",0x64f32b0,0x645ccc0,0x645bb78,0x645cd38,262,218,378),
]:
    obj, sec, label = function("hyper.hyper",frag)
    edges = compare(a,obj,sec,label)
    assert {d for name,d,_,_ in edges.values() if "10__CALLSITE" in name} == {c}
    assert ptr[c] == m and ptr[m+64] == c
    assert {d for name,d,_,_ in edges.values() if "8register17h" in name} == {0x64df768}
    assert ptr[0x64df768] == 0x5d000d0
    _, d, vt, off = edges[v]
    assert (d,off) == (table,0)
    formats.append(vtable(obj,vt,d))
    _, d, src, off = edges[p]
    text = src.data()[off:]
    message = text[:text.index(0)+1] if 0 in text else text
    assert len(message) in (43,23) and message == read(".rodata",d,len(message))
    print("message",hex(d),message.hex())
    _, d, section, off = edges[loc]
    assert (d,off) == (location,0)
    raw = read(dr,d,24)
    n,line,col = struct.unpack_from("<QII", raw,8)
    assert read(".rodata",ptr[d],n) == read(".rodata",ptr[m+96],n) and line == struct.unpack_from("<I",read(dr,m,16),12)[0]
    (i,k,h,_,path,s), = relocations(obj,section)
    assert (i,k) == (0,1) and 0 <= s+h <= path.data_size-n
    s += h
    print("file pointer",hex(ptr[d]),hex(ptr[m+96]),"source offset",s)
    assert struct.unpack_from("<Q",read(dr,m,120),104)[0] == n
    filename = read(".rodata",ptr[d],n)
    assert path.data()[s:s+n] == filename
    compiled = section.data()
    assert len(compiled) == 24 and [i for i in range(24) if raw[i]!=compiled[i]] == [16]
    print("Location",hex(d),filename.decode(),line,col,"build",compiled.hex(),"node",raw.hex())

obj,sec,label = function("tracing_core-","Arguments$u20$as$u20$tracing_core..field..Value$GT$6record")
assert formats == [(label,record)]*2
edges = compare(record,obj,sec,label)
_,d,section,off = edges[10]
assert (d,off) == (0x64c71f8,0)
name,to = vtable(obj,section,d)
assert to == debug and "9Arguments" in name and "5Debug3fmt" in name
edges = compare(debug,*function("core-",name))
assert [d for _,d,_,_ in edges.values()] == [0x64df6f0] and ptr[0x64df6f0] == 0x1680500

# Require the exact method as well as the header and one dynamic slot.
tables = {s-24 for s,d in ptr.items() if d == record}
assert len(tables) == 62 and {0x645a210,0x645bb78,0x6457220} <= tables
assert all(a+32 <= b for a,b in zip(sorted(tables),sorted(tables)[1:]))
occupied = {a+i for a in tables for i in range(32)}
assert sorted((s,k,d) for s,k,d in entries if s in occupied) == [
    (a+24,8,record) for a in sorted(tables)]
for a in sorted(tables):
    assert read(dr,a,32) == struct.pack("<4Q", 0,16,8,0)
    print("Value candidate",hex(a),hex(a+24),hex(ptr[a+24]))
assert read(dr,0x64c71f8,32) == read(dr,0x645a210,32) and 0x64c71f8 not in tables
print("controls pass: four opcode changes, shifted tables, same-header Debug excluded")

# Count uses of each table address from actual FDE instruction boundaries.
sys.path.insert(0, "research/work-items/RE-002-i3929-elf-tracing-paths")
from refs import references

base = secs[".text"]["address"]
users = set()
hits = []
for f,ip,code,op,d in references(read(".text",base,secs[".text"]["size"]),base,ends,tables):
    print("xref",hex(f),hex(ip),code.hex(),op,hex(d))
    hits.append((f,ip,op,d))
    users.add(d)
print("table users",len(users),"FDEs",len({f for f,_,_,_ in hits}),"references",len(hits))
assert users == tables and len(hits) == 1098 and all(op == "lea" for _,_,op,_ in hits)
assert (0x2e7d610,0x2e7d927,"lea",0x645a210) in hits
assert (0x2e8c660,0x2e8c660+259,"lea",0x645bb78) in hits

report = Path("research/work-items/RE-002-i3929-elf-tracing-paths/offline.log")
rows = report.read_text(encoding="utf-8").split("xref_offsets:bytes\n")[1].split("registration ")[0]
expected = Counter()
messages = set()
for row in rows.strip().splitlines():
    a,_,_,_,m,c,*_ = row.split()
    a,m,c = (int(x,16) for x in (a,m,c))
    assert ptr[c] == m and ptr[m+64] == c and a in ends
    n = struct.unpack("<Q",read(dr,m+56,8))[0]
    fields = []
    for j in range(n):
        slot = ptr[m+48]+16*j
        size = struct.unpack("<Q",read(dr,slot+8,8))[0]
        fields.append(read(".rodata",ptr[slot],size))
    if b"message" in fields:
        messages.add((a,c))
        expected[a] += 1
observed = Counter(f for f,_,_,_ in hits)
print("message registrations",len(expected),sum(expected.values()),"LEA excess",len(observed-expected),
      "message excess",len(expected-observed))
assert set(expected) == set(observed) and not observed-expected
assert sum(expected.values()) == 1109
for f in sorted(expected-observed):
    print("different counts",hex(f),expected[f],observed[f])

# Test for shared code after distinct loads of the callsite pointers.

for f in sorted(expected-observed):
    origins = defaultdict(list)
    for row in rows.strip().splitlines():
        a,_,_,_,m,c,g,_,references_column = row.split()
        if int(a,16) != f:
            continue
        for item in references_column.split(","):
            offset, code = item.split(":")
            ip = f+int(offset,16)
            assert read(".text",ip,len(code)//2).hex() == code
            if code[2:4] == "8b":
                origins[ip].append(int(c,16))
    decoder = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    decoder.detail = True
    insns = {i.address:i for i in decoder.disasm(read(".text",f,ends[f]-f),f)}
    uses = {ip:d for a,ip,_,d in hits if a==f}
    shared = defaultdict(dict)
    for entry, (c,) in origins.items():
        pending = deque([(entry,())])
        visited = set()
        while pending:
            ip,path = pending.popleft()
            if ip in visited or ip not in insns or len(path)>=80:
                continue
            visited.add(ip)
            if path and ip in origins:
                continue
            if ip in uses:
                if c not in shared[ip] or len(path)<len(shared[ip][c]):
                    shared[ip][c]=path
                continue
            ins = insns[ip]
            steps = path+(ip,)
            if ins.group(cs.CS_GRP_JUMP):
                if ins.operands[0].type == X86_OP_IMM:
                    pending.append((ins.operands[0].imm,steps))
                if ins.mnemonic=="jmp":
                    continue
            if ins.group(cs.CS_GRP_RET) or ins.mnemonic in ("ud2","int3"):
                continue
            pending.append((ip+ins.size,steps))
    (join,paths), = [(ip,paths) for ip,paths in shared.items() if len(paths)>1]
    assert len(paths) == 2 and expected[f] == observed[f]+1
    for c,path in sorted(paths.items()):
        assert (f,c) in messages
        print("join",hex(f),hex(join),hex(uses[join]),hex(c),
              ",".join(f"{ip-f:x}" for ip in path),
              "calls",",".join(f"{ip:x}" for ip in path if insns[ip].group(cs.CS_GRP_CALL)) or '-')
