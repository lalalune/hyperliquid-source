# SPDX-License-Identifier: MIT
"""Static comparison of field identifier rejection paths."""
import re
import sys
from pathlib import Path
from subprocess import check_output

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "marker-continuation"))
from replay import body, cs, data, expect, hashlib, record, struct, target

binary = Path(sys.argv[1])
src = binary.read_bytes()
def output(*args):
    return check_output(args, text=True)

for path in [target, binary]:
    loads = [line.split() for line in output("readelf", "-lW", path).splitlines()
             if line.strip().startswith("LOAD")]
    assert [int(r[2],16)-int(r[1],16) for r in loads[:3]] == [0,4096,8192]

symbols = {int(a,16):(int(n,16),name) for a,n,_,name in
           (line.split() for line in output("nm","-S",binary).splitlines()
            if len(line.split()) == 4)}
frames = output("readelf","-wf",binary)
relocs = output("readelf","-rW",*sorted(binary.parent.glob("map.*rcgu.o")))
def source(a):
    n,name = symbols[a]
    assert f"pc={a:016x}..{a+n:016x}" in frames
    raw = src[a-4096:a+n-4096]
    print(hex(a),name,n,hashlib.sha256(raw).hexdigest(),raw.hex())
    return raw

def calls(a,n):
    return [i for i in cs.disasm(src[a-4096:a+n-4096],a)
            if i.mnemonic=="call" and i.op_str.startswith("0x")
            and "serde_core2de7Visitor" in symbols.get(int(i.op_str,16),(0,""))[1]
            and re.search("visit_(map|seq|newtype_struct)",symbols[int(i.op_str,16)][1])
            and symbols[int(i.op_str,16)][0]==105]

[edges] = [c for a,(n,name) in symbols.items() if "9any_inner" in name
           and len(c:=calls(a,n))>=3 and any("visit_map" in symbols[int(i.op_str,16)][1] for i in c)]
body(0x1b44f30,0x1b463a7)
body(0x18be120,0x18be1ba)
expect(0x18be19d,"mov byte ptr [rbx], 6")
offsets = [26,48,70,82,92]
def refs(raw,va):
    return tuple(va+k+4+struct.unpack_from("<i",raw,k)[0] for k in offsets)

def normalized(raw):
    b = bytearray(raw)
    for k in offsets:
        b[k:k+4] = bytes(4)
    return b

seq = sorted(int(i.op_str,16) for i in edges if "visit_seq" in symbols[int(i.op_str,16)][1])
assert len(seq)==2
u,v = map(source,seq)
assert normalized(u)==normalized(v)
assert refs(u,seq[0])==refs(v,seq[1])
shared = set()
total = 0
for call,addr,kind in [(0x1b45291,0x22af980,"map"),(0x1b456a8,0x22b05d0,"seq"),
                       (0x1b4580d,0x22ae730,"newtype_struct")]:
    expect(call,"call "+hex(addr))
    for i in body(addr,addr+105):
        record(i)
    t = data[addr-4096:addr+105-4096]
    edge = min([i for i in edges if "visit_"+kind in symbols[int(i.op_str,16)][1]],key=lambda i:i.address)
    record(edge)
    a = int(edge.op_str,16)
    s = source(a)
    [section] = [r for r in relocs.split("\n\n") if
                 (".rela.text.unlikely."+symbols[a][1]+"'") in r.split("\n")[0]]
    print(section)
    entries = [line.split() for line in section.splitlines()[2:]]
    assert [int(r[0],16) for r in entries]==offsets
    assert [r[2][9:] for r in entries]==["PC32","GOTPCREL","PC32","PC32","PLT32"]
    assert all(r[-2:]==["-","4"] for r in entries)
    assert refs(t,addr)==(0x642c898,0x64dfed0,0x2d49fb0,0x44f07a,0x18be120)
    shared.add(refs(s,a))
    assert normalized(t)==normalized(s) and t!=s
    corrupt = bytearray(s)
    corrupt[12] ^= 1
    assert normalized(t)!=normalized(corrupt)
    count = sum(x==y for x,y in zip(t,s))
    total += count
    print(kind,"raw",count,"/105 normalized 105/105; mutated Unexpected rejected")

[(vt,got,display,literal,custom)] = shared
print("source destinations",*[hex(x) for x in next(iter(shared))])
assert "Display" in symbols[display][1] and "custom" in symbols[custom][1]
assert data[0x44f07a:0x44f07a+30]==src[literal:literal+30]==b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
def relative(path,slot):
    [line] = [l for l in output("readelf","-rW",path).splitlines()
              if l.startswith(f"{slot:016x} ") and "R_X86_64_RELATIVE " in l]
    print(line)
    return int(line.split()[-1],16)

assert relative(target,0x64dfed0)==0x5c4f380
assert "Unexpected" in symbols[relative(binary,got)][1]
assert relative(target,0x642c8b0)==0x22f5860
fmt = relative(binary,vt+24)
assert "Expected" in symbols[fmt][1]
for i in body(0x22f5860,0x22f5879):
    record(i)
raw = source(fmt)
for i in cs.disasm(raw,fmt):
    record(i)
    if i.mnemonic=="lea":
        ptr = i.address+i.size+i.operands[1].mem.disp
assert data[0x454c20:0x454c30]==src[ptr:ptr+16]==b"field identifier"
print("templates",src[literal:literal+30].hex(),src[ptr:ptr+16].hex())
print("raw",total,"/315 normalized 315/315; raw bodies 0/3")
