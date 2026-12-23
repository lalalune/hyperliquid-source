"""Check the restore error branches against the linked core dispatch chain."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, "research/work-items/RE-009-node115-db-shard-guards")
from verify import SHA256, at, load_image

if not __debug__:
    raise SystemExit("assertions required")
image = load_image()
assert hashlib.sha256(image.blob).hexdigest() == SHA256
print(SHA256)
target_rel = image.relative()
exe = sys.argv[1]
blob = Path(exe).read_bytes()


def output(*args):
    return subprocess.check_output([*args, exe], text=True).splitlines()


def read(addr, size):
    for line in output("readelf", "-lW"):
        f = line.split()
        if f and f[0] == "LOAD":
            off, va, _, length = [int(x, 16) for x in f[1:5]]
            if va <= addr and addr + size <= va + length:
                start = addr - va + off
                return blob[start:start + size]
    raise ValueError(hex(addr))


symbols = {}
for line in output("nm", "-S"):
    f = line.split()
    if len(f) == 4 and f[2] in ("t", "T"):
        symbols[int(f[0], 16)] = (int(f[1], 16), f[3])
rel, fields = {}, {}
for line in output("readelf", "-rW"):
    f = line.split()
    if len(f) >= 4 and f[2] == "R_X86_64_RELATIVE":
        rel[int(f[0], 16)] = int(f[3], 16)
    if len(f) == 7 and f[2] in ("R_X86_64_GOTPCREL", "R_X86_64_PC32"):
        fields[int(f[0], 16)] = f


def dest(body, va, off):
    return va + off + 4 + struct.unpack_from("<i", body, off)[0]


def compare(src, va, edges):
    size, name = symbols[src]
    assert image.exact_fde(va)[1] == va + size
    a, b = read(src, size), at(image, va, size)
    print(name, hex(src), hex(va), size)
    print("source", a.hex())
    print("target", b.hex())
    assert {x-src for x in fields if src <= x < src+size} == set(edges)
    mask = set()
    resolved = []
    for off, (address, slot) in edges.items():
        f = fields[src + off]
        print("relocation", off, *f)
        x = dest(a, src, off)
        if slot:
            assert f[2] == "R_X86_64_GOTPCREL" and f[5:] == ["-", "4"]
            assert rel[x] == int(f[3],16) and target_rel[address] == slot
            x = rel[x]
        else:
            assert f[2] == "R_X86_64_PC32"
            assert x == int(f[3],16) + int(f[5]+f[6],16) + 4
        print("resolved",hex(x),hex(slot or address))
        resolved.append(x)
        mask.update(range(off, off+4))

    def matches(candidate):
        return (all(i in mask or x == y for i,(x,y) in enumerate(zip(a,candidate,strict=True)))
                and all(dest(candidate,va,k) == v[0] for k,v in edges.items()))

    assert matches(b)
    for i in range(size):
        assert not matches(b[:i]+bytes([b[i]^1])+b[i+1:])
    print("raw equal",sum(x==y for x,y in zip(a,b)),"masked",len(mask),"mutants rejected",size)
    return resolved


start, = [x for x,(_,n) in symbols.items() if '6result13unwrap_failed' in n]
display, debug, template, panic = compare(start,0x1680c30,{
    35:(0x1687590,None),54:(0x1687260,None),65:(0x4304a5,None),78:(0x64df6b8,0x1680e80)})
assert read(template,6)==at(image,0x4304a5,6)==b"\xc0\x02: \xc0\0"
compare(display,0x1687590,{15:(0x64df720,0x167fa70)})
compare(debug,0x1687260,{})
compare(panic,0x1680e80,{40:(0x64e1f30,0x5c826c0)})
assert image.exact_fde(0x44681e0)[1]==0x4468b62
assert at(image,0x7d3212,43)==b"called `Result::unwrap()` on an `Err` value"
assert at(image,0x648c5d8,24)==struct.pack("<QQQ",0,8,8)
assert target_rel[0x648c5f0]==0x1457040
assert target_rel[0x64dfc18]==0x14566a0
assert target_rel[0x64df6a0]==0x1680c30
for call, slot, helper, err, loc, line, col, spill in [
    (0x4468379,0x64e0a18,0x15028f0,0x446887c,0x648b8c0,291,88,8),
    (0x4468700,0x64e0a18,0x15028f0,0x446887c,0x648b8c0,291,88,8),
    (0x44684dc,0x64e0a18,0x15028f0,0x44688e6,0x648b8f0,302,106,8),
    (0x446860a,0x64e0a58,0x1505de0,0x4468950,0x648b920,310,34,72)]:
    data=at(image,call,25 if line==302 else 15)
    block=at(image,err,42)
    print(hex(call),data.hex(),hex(err),block.hex())
    print(hex(helper),hex(loc),at(image,loc,24).hex(),hex(target_rel[loc]),line,col)
    assert target_rel[slot]==helper
    assert at(image,target_rel[loc],17)==b"db/src/db_home.rs"
    assert at(image,loc+8,16)==struct.pack("<QII",17,line,col)
    def valid(d,b):
        return (d[:2]==b"\xff\x15" and dest(d,call,2)==slot
                and d[-9:-4]==bytes.fromhex("4885c00f85") and dest(d,call,len(d)-4)==err
                and b[:5]==bytes.fromhex("48894424")+bytes([spill])
                and b[5:8]==bytes.fromhex("488d3d") and dest(b,err,8)==0x7d3212
                and b[12:15]==bytes.fromhex("488d0d") and dest(b,err,15)==0x648c5d8
                and b[19:22]==bytes.fromhex("4c8d05") and dest(b,err,22)==loc
                and b[26:31]==bytes.fromhex("488d5424")+bytes([spill])
                and b[31:38]==bytes.fromhex("be2b000000ff15") and dest(b,err,38)==0x64df6a0)
    assert valid(data,block)
    for k in (0,2,len(data)-5,len(data)-4):
        assert not valid(data[:k]+bytes([data[k]^1])+data[k+1:],block)
    for k in range(len(block)):
        assert not valid(data,block[:k]+bytes([block[k]^1])+block[k+1:])
    print("branch and operand mutants rejected",46)
