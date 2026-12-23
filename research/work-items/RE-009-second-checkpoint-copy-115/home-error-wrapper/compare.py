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
    if len(f) == 7 and f[2] in ("R_X86_64_GOTPCREL", "R_X86_64_PC32", "R_X86_64_PLT32"):
        fields[int(f[0], 16)] = f


def dest(body, va, off):
    return va + off + 4 + struct.unpack_from("<i", body, off)[0]


def compare(src, va, edges):
    size, name = symbols[src]
    assert image.exact_fde(va)[1] == va + size
    a, b = read(src, size), at(image, va, size)
    print(name, hex(src), hex(va), size)
    print("body sha256",hashlib.sha256(a).hexdigest(),hashlib.sha256(b).hexdigest())
    print("source", a.hex())
    print("target", b.hex())
    assert {x-src for x in fields if src <= x < src+size} == set(edges)
    mask = set()
    resolved = []
    for off, (address, slot) in edges.items():
        f = fields[src + off]
        print("relocation", off, *f)
        x = dest(a, src, off)
        if f[4] == "_Unwind_Resume":
            assert f[2]=="R_X86_64_PLT32" and f[5:]==["-","4"]
            for file,addr in [(exe,x),("artifacts/node/115/hl-node",address)]:
                lines = subprocess.check_output(["objdump","-d","--start-address="+hex(addr),
                         "--stop-address="+hex(addr+6),file],text=True)
                assert "<_Unwind_Resume@plt>:" in lines
                print(lines.splitlines()[-2])
        elif slot:
            assert f[2] == "R_X86_64_GOTPCREL" and f[5:] == ["-", "4"]
            assert rel[x] == int(f[3],16) and target_rel[address] == slot
            x = rel[x]
        else:
            assert f[2] in ("R_X86_64_PC32","R_X86_64_PLT32")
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


entry, = [x for x, (_, name) in symbols.items() if name == "directory_failure"]
path, error, fmt, render, drop, cleanup, resume, panic = compare(entry,0x1500b90,{
    18:(0x15ebba0,None),40:(0x64df4b0,0x5ca84b0),52:(0x431532,None),
    62:(0x150d950,None),75:(0x150c590,None),97:(0x150c590,None),
    105:(0x63f0a50,None),111:(0x64df4c0,0x1680cab)})
assert drop==cleanup
pad, = compare(path,0x15ebba0,{15:(0x64df720,0x167fa70)})
for addr, fragment in [(pad,"3pad"),(drop,"drop_in_place"),(error,"5Error"),
                       (panic,"panic_in_cleanup"),(render,"render")]:
    assert fragment in symbols[addr][1],symbols[addr]
template=b"\x0censure_dirs \xc0\x02: \xc0\0"
assert read(fmt,len(template))==at(image,0x431532,len(template))==template
print("exact template",template.hex())
for a,b in [(drop,0x150c590),(error,0x5ca84b0),(render,0x150d950)]:
    print("unmatched helper",symbols[a],hex(b),image.exact_fde(b)[1]-b)
assert image.exact_fde(0x44681e0)[1]==0x4468b62
for pc,dst in [(0x44682d8,0x446897c),(0x4468984,0x1500b90)]:
    op=b"\x0f\x85" if pc==0x44682d8 else b"\xe8"
    raw=at(image,pc,len(op)+4)
    assert raw.startswith(op) and dest(raw,pc,len(op))==dst
    print(hex(pc),raw.hex(),hex(dst))
