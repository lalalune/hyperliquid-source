"""Compare the guard removal's two checked root transitions, offline."""
import struct
import sys
from pathlib import Path

prior = Path(__file__).resolve().parent.parent / "info-api-role-singleton-remove"
sys.path.insert(0, str(prior))
from check import build, binding, run, sha, text, frames, record, edge, section, elf

edge(0x1570c60, "e8", 0x153aa70)
edge(0x153ab71, "e8", 0x156eeb0)
record(frames, 0x156eeb0, 0x156ef90)
edge(0x156eed2, "e8", 0x149dfc0)
record(frames, 0x149dfc0, 0x149e24d)
for call in [0x149e0e3, 0x149e1bd]:
    edge(call, "e8", 0x149d550)
record(frames, 0x149d550, 0x149dfb2)
for args in [(0x64df4a0,0x635de30),(0x64df830,0x1680c10),(0x64df730,0x1680e60)]:
    binding(*args)

base = 0x156eeb0
target = text(base,224)
print("target",sha(target),target.hex())
# Map only the region after the stack flag test through deallocation,
# and the two panic blocks. The intervening return uses different registers.
origin = base + 0x44 - 0x1da
spans = [(0x1da,0x212),(0x22e,0x258)]


def subset(blob):
    return b"".join(blob[a:b] for a,b in spans)


def validate(raw, dest):
    print(hex(dest),len(raw),sha(raw),raw.hex())
    if not (raw == elf[dest:dest+len(raw)]):
        raise AssertionError()
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (bad != elf[dest:dest+len(raw)]):
            raise AssertionError()
    print("rejected",len(raw))


def proof(root):
    obj = build(root, prior/"unique.rs", 2)
    rows = run("readelf","-rW",obj)
    call, = [r for r in rows.split("'.rela.text.release'")[1].split("\n\n")[0].splitlines()
             if "9remove_kv17h" in r]
    print(call)
    name = call.split()[4]
    if not (int(call.split()[0],16)==258 and "OccupiedEntry" in name):
        raise AssertionError()
    raw = section(obj,name,obj.parent)
    print("source",len(raw),sha(raw),raw.hex())
    if not (len(raw)==630):
        raise AssertionError()
    placed = bytearray(raw)
    fields = rows.split("'.rela"+name+"'")[1].split("\n\n")[0].splitlines()[2:]
    expected = [(0x20e,0x64df4a0,"_rjem_sdallocx"),(0x231,0x63feba0,None),
                (0x237,0x64df830,"13unwrap_failed"),(0x240,0x45c040,None),
                (0x247,0x63f8338,None),(0x252,0x64df730,"5panic")]
    for line,(off,dest,suffix) in zip(fields[2:8],expected,strict=True):
        print(line,"=>",hex(dest))
        at,_,kind,_,sym,sign,n = line.split()
        if not (int(at,16)==off and sign+n=="-4" and raw[off:off+4]==bytes(4)):
            raise AssertionError()
        struct.pack_into("<i",placed,off,dest-origin-off-4)
        if suffix:
            if not (kind=="R_X86_64_GOTPCREL" and sym.endswith(suffix)):
                raise AssertionError()
            continue
        if not (kind=="R_X86_64_PC32"):
            raise AssertionError()
        data = section(obj,sym,obj.parent)
        if dest==0x45c040:
            if not (data==b"assertion failed: self.height > 0"):
                raise AssertionError()
            validate(data,dest)
            continue
        validate(data,dest-8192)
        slot,length,line_no,col = struct.unpack("<QQII",data)
        path,ln,c = {0x63feba0:(0x430444,614,42),0x63f8338:(0x4344f8,618,9)}[dest]
        if not ((slot,line_no,col)==(0,ln,c)):
            raise AssertionError()
        binding(dest,path)
        row, = rows.split("'.rela"+sym+"'")[1].split("\n\n")[0].splitlines()[2:]
        print(row)
        if not (row.split()[2:6]==["R_X86_64_64","0000000000000000",".rodata.str1.1","+"]):
            raise AssertionError()
        if not (int(row.split()[0],16)==0):
            raise AssertionError()
        start = int(row.split()[-1],16)
        validate(section(obj,".rodata.str1.1",obj.parent)[start:start+length],path)
    ref = subset(bytes(base-origin)+target)
    print("raw/placed/total",sum(x==y for x,y in zip(subset(raw),ref)),len(ref),len(ref))
    if not (subset(placed)==ref):
        raise AssertionError()
    for i in range(len(ref)):
        bad = bytearray(ref)
        bad[i]^=1
        if not (bad!=subset(placed)):
            raise AssertionError()
    print("rejected",len(ref))
    # Distinguish both location operands even though their layouts coincide.
    for off,dest in [(0x231,0x63f8338),(0x247,0x63feba0)]:
        struct.pack_into("<i",placed,off,dest-origin-off-4)
    if not (subset(placed)!=ref):
        raise AssertionError()
    print("swapped panic sites rejected")
    return raw


left,right = map(proof,map(Path,sys.argv[1:]))
if not (left==right):
    raise AssertionError()
