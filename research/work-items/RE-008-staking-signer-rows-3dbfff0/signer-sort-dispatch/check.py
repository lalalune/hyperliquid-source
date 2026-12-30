"""Static #115 signer sort placements. Run with Python assertion checks enabled."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys

if not __debug__:
    raise RuntimeError("requires enabled assertions")
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
assert sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("target", sha(elf))
frames = {}
for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    start, end, size, section, fde, *_ = row.split()
    frames[int(start, 16)] = int(end, 16), int(fde, 16)

def va(a, n):
    for i in range(struct.unpack_from("<H", elf, 56)[0]):
        typ, _, off, addr, _, length = struct.unpack_from("<IIQQQQ", elf, 64+i*56)
        if typ == 1 and addr <= a and a+n <= addr+length:
            return elf[off+a-addr:off+a-addr+n]
    raise ValueError(hex(a))

def body(a):
    end, fde = frames[a]
    # #115 uses pcrel sdata4 for initial_location and a 32-bit range.
    delta, length = struct.unpack("<iI", va(fde+8, 8))
    assert fde+8+delta == a and length == end-a
    print("FDE", hex(fde), hex(a), hex(end), length)
    return va(a, length)

relative = {s:t for s,k,t in struct.iter_unpack("<QQq",elf[0x6be8:0x16a8b0]) if k==8}
def got(s, t):
    assert relative[s] == t
    print("RELATIVE",hex(s),hex(t))

imports = subprocess.check_output(["readelf","-Wr",node],text=True)
for slot,name in [(0x64dfb50,"memcmp@GLIBC_2.2.5"),(0x64df508,"memcpy@GLIBC_2.14")]:
    line, = [r for r in imports.splitlines() if r.startswith(f"{slot:016x} ")]
    assert "GLOB_DAT" in line and name in line
    print(line)
got(0x64e92c8,0x36f4e20)
got(0x64ea318,0x42cbe50)
got(0x64df4a0,0x635de30)
assert b"<_Unwind_Resume@plt>" in subprocess.check_output(
    ["objdump","-d","--start-address=0x63f0a50","--stop-address=0x63f0a60",node])

sections, refs = {}, {}
for obj in sorted(Path(sys.argv[1]).glob("p.*.o")):
    if not obj.name.startswith(("p.p.", "p.bridge.")):
        continue
    raw = obj.read_bytes()
    for line in subprocess.check_output(["objdump","-hr",obj],text=True).splitlines():
        fields = line.split()
        if len(fields)==7 and fields[0].isdigit():
            name = fields[1].removeprefix(".text.")
            off,n = int(fields[5],16),int(fields[2],16)
            sections[obj,name] = raw[off:off+n]
        elif line.startswith("RELOCATION RECORDS FOR ["):
            key = obj,line.split("[")[1].split("]")[0].removeprefix(".text.")
            refs[key] = []
        elif len(fields)==3 and fields[1].startswith("R_X86_64_"):
            off,kind,sym = fields
            refs[key].append((int(off,16),kind[9:],sym))

def find(name):
    key, = [k for k in sections if k[1] == name]
    return key

def child(key, part):
    sym, = [s for _,_,s in refs[key] if part in s]
    return find(sym.split("-")[0])

def compare(key, a, plan):
    target = body(a)
    raw = sections[key]
    print(key[1], "raw",sha(raw),raw.hex())
    print("target",sha(target),target.hex())
    assert len(raw)==len(target)
    placed = bytearray(raw)
    for (i,kind,sym),(expected,dest) in zip(refs[key],plan,strict=True):
        assert sym.endswith("-0x0000000000000004") and expected in sym
        assert kind in ("PLT32","GOTPCREL","PC32") and raw[i:i+4]==bytes(4)
        print(hex(i),kind,sym,hex(dest))
        struct.pack_into("<i",placed,i,dest-4-a-i)
    print("equal bytes raw / placed / size",sum(x==y for x,y in zip(raw,target)),
          sum(x==y for x,y in zip(placed,target)),len(raw))
    assert placed==target
    for i in (0,refs[key][0][0],refs[key][-1][0]-1):
        bad = bytearray(raw)
        if i == refs[key][0][0]:
            assert bad[i:i+4] == bytes(4)
        else:
            bad[i] ^= 1
        for (j,_,_),(_,dest) in zip(refs[key],plan,strict=True):
            struct.pack_into("<i",bad,j,dest + (i == j) - 4 - a - j)
        assert bad != target
    print("rejected entry and pre-relocation byte changes and wrong first referent")

root = child(find("owners"),"L1Map")
short = child(root,"insertion_sort_shift_left")
main = child(root,"driftsort_main")
drift = child(main,"drift4sort")
quick = find(
    next(s.split("-")[0] for _,_,s in refs[drift] if "quicksort9quicksort" in s))
cmp_slot = ("memcmp",0x64dfb50)
copy_slot = ("memcpy",0x64df508)
resume = ("_Unwind_Resume",0x63f0a50)
def dispatch():
    compare(root,0x3bcb9a0,[("SpecFromIter",0x3dbfff0),("dedup_by",0x3d99000),
        ("BTreeMap",0x388de40),("shrink_to",0x4563680),(short[1],0x436ca80),
        (main[1],0x64e92c8),("_rjem_sdallocx",0x64df4a0),resume])
    compare(short,0x436ca80,[cmp_slot])
    wrapper = body(0x36f4e20)
    print("wrapper target",wrapper.hex(),"source",sections[main].hex())
    print("wrapper extent mismatch",len(wrapper),len(sections[main]))
    assert (len(wrapper),len(sections[main]))==(276,295)
    assert wrapper[0xa7]==0xe8 and 0x36f4ecc+struct.unpack_from("<i",wrapper,0xa8)[0]==0x3e8e7a0
    q = quick[1],0x64ea318
    compare(drift,0x3e8e7a0,[q,cmp_slot,cmp_slot,cmp_slot,copy_slot,q,q,copy_slot,cmp_slot,cmp_slot,q])

if __name__=="__main__":
    dispatch()
