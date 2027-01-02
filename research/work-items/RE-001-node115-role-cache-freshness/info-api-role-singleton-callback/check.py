"""RE-012. Compare one callback and all three same-object callees."""
import re
import struct
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"info-api-role-singleton-remove"))
from check import build, compare, binding, frames, record, edge, cfi, sha, text, elf, section, run

base = 0x1570bf0
tf = record(frames, base, 0x1570d4b)
p = 0xca6ed8 + int(tf.split()[0], 16) + 17
if not (elf[p-1] == 4 and p + struct.unpack_from("<i", elf, p)[0] == 0x17b050):
    raise AssertionError()
target = text(base, 347)
print("target", sha(target), target.hex(), cfi(tf))
for site in (0x4e50dc4, 0x4e514a7):
    edge(site, "ff15", 0x64e10a0)
for slot, dest in [(0x64e10a0, base), (0x64df720, 0x167fa70), (0x64df6e8, 0x141e3a0),
                   (0x64e01f8, 0x5bb59d0), (0x64e0f38, 0x5bb5650), (0x64df6b8, 0x1680e80),
                   (0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab), (0x63fe408, 0x440ef8)]:
    binding(slot, dest)
edge(0x63f0a50, "ff25", 0x64ee178)
location = elf[0x63fc408:0x63fc420]
path = elf[0x440ef8:0x440ef8+25]
print("location", location.hex(), path)
if not (struct.unpack("<QQII", location) == (0,25,46,13) and path == b"base/src/singleton_set.rs"):
    raise AssertionError()
reg = (r"\.bss\._ZN5guard3REG17h[0-9a-f]{16}E", 0x64ffe60)
free = ("_rjem_sdallocx", 0x64df4a0)
unlock = ("unlock", 0x64e0f38)
expected = [
    (0x24, r"\.text\._ZN62_.*Printed.*Display.*3fmt17h.*", 0x15ebba0),
    (0x3f, r"\.Lanon\..*", 0x440f12), (0x4f, ".*12format_inner", 0x64df6e8),
    (0x5b,*reg), (0x64,*reg), (0x71,r"\.text\._ZN5guard6remove17h.*",0x153aa70),
    (0x7f,*reg), (0xa1,*free), (0xae,*reg), (0xb9,"acquire",0x64e01f8),
    (0xc2,*reg), (0xca,*unlock), (0xdc,r"\.text\._ZN62_.*Printed.*Display.*3fmt17h.*",0x155c6e0),
    (0xe8,r"\.Lanon\..*",0x44f190), (0xef,r"\.data\.rel\.ro\.\.Lanon\..*",0x63fe408),
    (0xfa,".*9panic_fmt",0x64df6b8), (0x103,*reg), (0x10b,*unlock),
    (0x11c,*reg), (0x125,*reg), (0x12d,*unlock), (0x135,".*16panic_in_cleanup",0x64df4c0),
    (0x14f,*free), (0x157,"_Unwind_Resume",0x63f0a50)]
copies = []
for root in map(Path, sys.argv[1:]):
    obj = build(root, here/"guard.rs", 2)
    raw = section(obj, ".text.release", obj.parent)
    lsda = section(obj, ".gcc_except_table.release", obj.parent)
    print("raw", sha(raw), raw.hex(), "LSDA", lsda.hex())
    if not (len(lsda) == 40 and lsda == elf[0x17b050:0x17b078]):
        raise AssertionError()
    syms = run("readelf","-sW",obj).splitlines()
    sym, = [s for s in syms if s.endswith(" release")]
    print(sym)
    if not (sym.split()[1:4] == ["0000000000000000","347","FUNC"]):
        raise AssertionError()
    sf = record(run("readelf","-wf",obj),0,347)
    if not (cfi(sf) == cfi(tf)):
        raise AssertionError()
    rows = run("readelf","-rW",obj)
    for delta, ref in [(8,".text.release"),(17,".gcc_except_table.release")]:
        row, = [s for s in rows.splitlines() if s.endswith(" "+ref+" + 0")]
        print(row)
        if not (int(row.split()[0],16) == int(sf.split()[0],16)+delta):
            raise AssertionError()
    fields = rows.split("'.rela.text.release'")[1].split("\n\n")[0].splitlines()[2:]
    placed = bytearray(raw)
    names = {}
    for line, (offset,pattern,dest) in zip(fields,expected,strict=True):
        at, _, typ, value, name, sign, add = line.split()
        print(line, "=>",hex(dest))
        kind = "PLT32" if offset in (0x71,0x157) else "PC32" if name.startswith(".") else "GOTPCREL"
        if not (typ == "R_X86_64_"+kind and int(at,16) == offset and re.fullmatch(pattern,name)):
            raise AssertionError()
        if not (sign+add == ("+4" if offset==0x64 else "-4") and not any(raw[offset:offset+4])):
            raise AssertionError()
        struct.pack_into("<i",placed,offset,dest+int(sign+add)-base-offset)
        names[offset] = name
        if offset in (0x3f,0xe8):
            literal = b"\xc0\x02::\xc0\0" if offset==0x3f else b"\x19Singleton never created: \xc0\0"
            index = int(value,16)
            pool = section(obj,".rodata.str1.1",obj.parent)
            print("template",hex(dest),literal.hex())
            if not (pool[index:index+len(literal)] == literal == elf[dest:dest+len(literal)]):
                raise AssertionError()
    if not (len({names[i] for i,_,d in expected if d==reg[1]}) == 1):
        raise AssertionError()
    print("placed",sha(placed),placed.hex(),"raw/placed/total",sum(a==b for a,b in zip(raw,target)),347,347)
    if not (placed == target):
        raise AssertionError()
    for i in range(347):
        bad = placed.copy()
        bad[i] ^= 1
        if not (bad != target):
            raise AssertionError()
    print("347 corruptions rejected")
    fmts = []
    for pos,va,n in [(0x24,0x15ebba0,19),(0xdc,0x155c6e0,20)]:
        fmts.append(compare(obj,names[pos][6:],va,va+n,[(n-4,"GOTPCREL",".*9Formatter3pad",0x64df720)]))
    removal = compare(obj,names[0x71][6:],0x153aa70,0x153abaa,[
        (128,"GOTPCREL","memcmp",0x64dfb50),
        (258,"PLT32",r"\.text\..*OccupiedEntry.*9remove_kv17h.*",0x156eeb0),
        (286,"GOTPCREL","_rjem_sdallocx",0x64df4a0)])
    copies.append((raw,lsda,fmts,removal))
if not (len(copies)==2 and copies[0]==copies[1]):
    raise AssertionError()

for root in map(Path,sys.argv[1:]):
    src = here/"guard.rs"
    negative = root/"guard/guard.rs"
    negative.write_text(src.read_text().replace("join(g.group, g.value.as_str())",
                                                "join(g.value.as_str(), g.group)"))
    altered = build(root, negative, 2)
    wrong = section(altered, ".text.release", altered.parent)
    print("reversed group/value", len(wrong), sha(wrong), wrong.hex())
    if not (wrong[:0x21] != copies[0][0][:0x21]):
        raise AssertionError()
    loc = section(root/"guard/opt2.o",names[0xef],root/"guard")
    print("source location (not placed)",loc.hex())
    if not (loc != location):
        raise AssertionError()
