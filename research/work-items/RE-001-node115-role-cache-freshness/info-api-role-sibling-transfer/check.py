"""RE-012 #3921 compare both compiled siblings below the guard's leaf removal."""
from pathlib import Path
import sys
import struct

prior = Path(__file__).resolve().parent.parent / "info-api-role-singleton-remove"
sys.path.insert(0,str(prior))
from check import build, run, binding, compare, edge, record, frames, rel, elf, section, sha

for site,dest in [(0x1570c60,0x153aa70),(0x153ab71,0x156eeb0),(0x156eed2,0x149dfc0),
                  (0x149e0e3,0x149d550),(0x149e1bd,0x149d550)]:
    edge(site,"e8",dest)
record(frames,0x149d550,0x149dfb2)
edge(0x149dc6d,"488b05",0x64df568)
from check import text
if not (text(0x149dc74,2)==bytes.fromhex("ffd0")):
    raise AssertionError()
print("0x149dc74 ffd0 call through preceding memmove load")
binding(0x64df730,0x1680e60)
for slot,func in [(0x64df508,"memcpy@GLIBC_2.14"),(0x64df568,"memmove@GLIBC_2.2.5")]:
    row, = [r for r in rel.splitlines() if r.startswith(f"{slot:016x} ")]
    print(row)
    if not (row.split()[2]=="R_X86_64_GLOB_DAT" and row.split()[4]==func):
        raise AssertionError()

# Fixed destinations from the two target FDEs in instruction order.
cases = [
    ("left",0x1498950,0x1498be4,[0x149da28,0x149df16],
     [0x64df568,0x64df508]*2,
     [(0x45c118,0x63f83e0),(0x45c0be,0x63f83b0),(0x45c0f1,0x63f83c8),(0x45c061,0x63f8350)]),
    ("right",0x1499210,0x14994eb,[0x149da3f,0x149df35],
     [0x64df508,0x64df568]*2,
     [(0x45c118,0x63f8428),(0x45c140,0x63f83f8),(0x45c172,0x63f8410)])]


def proof(root):
    obj = build(root,prior/"unique.rs",2)
    rows = run("readelf","-rW",obj)
    fn, = [r.split()[-1] for r in run("nm",obj).splitlines() if "14remove_leaf_kv17h" in r]
    leaf, = [r for r in rows.split("\n\n") if r.startswith("Relocation section '.rela.text."+fn[:180])]
    print(fn,leaf.splitlines()[0])
    out = []
    data = {}
    for side,start,end,sites,moves,checks in cases:
        calls = [r for r in leaf.splitlines() if "bulk_steal_"+side in r]
        for site,line in zip(sites,calls,strict=True):
            print(line)
            edge(site,"e8",start)
            if not (line.split()[2]=="R_X86_64_PLT32" and line.endswith(" - 4")):
                raise AssertionError()
        name, = {line.split()[4] for line in calls}
        fields = rows.split("'.rela"+name+"'")[1].split("\n\n")[0].splitlines()[2:]
        expected = []
        for dest,row in zip(moves,fields[:4],strict=True):
            expected.append((int(row.split()[0],16),"GOTPCREL",
                             "memcpy" if dest==0x64df508 else "memmove",dest))
        for i,(msg,loc) in enumerate(checks):
            a,b,c = [line.split() for line in fields[4+i*3:7+i*3]]
            literal = section(obj,a[4],obj.parent)
            location = section(obj,b[4],obj.parent)
            print(side,hex(msg),len(literal),sha(literal),literal.hex(),literal)
            print(hex(loc),location.hex())
            if not (literal and literal==elf[msg:msg+len(literal)]):
                raise AssertionError()
            if not (data.setdefault(msg,literal)==literal):
                raise AssertionError()
            if not (len(location)==24 and location==elf[loc-8192:loc-8192+24]):
                raise AssertionError()
            binding(loc,0x4344f8)
            row, = rows.split("'.rela"+b[4]+"'")[1].split("\n\n")[0].splitlines()[2:]
            print(row)
            if not (row.split()[0:1]==["0000000000000000"] and row.split()[2:6]==[
                "R_X86_64_64","0000000000000000",".rodata.str1.1","+"]):
                raise AssertionError()
            offset = int(row.split()[-1],16)
            if not (struct.unpack_from("<Q",location,8)[0]==91):
                raise AssertionError()
            if not (section(obj,".rodata.str1.1",obj.parent)[offset:offset+91]==elf[0x4344f8:0x434553]):
                raise AssertionError()
            expected.extend([(int(a[0],16),"PC32",r"\.rodata\..*",msg),
                             (int(b[0],16),"PC32",r"\.data\.rel\.ro\..*",loc),
                             (int(c[0],16),"GOTPCREL",".*9panicking5panic",0x64df730)])
        out.append(compare(obj,name[6:],start,end,expected))
    for va,literal in sorted(data.items()):
        for i in range(len(literal)):
            bad = bytearray(literal)
            bad[i] ^= 1
            if not (bad != elf[va:va+len(literal)]):
                raise AssertionError()
    if not (data[0x45c0be]!=data[0x45c140] and data[0x45c0f1]!=data[0x45c172]):
        raise AssertionError()
    print("direction swap rejected, unique literal mutations",sum(map(len,data.values())))
    return out,data


one,two = map(proof,map(Path,sys.argv[1:]))
if not (one==two):
    raise AssertionError()
