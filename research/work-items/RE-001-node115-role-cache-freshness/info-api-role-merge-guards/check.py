"""RE-012 #3921 guard removal diagnostics, static object comparison."""
from pathlib import Path
import struct
import sys

prior = Path(__file__).resolve().parent.parent / "info-api-role-singleton-remove"
sys.path.insert(0, str(prior))
from check import binding, build, edge, elf, frames, record, run, section, sha, text

for site, dest in [(0x1570c60, 0x153aa70), (0x153ab71, 0x156eeb0),
                   (0x156eed2, 0x149dfc0), (0x149e0e3, 0x149d550), (0x149e1bd, 0x149d550)]:
    edge(site, "e8", dest)
record(frames, 0x149d550, 0x149dfb2)
for site, op, dest in [(0x149d679,"0f87",0x149da03), (0x149d9fd,"0f86",0x149d67f),
                       (0x149d69d,"0f83",0x149df75), (0x149da16,"e9",0x149df88),
                       (0x149d97e,"0f84",0x149df5a), (0x149db9a,"0f84",0x149df5a)]:
    edge(site, op, dest)
for va, code in [(0x149d676,"4839d5"), (0x149d9fa,"4839d5"),
                 (0x149d68e,"450fb7e14a8d0c2748ffc14883f90c"),
                 (0x149d976,"6683bb1201000000"), (0x149db97,"6685d2")]:
    if not (text(va,len(code)//2).hex() == code):
        raise AssertionError()
    print(hex(va),code)
binding(0x64df730,0x1680e60)
binding(0x64df6b8,0x1680e80)


def proof(root):
    obj = build(root,prior/"unique.rs",2)
    rows = run("readelf","-rW",obj)
    def refs(name):
        group, = [g for g in rows.split("\n\n") if g.startswith("Relocation section '.rela"+name[:190])]
        return {int(r.split()[0],16):r.split() for r in group.splitlines()[2:]}

    leaf, = [r.split()[-1] for r in run("nm",obj).splitlines() if "14remove_leaf_kv17h" in r]
    leaf = ".text."+leaf
    call = refs(leaf)[0x199]
    print(call)
    merge = call[4]
    if not ("merge_tracking_child_edge" in merge and call[2]=="R_X86_64_PLT32"):
        raise AssertionError()
    out = []
    for name,pos,msg,size,loc,load,ptr,arg,site in [
        (merge,0x35a,0x45c19a,142,0x63f8440,0x149da0f,0x149da03,0x149da0a,0x149df88),
        (merge,0x373,0x45c228,42,0x63f8458,0x149df81,0x149df75,0x149df7c,0x149df88),
        (leaf,0x720,0x45c003,61,0x63f8320,0x149df5a,0x149df61,0x149df68,0x149df6d)]:
        raw = section(obj,name,obj.parent)
        print(name,len(raw),sha(raw),raw[pos:pos+25].hex())
        if not (len(raw)==(1885 if name==leaf else 933)):
            raise AssertionError()
        fmt = name==leaf
        slot = 0x64df6b8 if fmt else 0x64df730
        fields = refs(name)
        a,b,c = [fields[pos+i] for i in (3,10,21)]
        for r in (a,b,c):
            print(r)
            if not (r[5:]==["-","4"]):
                raise AssertionError()
        if not (a[2]==b[2]=="R_X86_64_PC32" and c[2]=="R_X86_64_GOTPCREL"):
            raise AssertionError()
        if not (c[4].endswith("9panic_fmt" if fmt else "5panic")):
            raise AssertionError()
        literal = section(obj,a[4],obj.parent)
        location = section(obj,b[4],obj.parent)
        print(hex(msg),size,sha(literal),literal.hex(),literal)
        print(hex(loc),location.hex())
        if not (len(literal)==size and literal==elf[msg:msg+size]):
            raise AssertionError()
        if not (len(location)==24 and location==elf[loc-8192:loc-8192+24]):
            raise AssertionError()
        path, = refs(b[4]).values()
        print(path)
        if not (int(path[0],16)==0 and path[2]=="R_X86_64_64" and path[4:6]==[".rodata.str1.1","+"]):
            raise AssertionError()
        off = int(path[6],16)
        if not (struct.unpack_from("<Q",location,8)[0]==91):
            raise AssertionError()
        if not (section(obj,path[4],obj.parent)[off:off+91]==elf[0x4344f8:0x434553]):
            raise AssertionError()
        binding(loc,0x4344f8)
        edge(load,"488d3d",msg)
        edge(ptr,"488d15",loc)
        edge(site,"ff15",slot)
        imm = b"\xbe"+struct.pack("<I",2*size+1 if fmt else size)
        if not (text(arg,5)==raw[pos+14:pos+19]==imm):
            raise AssertionError()
        print(hex(arg),imm.hex())
        if fmt:
            placed = bytearray(raw[pos:pos+25])
            for i,dest in [(3,msg),(10,loc),(21,slot)]:
                struct.pack_into("<i",placed,i,dest-load-i-4)
            if not (placed==text(load,25)):
                raise AssertionError()
            print("empty node placed",placed.hex(),"raw equal",sum(x==y for x,y in zip(raw[pos:],placed)))
        for i in range(size):
            bad = bytearray(literal)
            bad[i] ^= 1
            if not (bad!=elf[msg:msg+size]):
                raise AssertionError()
        if not (literal!=elf[msg+1:msg+1+size]):
            raise AssertionError()
        out.append((literal,location))
    print("rejected 245 literal mutations and three shifted starts")
    return out


one,two = map(proof,map(Path,sys.argv[1:]))
if not (one==two):
    raise AssertionError()
