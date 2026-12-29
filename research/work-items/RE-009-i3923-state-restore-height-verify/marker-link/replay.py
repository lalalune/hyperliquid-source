"""Compare complete ThinLTO marker debug functions using retained ELF relocations."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, "tools")
import re16_path_loader115 as elf

packet = Path(__file__).parent
probe = (packet.parent / "marker/probe.rs").resolve().relative_to(Path.cwd())
sha = lambda data: hashlib.sha256(data).hexdigest()
target = elf.mat.Image(elf.BINARY.read_bytes())
assert sha(target.data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(sha(target.data), sys.version.split()[0])
for path in (probe, Path("src/node115-abci/src/state/restore.rs")):
    print(path.name, sha(path.read_bytes()))

# Layout from the marker packet, wave20-num-fmt-link and registered core functions.
marker, signed, unsigned = 0x5c3e4f0, 0x5c3eac0, 0x5c3ec00
sizes = {marker: 1478, signed: 320, unsigned: 304}
table = 0x943edc
vtable = 0x64078f8
methods = {0x1686bd0:"write_str", 0x1686b70:"write_char", 0x168aa10:"write_fmt",
           0x167e9d0:"pad_integral"}
caller = 0x5c3ee30
bounds = elf.mat.fde_rows(target, [*sizes, *methods, caller])
edge = target.code(0x5c3eec8,7)
assert bounds[caller] == (caller,0x5c3eff6)
assert edge[:3] == bytes.fromhex("488d05")
assert 0x5c3eecf+struct.unpack_from("<i",edge,3)[0] == marker
print("parent FDE",bounds[caller],"0x5c3eec8",edge.hex(),hex(marker))
registry = Path("research/byte-windows.json").read_text(encoding="utf-8")
for addr, name in methods.items():
    at = registry.index('"start":'+str(addr)+',')
    record = json.JSONDecoder().raw_decode(registry,registry.rindex('{"id":',0,at))[0]
    assert name in record["label"] and record["end"] == bounds[addr][1]
    assert sha(target.code(addr,record["end"]-addr)) == record["target_body_sha256"]
    print(hex(addr), record["id"], record["target_body_sha256"])
del registry

literals = {b"(":0x46e7c4, b")":0x46e84d, b"(\n":0x46e7c5, b",\n":0x46e7c2,
            b"Bin8":0x45a160, b"Ext8":0x45a164, b"Null":0x459e3c, b"True":0x459ff8,
            b"Reserved":0x459bc8, b"FixArray":0x458f58, b"Str8":0x459ecc,
            b"FixExt16":0x458d30, b"0123456789abcdef":0x455d40,
            b"0123456789ABCDEF":0x450b60, b"0x":0x4790cd,
            b"".join(b"%02d"%n for n in range(100)):0x46ea12}
cursor = 0x944298
for name in (b"FixPos FixNeg FixMap FixStr False Bin16 Bin32 Ext16 Ext32 F32 F64 U8 U16 U32 "
             b"U64 I8 I16 I32 I64 FixExt1 FixExt2 FixExt4 FixExt8 Str16 Str32 Array16 Array32 Map16 Map32").split():
    literals[name] = cursor
    cursor += len(name)
assert cursor == 0x944323
for literal, addr in literals.items():
    assert target.read(addr,len(literal)) == literal

def build(exe):
    args = ["rustc","+1.95.0","--edition=2024","-O","-C","lto=thin","-C","codegen-units=1",
            "-C","link-arg=-Wl,--emit-relocs",str(probe),"-o",str(exe)]
    sp.run(args,check=True)
    return exe.read_bytes()

def output(*args):
    return sp.check_output(args,text=True)

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"probe"
    first = build(exe)
    second = build(exe)
    assert first == second
    print("two identical builds")
    print(output("readelf","-p",".comment",exe))
    nm = output("nm","-S","-C",exe)
    rel = output("readelf","-Wr",exe)
source = elf.mat.Image(first,False)
symbols = {}
for line in nm.splitlines():
    fields = line.split(None,3)
    if len(fields)==4 and fields[2] in ("t","T"):
        symbols[int(fields[0],16)] = (int(fields[1],16),fields[3])
places = {}
for addr, size in sizes.items():
    start, = [a for a,(n,label) in symbols.items()
              if label=="<&T as core::fmt::Debug>::fmt" and n==size]
    places[start] = addr
    assert bounds[addr]==(addr,addr+size)
assert elf.mat.fde_rows(source,places)=={s:(s,s+sizes[t]) for s,t in places.items()}

def relocs(section):
    rows = rel.split("'.rela."+section+"'")[1].split("Relocation section")[0]
    return {int(line.split()[0],16):line.strip() for line in rows.splitlines() if "R_X86_" in line}

def check_method(slot,dest):
    sa,ta = source.relative[slot],target.relative[dest]
    n,label = symbols[sa]
    assert label.endswith("::"+methods[ta]) and n==bounds[ta][1]-ta
    print("method",hex(slot),hex(sa),label,hex(dest),hex(ta),n)

def check_table(src,base):
    raw = source.read(src,900)
    print("raw table",raw.hex())
    rows = relocs("rodata")
    linked = bytearray()
    for off in range(0,900,4):
        row = rows[src+off]
        assert "R_X86_64_PC32" in row and ".text" in row
        delta = src+struct.unpack_from("<i",raw,off)[0]-base
        assert 0<=delta<sizes[marker]
        linked.extend(struct.pack("<i",marker+delta-table))
        print("table",off//4,row,hex(marker+delta))
    assert linked==target.read(table,900)
    print("placed table",sha(linked))
    linked[0]^=1
    assert linked!=target.read(table,900)
    print("table corruption rejected")

rows = relocs("text")
bodies = bytearray()
report = []
seen = set()
for start,addr in places.items():
    n = sizes[addr]
    raw = source.code(start,n)
    original = target.code(addr,n)
    placed = bytearray(raw)
    print("FDE",hex(start),hex(addr),n,"raw",raw.hex())
    fields = []
    for site,row in rows.items():
        off = site-start
        if not 0<=off<n:
            continue
        kind = row.split()[2]
        ref = site+4+struct.unpack_from("<i",raw,off)[0]
        if kind=="R_X86_64_PLT32":
            dest = places[ref]
            assert dest in (signed,unsigned)
        elif kind=="R_X86_64_GOTPCREL":
            assert "pad_integral" in row
            dest = 0x64dfa00
            check_method(ref,dest)
        else:
            assert kind=="R_X86_64_PC32"
            if addr==marker and off==0x19:
                check_table(ref,start)
                dest = table
            elif source.section_of(ref)[0]==".data.rel.ro":
                dest = vtable
                assert source.read(ref,24)==target.read(dest,24)==struct.pack("<3Q",0,24,8)
                for k in (24,32,40):
                    check_method(ref+k,dest+k)
            else:
                assert source.section_of(ref)[0]==".rodata"
                lit = max((b for b in literals if source.read(ref,len(b))==b),key=len)
                dest = literals[lit]
                seen.add(lit)
                print("literal",lit)
        print(row,hex(ref),"->",hex(dest))
        fields.append([off,kind,ref,dest])
        struct.pack_into("<i",placed,off,dest-(addr+off+4))
    eq = sum(x==y for x,y in zip(raw,original))
    diff = [k for k in range(n) if placed[k]!=original[k]]
    print(hex(addr),"raw equal",eq,"placed equal",n-len(diff),"differences",diff)
    assert not diff
    report.append(dict(start=addr,end=addr+n,source_va=start,offset=len(bodies),length=n,
                       raw_equal=eq,placed_equal=n,raw_sha256=sha(raw),placed_sha256=sha(placed),
                       target_sha256=sha(original),fields=fields))
    bodies.extend(placed)
    if addr == marker:
        # Re-link one real call against the opposite signedness.
        off, _, _, dest = next(f for f in fields if f[3] == signed)
        mutant = placed.copy()
        struct.pack_into("<i", mutant, off, unsigned-(addr+off+4))
        assert mutant != original
        print("signed -> unsigned call substitution rejected", hex(addr+off))
    for offset in (0,fields[0][0]):
        mutant = placed.copy()
        mutant[offset]^=1
        assert mutant!=original
        print("corruption rejected",hex(addr+offset))
assert seen==set(literals)
for name,data in [("placed.bin",bodies),("results.json",(json.dumps(report,indent=2)+"\n").encode())]:
    path = packet/name
    if "--save" in sys.argv:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(name,sha(data))
