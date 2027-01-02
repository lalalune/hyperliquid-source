"""RE-004 #3908. Verify the out-of-bounds edges of both dated insertions."""
from pathlib import Path
import hashlib
import io
import struct
import subprocess as sp
import tempfile
from elftools.elf.elffile import ELFFile

node = Path("artifacts/node/115/hl-node")
src = Path("src/node115-u256-decimal-scale/src/lib.rs")
def sha(b):
    return hashlib.sha256(b).hexdigest()

def output(*args):
    return sp.check_output(args,text=True).strip()

data = node.read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("#115",sha(data),"source",sha(src.read_bytes()),output("rustc","-Vv"))
target = ELFFile(io.BytesIO(data))
frames = set(s.split("pc=")[-1] for s in output("readelf","-wf",node).splitlines())
def read(section,va,n):
    sec = target.get_section_by_name(section)
    off = va-sec["sh_addr"]
    assert 0<=off<=sec["sh_size"]-n
    if section==".text":
        assert f"{va:016x}..{va+n:016x}" in frames
    start = sec["sh_offset"]+off
    raw = data[start:start+n]
    print(section,hex(va),hex(start),n,sha(raw),raw.hex())
    return raw

relocs = output("readelf","-Wr",node).splitlines()
def relative(slot,dest):
    line, = (s for s in relocs if s.startswith(f"{slot:016x} "))
    assert line.split()[2:]==["R_X86_64_RELATIVE",f"{dest:x}"]
    print(line)

def sections(elf,keys):
    table = elf.get_section_by_name(".symtab")
    for s in table.iter_symbols():
        if not isinstance(s["st_shndx"],int) or not any(k in s.name for k in keys):
            continue
        sec = elf.get_section(s["st_shndx"])
        if s["st_info"]["type"] not in ("STT_FUNC","STT_OBJECT"):
            continue
        if s["st_value"]!=0 or s["st_size"]!=sec["sh_size"]:
            continue
        rela = elf.get_section_by_name(".rela"+sec.name)
        fixes = [] if rela is None else [(r["r_offset"],r["r_info_type"],
            table.get_symbol(r["r_info_sym"]).name,r["r_addend"]) for r in rela.iter_relocations()]
        yield s.name,(sec.data(),fixes)

def build():
    with tempfile.TemporaryDirectory() as tmp:
        sp.run(["rustc","--edition=2024","-O","-C","overflow-checks=yes","-C","codegen-units=16",
                "--crate-type=rlib","--emit=obj","--out-dir",tmp,src],check=True)
        objects = {}
        for obj in sorted(Path(tmp).glob("*.o")):
            with obj.open("rb") as f:
                objects.update(sections(ELFFile(f),["Publications7publish","10insert_mut","anon."]))
        pub, = (v for k,v in objects.items() if "Publications7publish" in k)
        insert, = (r[2] for r in pub[1] if "10insert_mut" in r[2])
        code,fixes = objects[insert]
        msg,loc,panic = fixes[-3:]
        record,links = objects[loc[2]]
        (off,typ,path,add), = links
        assert (off,typ,add)==(0,1,0)
        return insert,code,fixes,objects[msg[2]][0],record,links,objects[path][0]

result = build()
assert result==build()
name,code,fixes,msg,record,links,path = result
print(name,len(code),code.hex(),fixes)
print("data",msg,record.hex(),links,path)
assert len(code)==227 and msg==b"index out of bounds"
assert record==struct.pack("<QQII",0,94,2431,9)
assert len(path)==95 and path.endswith(b"/vec_deque/mod.rs\0")
assert [(o,t,a) for o,t,_,a in fixes]==[(40,9,-4),(132,4,-4),(205,2,-4),(212,2,-4),(223,9,-4)]
assert "9wrap_copy" in fixes[1][2]
panic = fixes[-1][2]
assert panic.endswith("9panic_fmt")
archive, = sorted(Path(output("rustc","--print","target-libdir")).glob("libcore-*.rlib"))
member, = (s for s in output("ar","t",archive).splitlines() if s.endswith(".o"))
raw = sp.check_output(["ar","p",archive,member])
print(archive.name,sha(archive.read_bytes()),member,sha(raw))
(core_name,(core,edges)), = sections(ELFFile(io.BytesIO(raw)),[panic])
assert core_name==panic and len(core)==44
assert edges==[(40,9,"_RNvCsfLfy6EI15iL_7___rustc17rust_begin_unwind",-4)]
print(core_name,core.hex(),edges)

def place(blob,base,fields,expected):
    linked = bytearray(blob)
    for off,dest in fields:
        assert blob[off:off+4]==bytes(4)
        linked[off:off+4]=(dest-base-off-4).to_bytes(4,"little",signed=True)
    assert linked==expected
    for j in range(len(blob)):
        linked[j]^=1
        assert linked!=expected
        linked[j]^=1
    print(hex(base),"raw",sum(a==b for a,b in zip(blob,expected)),"placed",len(blob),"rejected",len(blob))

relative(0x64df6b8,0x1680e80)
relative(0x64e1f30,0x5c826c0)
place(core,0x1680e80,[(40,0x64e1f30)],read(".text",0x1680e80,44))
assert path==read(".rodata",0x44f0e9,95)
for va,string,location,wrap in [(0x24bba70,0x5ef172,0x6431578,0x24de8f0),
                                (0x57ee350,0x9364bb,0x64b0cf0,0x580fa10)]:
    body = read(".text",va,261)
    assert body[8:17]==bytes.fromhex("4c8b47184c39c60f87")
    assert 21+struct.unpack_from("<i",body,17)[0]==236
    for pos in (0x71,0xa2):
        assert body[pos]==0xe8 and va+pos+5+struct.unpack_from("<i",body,pos+1)[0]==wrap
    assert msg==read(".rodata",string,19)
    assert record==read(".data.rel.ro",location,24)
    relative(location,0x44f0e9)
    assert code[202+14:202+19]==b"\xbe"+struct.pack("<I",2*len(msg)+1)
    place(code[202:],va+236,[(3,string),(10,location),(21,0x64df6b8)],body[236:])
    other = 0x6431578 if location==0x64b0cf0 else 0x64b0cf0
    try:
        place(code[202:],va+236,[(3,string),(10,other),(21,0x64df6b8)],body[236:])
    except AssertionError:
        print("equal-content location swap rejected",hex(other))
    else:
        raise AssertionError("wrong location accepted")

with tempfile.TemporaryDirectory() as tmp:
    probe = Path(__file__).with_name("bounds.rs")
    exe = Path(tmp)/"bounds"
    sp.run(["rustc","--edition=2024","-O","-C","overflow-checks=yes","-C","codegen-units=16",
            probe,"-o",exe],check=True)
    print(output(exe))
