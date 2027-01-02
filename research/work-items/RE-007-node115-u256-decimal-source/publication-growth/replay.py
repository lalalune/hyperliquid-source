"""RE-004 #3908. Trace the real Rust publication relocation chain."""
import hashlib
from pathlib import Path
import subprocess as sp
import tempfile
import elftools
from elftools.elf.elffile import ELFFile

p = Path(__file__).parent
src = Path("src/node115-u256-decimal-scale/src/lib.rs")
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
def sha(b):
    return hashlib.sha256(b).hexdigest()

assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", sha(data), "source", sha(src.read_bytes()), "pyelftools", elftools.__version__)
print(sp.check_output(["rustc","-Vv"],text=True).strip())
with node.open("rb") as f:
    text = ELFFile(f).get_section_by_name(".text")
    delta = text["sh_addr"] - text["sh_offset"]
    assert delta == 4096
frames = set(line.split("pc=")[-1] for line in sp.check_output(["readelf","-wf",node],text=True).splitlines())
def body(va,n):
    assert f"{va:016x}..{va+n:016x}" in frames
    return data[va-delta:va-delta+n]

dynamic = sp.check_output(["readelf","-Wr",node],text=True).splitlines()
for slot,symbol in [(0x64e5d18,"57fdd80"),(0x64e6950,"43bbc60"),(0x64df498,"141e264"),
                    (0x64df568,"memmove@GLIBC_2.2.5"),(0x64df508,"memcpy@GLIBC_2.14")]:
    line, = (l for l in dynamic if l.startswith(f"{slot:016x} "))
    print(line)
    assert line.split()[2:] == (["R_X86_64_GLOB_DAT","0000000000000000",symbol,"+","0"]
                                if "@" in symbol else ["R_X86_64_RELATIVE",symbol])
for va in (0x24bba70,0x57ee350):
    call = body(va,261)[0x29:0x2f]
    assert call[:2]==b"\xff\x15" and va+0x2f+int.from_bytes(call[2:],"little",signed=True)==0x64e5d18
    print(hex(va+0x29),call.hex(),"-> 64e5d18")

def build():
    with tempfile.TemporaryDirectory() as d:
        flags = ["rustc","--edition=2024","-O","-C","overflow-checks=yes","-C","codegen-units=16"]
        sp.run(flags+["--crate-type=rlib","--emit=obj","--out-dir",d,src],check=True)
        funcs = {}
        for obj in sorted(Path(d).glob("*.o")):
            with obj.open("rb") as f:
                elf = ELFFile(f)
                syms = elf.get_section_by_name(".symtab")
                for s in syms.iter_symbols():
                    if s["st_info"]["type"]!="STT_FUNC" or not isinstance(s["st_shndx"],int):
                        continue
                    if not any(k in s.name for k in ["Publications7publish","10insert_mut","4grow17","8grow_one","11finish_grow"]):
                        continue
                    sec = elf.get_section(s["st_shndx"])
                    assert s["st_value"]==0 and s["st_size"]==len(sec.data())
                    rel = elf.get_section_by_name(".rela"+sec.name)
                    funcs[s.name] = sec.data(),[(r["r_offset"],r["r_info_type"],
                        syms.get_symbol(r["r_info_sym"]).name,r["r_addend"]) for r in rel.iter_relocations()]
        exe = Path(d)/"full"
        sp.run(flags+[p/"full.rs","-o",exe],check=True)
        print(sp.check_output([exe],text=True).strip())
        return funcs

funcs = build()
assert funcs == build()
name, = (s for s in funcs if "Publications7publish" in s)
chain = []
for part in ("10insert_mut","4grow17","8grow_one","11finish_grow",None):
    code,fixes = funcs[name]
    print(name,len(code),sha(code))
    chain.append((code,fixes))
    if part:
        edge, = (r for r in fixes if part in r[2])
        print(edge)
        name = edge[2]
assert [len(c) for c,_ in chain[1:]] == [227,155,100,175]
for idx,va,size,placements in [
        (2,0x57fdd80,155,[(13,9,"8grow_one",0x64e6950),(110,9,"memmove",0x64df568),(151,9,"memcpy",0x64df508)]),
        (3,0x43bbc60,100,[(54,4,"11finish_grow",0x43bd550),(96,9,"12handle_error",0x64df498)])]:
    target = body(va,size)
    code,fixes = chain[idx]
    print(hex(va),sha(target),target.hex())
    print("object",code.hex())
    linked = bytearray(code)
    for (off,kind,symbol,add),(pos,typ,key,dst) in zip(fixes,placements,strict=True):
        print(off,kind,symbol,add,hex(dst))
        assert (off,kind,add)==(pos,typ,-4) and key in symbol and code[off:off+4]==bytes(4)
        linked[off:off+4]=(dst+add-va-off).to_bytes(4,"little",signed=True)
    assert linked==target
    for i in range(size):
        linked[i]^=1
        assert linked!=target
        linked[i]^=1
    for off,_,_,dst in placements:
        bad = linked.copy()
        bad[off:off+4]=(dst+8-4-va-off).to_bytes(4,"little",signed=True)
        assert bad!=target
    print("raw",sum(a==b for a,b in zip(code,target)),"resolved",size,"byte mutations rejected",size,"wrong destinations rejected",len(fixes))
print("unmatched insert",len(chain[1][0]),"vs",len(body(0x24bba70,261)),
      "finish_grow",len(chain[4][0]),"vs",len(body(0x43bd550,233)))
