"""RE-001 notification landing pad and payload ownership."""
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
h = runpy.run_path(str(root.parent/"scope-release-5ce8660"/"replay.py"))
window, edge, slot, controls = [h[k] for k in ("window","edge","slot","controls")]
a, b = 0x5bb19f0, 0x5cf7b10
take = h["body"](a,0x5bb1a3f,"unwind")
dispose = h["body"](b,0x5cf7b97,"rsc")
h["body"](0x5cfc3e0,0x5cfc54e,"rsc")
edge(0x5ce83a2,0x5cfc3e0)
edge(0x5cfc4e5,0x64dfe88)
slot(0x64dfe88,a)
slot(0x64e7700,"_Unwind_DeleteException@GCC_3.0")
slot(0x64e7708,0x5c826e0)
slot(0x64df4a0,0x635de30)
edge(0x5cfc53b,b)
edge(0x5cfc543,0x63f0a50)
edge(0x5cfc548,0x64df4c0)
slot(0x64df4c0,0x1680cab)
for va,ops in [
    (0x5cfc4eb,["rbx, rax","r14, rdx"]),
    (0x5cfc532,["r15, rax","rdi, rbx","rsi, r14"]),
    (0x5cfc540,["rdi, r15"]),
]:
    for op in ops:
        i = next(h["md"].disasm(window(va,15),va))
        print(hex(va),i.bytes.hex(),i.mnemonic,i.op_str)
        if not ((i.mnemonic,i.op_str) == ("mov",op)):
            raise AssertionError()
        va += i.size
# Check the handler range and its second-panic edge in the caller LSDA.
def lsda(start,off,n):
    if not (f"{off:08x} " in next(l for l in h["frames"].splitlines() if f"pc={start:016x}.." in l)):
        raise AssertionError()
    f = h["target"].get_section_by_name(".eh_frame")["sh_addr"]+off+17
    if not (window(f-1,1)==b"\x04"):
        raise AssertionError()
    t = f+struct.unpack("<i",window(f,4))[0]
    print(hex(start),"LSDA",hex(t),window(t,n).hex())
    return window(t,n)

caller = lsda(0x5cfc3e0,0x72ed48,40)
if not (caller[10:22] == bytes.fromhex("ae021ed20200d5020be80201")):
    raise AssertionError()
for site in [0x5cfc51f,0x5cfc527]:
    if not (0x12e <= site-0x5cfc3e0 < 0x12e+30):
        raise AssertionError()
if not (0x5cfc3e0+0x12e+30 == 0x5cfc52c):
    raise AssertionError()
if not (0x5cfc3e0+0x152 == 0x5cfc532 and 0x5cfc3e0+0x168 == 0x5cfc548):
    raise AssertionError()
source = "../"+root.name+"/payload.rs"
obj = h["build"](source,["-Cforce-frame-pointers"])
raw = obj.get_section_by_name(".text.take").data()
placed = bytearray(raw)
rel = obj.get_section_by_name(".rela.text.take")
symbols = obj.get_section(rel["sh_link"])
for r,(pos,kind,name,dst) in zip(rel.iter_relocations(),[
        (25,2,"MARKER",0x93fcd3),(52,9,"release",0x64df4a0),
        (69,9,"delete",0x64e7700),(75,9,"foreign",0x64e7708)],strict=True):
    sym = symbols.get_symbol(r["r_info_sym"])
    if not ((r["r_offset"],r["r_info_type"],r["r_addend"]) == (pos,kind,-4)):
        raise AssertionError()
    if kind == 2:
        section = obj.get_section(sym["st_shndx"])
        if not (name in section.name and section.data()==window(dst,1)==b"\0"):
            raise AssertionError()
        i = next(h["md"].disasm(window(0x5bb1992,7),0x5bb1992))
        if not (i.mnemonic=="lea" and i.address+i.size+i.operands[1].mem.disp==dst):
            raise AssertionError()
        print("producer",hex(i.address),i.bytes.hex())
    else:
        if not (sym.name==name):
            raise AssertionError()
        edge(a+pos-2,dst)
    print(pos,kind,name,-4,hex(dst))
    struct.pack_into("<i",placed,pos,dst-a-pos-4)
print("take",raw.hex(),take.hex())
controls(placed,take)
print("raw",sum(x==y for x,y in zip(raw,take)),"placed",len(take),"masks 0")
obj = h["build"](source,["-Cllvm-args=-inline-cold-callsite-threshold=90"])
h["compare"](obj,"dispose",b,dispose,[(72,9,"release",0x64df4a0),
    (123,9,"release",0x64df4a0),(131,4,"_Unwind_Resume",0x63f0a50)])
controls(obj.get_section_by_name(".gcc_except_table.dispose").data(),lsda(b,0x72e0a0,12))
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"check"
    subprocess.run(["rustc","--edition=2021","--test","payload.rs","-o",exe],cwd=root,check=True)
    if not ("1 passed; 0 failed" in subprocess.check_output([exe],text=True)):
        raise AssertionError()
print("4 header cases, 1 null, 75 transfers passed")
