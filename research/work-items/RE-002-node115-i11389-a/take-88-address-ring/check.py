"""RE-002 #11389. Resolve the five VecDeque comparisons via the dynamic table."""
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
h = runpy.run_path(str(here.parent / "sort-scratch-88/check.py"))
body = h["inputs"]()
va, slot = 0x2ee0350, 0x64dfb50
target = body(va,455)
outer = body(0x2f10640,1127)
ins = {i.address:i for i in h["md"].disasm(outer,0x2f10640)}
for addr, op in [(0x2f1066b,"rbx, qword ptr [rsi + 0xf8]"),
                 (0x2f1075a,"rdi, [r15 + 0xf8]"), (0x2f10761,"rsi, r12"),
                 (0x2f10764,hex(va)), (0x2f10769,"al, 1"), (0x2f1076b,"0x2f107e5"),
                 (0x2f1076d,"rdx, qword ptr [r15 + 0x110]"),
                 (0x2f10790,"rcx, rdx, 0x68"), (0x2f10798,"r13, 0x18"),
                 (0x2f1079c,"rax, qword ptr [r13 + 0x18]")]:
    i = ins[addr]
    print(hex(addr),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.op_str == op
listing = subprocess.check_output(["readelf","-Wr",
                                  "artifacts/node/115/hl-node"],text=True)
binding, = [l.split() for l in listing.splitlines() if l.startswith(f"{slot:016x} ")]
print(binding)
assert binding[2]=="R_X86_64_GLOB_DAT" and binding[4:]==["memcmp@GLIBC_2.2.5","+","0"]
src = (here/"ring.rs").read_text(encoding="utf-8")

def build(source):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp,"ring.rs").write_text(source, encoding="utf-8")
        cmd = "rustc +1.95.0 -O -Coverflow-checks=yes --crate-type=lib --emit=obj ring.rs"
        subprocess.run(cmd.split(),cwd=tmp,check=True)
        obj = Path(tmp,"ring.o")
        print(cmd,h["sha"](source.encode()),h["sha"](obj.read_bytes()))
        return h["extract"](obj,"^locate$")["locate"]

raw, rel = build(src)
assert (raw,rel)==build(src)
print("raw",raw.hex(),"target",target.hex())
assert len(raw)==len(target) and len(rel)==5
placed = bytearray(raw)
for r in rel:
    p = r["offset"]
    print(r,hex(va+p-2))
    assert (r["kind"],r["addend"],r["symbol"])==(9,-4,"memcmp")
    assert raw[p-2:p]==bytes.fromhex("ff15")
    assert va+p+4+struct.unpack_from("<i",target,p)[0]==slot
    struct.pack_into("<i",placed,p,slot-4-va-p)
assert placed==target
for r in rel:
    p = r["offset"]
    assert placed[:p]+raw[p:p+4]+placed[p+4:]!=target
for p in range(len(raw)):
    placed[p]^=1
    assert placed!=target
    placed[p]^=1
print("raw equal",sum(a==b for a,b in zip(raw,target)),"placed",len(raw),"flips",len(raw),"omissions",len(rel))
for bad in (src.replace("remaining: [u64; 3]","remaining: [u64; 4]"),
            src.replace("x.0.cmp(a)","a.cmp(&x.0)")):
    other,_=build(bad)
    diff=[i for i,(a,b) in enumerate(zip(raw,other)) if a!=b]
    print("control",len(other),diff)
    assert diff
with tempfile.TemporaryDirectory() as tmp:
    Path(tmp,"ring.rs").write_text(src, encoding="utf-8")
    cmd="rustc +1.95.0 -O -Coverflow-checks=yes --test ring.rs"
    subprocess.run(cmd.split(),cwd=tmp,check=True)
    result = subprocess.check_output(["./ring","--nocapture"],cwd=tmp,text=True)
    print(cmd,"&& ./ring --nocapture",result.split("finished in")[0].strip())
