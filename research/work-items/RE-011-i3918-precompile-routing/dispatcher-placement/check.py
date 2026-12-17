"""Static ELF comparison. Only rustc, binutils and local files."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import re
import struct
import sys

assert __debug__
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
va, table = 0x38be030, 0x646e4e0
image = node.read_bytes()
digest = lambda data: sha256(data).hexdigest()
assert digest(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115", digest(image), "python3", sys.version.split()[0])
run = lambda *args: check_output(args, text=True)
for tool in ("rustc", "readelf", "objcopy"):
    print(run(tool, "--version").splitlines()[0])
sections = run("readelf", "-SW", node)
for name, base, offset in [(".text", "1419300", "1418300"), (".data.rel.ro", "63f3c20", "63f1c20")]:
    line = next(s for s in sections.splitlines() if f" {name} " in s)
    assert f"000000000{base} {offset}" in line
    print(line.strip())
target = image[va-4096:va-4096+1124]
data = image[table-8192:table-8192+672]
rels = run("readelf", "-rW", node)
got, = re.findall(r"^([0-9a-f]+)\s+\S+ R_X86_64_GLOB_DAT\s+0+ memcmp@GLIBC_2.2.5 \+ 0$", rels, re.M)
callbacks = {int(p,16): int(a,16) for p,a in re.findall(
    r"^(0+646e\w+)\s+\S+ R_X86_64_RELATIVE\s+([0-9a-f]+)$", rels, re.M)}
frames = {int(a,16):int(b,16) for a,b in re.findall(
    r" FDE .*?pc=(0+38\w+)\.\.([0-9a-f]+)", run("readelf","-wf",node))}
assert frames[va] == va + len(target)
src = packet.parent / "routing.rs"
print("routing.rs", digest(src.read_bytes()))
def build(folder):
    obj = Path(folder)/"routing.o"
    run("rustc","+1.95.0","--edition=2021","--crate-name=evm_precompile_routing_115",
        "--crate-type=rlib","-Copt-level=3","-Coverflow-checks=yes","-Ccodegen-units=1",
        "--emit=obj","-o",obj,src)
    records = run("readelf","-rW",obj).split("\n\n")
    def extract(key):
        part, = [
            r for r in records if r.strip() and key in r.strip().splitlines()[0]]
        name = part.split("'")[1].removeprefix(".rela")
        out = Path(folder)/"body"
        run("objcopy","--dump-section",f"{name}={out}",obj,Path(folder)/"copy.o")
        return out.read_bytes(), [s.split() for s in part.splitlines() if "R_X86" in s]
    return extract("evm_read_precompile_dispatcher"), extract("READ_PRECOMPILE_ENTRIES")

with TemporaryDirectory() as tmp:
    first = build(tmp)
    assert first == build(tmp)
(raw, fixups), (entries, pointers) = first
assert len(raw)==1124 and len(fixups)==22 and entries==data and len(pointers)==21
print("two builds agree. raw",digest(raw),"target",digest(target))
print("raw equal",sum(a==b for a,b in zip(raw,target)), "of",len(raw))
def place(base, slot, log=False):
    body = bytearray(raw)
    for i,(off,_,kind,zero,symbol,sign,num) in enumerate(fixups):
        p = int(off,16)
        add = int(sign+num,16)
        assert int(zero,16)==0 and raw[p:p+4]==bytes(4)
        if i<21:
            assert kind=="R_X86_64_PC32" and "READ_PRECOMPILE_ENTRIES" in symbol and add==32*i-4
            dest = base
        else:
            assert kind=="R_X86_64_GOTPCREL" and symbol=="memcmp" and add==-4
            dest = slot
        struct.pack_into("<i",body,p,dest+add-va-p)
        if log:
            print(hex(va+p),kind,hex(dest),add,body[p:p+4].hex(),target[p:p+4].hex())
    return body

slot = int(got,16)
assert place(table,slot,True)==target
assert place(table+32,slot)!=target and place(table,slot+8)!=target
damaged = place(table,slot)
damaged[0] ^= 1
assert damaged != target
print("placed 1124/1124, no masks. table +32, GOT +8 rejected")
print("file table 672/672",digest(entries))
for i,(off,_,kind,zero,symbol,sign,num) in enumerate(pointers):
    pos = int(off,16)
    assert pos==32*i+24 and kind=="R_X86_64_64" and int(num,16)==int(zero,16)==0
    suffix = re.search("cb_([0-9a-f]{4})",symbol)[1]
    assert entries[pos-24:pos-4]==bytes(18)+bytes.fromhex(suffix)
    cb = callbacks[table+pos]
    print(suffix,hex(table+pos),"RELATIVE",hex(cb),hex(frames[cb]))
assert len({callbacks[table+24+32*i] for i in range(21)})==21
