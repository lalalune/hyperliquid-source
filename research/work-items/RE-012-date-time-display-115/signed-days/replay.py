"""Static node reads and local Rust only. Invoke from repository root."""
from pathlib import Path
from hashlib import sha256
import re
import subprocess
from tempfile import TemporaryDirectory

node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = sha256(image).hexdigest()
assert __debug__ and sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 Linux x86-64 #115", sha)


def run(*args):
    return subprocess.check_output(args, text=True)


print(run("rustc", "-Vv"), run("objdump", "--version").splitlines()[0])
frames = run("readelf", "-wf", node)
rela = run("readelf", "-rW", node)
import capstone as cs
import struct
print("Capstone",cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True

def body(start,end,stop=None):
    row, = [r for r in frames.splitlines() if f"pc={start:016x}..{end:016x}" in r]
    print(row)
    data = image[start-4096:(stop or end)-4096]
    ins = list(md.disasm(data,start))
    assert b"".join(i.bytes for i in ins)==data
    print("sha256",sha256(data).hexdigest())
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return ins

def references(ins):
    return [(i.address,i.address+i.size+i.disp) for i in ins
            if any(o.type==cs.CS_OP_MEM and o.mem.base==cs.x86.X86_REG_RIP for o in i.operands)]

date = body(0x16290d0,0x16292fc)
assert [x for _,x in references(date)][:2]==[0x46bcaa,0x46be3b]
ops={i.address:i.bytes.hex() for i in date}
for a,expected in [(0x16290e2,"0f90c2"),(0x1629153,"0f8455010000"),
                   (0x162915f,"0f80b6000000"),(0x162929c,"81e70fe0ffff")]:
    assert ops[a]==expected
for addr in [0x162a223,0x2ae6e8f,0x2cb268f]:
    call,=md.disasm(image[addr-4096:addr-4090],addr)
    assert call.mnemonic=="call" and references([call])==[(addr,0x64e0aa0)]
    print(hex(addr),call.bytes.hex(),call.op_str)
print(*re.findall(r"^00000000064e0aa0 .*?R_X86_64_RELATIVE +16290d0$",rela,re.M))
assert re.search(r"^00000000064e0aa0 .*?R_X86_64_RELATIVE +16290d0$",rela,re.M)
tables=image[0x46bcaa:0x46be3b+400]
print("calendar",tables.hex())
with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    flags = ["rustc","--edition=2024","-O","-C","overflow-checks=yes","-L",root]
    deps=[]
    for name in ("node115_daycount_date","signed_days"):
        src = Path("src/node115-date-time-display/src")/(name+".rs")
        if name=="node115_daycount_date":
            src=Path("src/node115-daycount-date/src/lib.rs")
        print(src,sha256(src.read_bytes()).hexdigest())
        args = [*flags,"--crate-type=rlib","--crate-name",name,src,*deps]
        if name=="signed_days":
            for obj in (root/"a.o",root/"b.o"):
                run(*args,"--emit=obj","-o",obj)
            assert (root/"a.o").read_bytes()==obj.read_bytes()
            print("two identical objects",sha256(obj.read_bytes()).hexdigest())
        run(*args,"--out-dir",root)
        deps.extend(["--extern",f"{name}={root}/lib{name}.rlib"])
    run(*flags,Path(__file__).with_name("check.rs"),*deps,"-o",root/"test")
    (root/"tables").write_bytes(tables)
    output = run(root/"test",root/"tables")
    print(output.rstrip())
    damaged=bytearray(tables)
    damaged[401]^=1
    (root/"tables").write_bytes(damaged)
    failure=subprocess.run([root/"test",root/"tables"],capture_output=True)
    assert failure.returncode==101 and b"assertion" in failure.stderr
    print("corrupt flag table rejected")
