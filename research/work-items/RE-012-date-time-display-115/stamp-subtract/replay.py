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

ins=body(0x162a160,0x162a284)
caller=body(0x1627e60,0x16284c7,0x162821e)
assert (0x16281fb,0x64e1270) in references(caller)
assert image[0x16281f4-4096:0x16281fb-4096].hex()=="ba0100000031c9"
assert image[0x1628201-4096:0x1628206-4096].hex()=="837c241800"
slots=dict(references(ins))
for addr,dest in [(0x162a1b0,0x162a9a0),(0x162a223,0x16290d0),
                  (0x162a264,0x1681de0),(0x162a271,0x1681de0),(0x162a27e,0x1681e40),
                  (0x16281fb,0x162a160)]:
    slot=0x64e1270 if addr==0x16281fb else slots[addr]
    row,=re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$",rela,re.M)
    print(hex(addr),row)
assert [i.bytes.hex() for i in ins if i.address==0x162a23a]==["c70300000000"]
mask=(1<<64)-1
imm={i.address:i.operands[1].imm & mask for i in ins if i.mnemonic=="movabs"}
for x,y,lo,hi in [(0x162a1c4,0x162a1d1,-(mask//2000),mask//2000),
                  (0x162a1e0,0x162a1ed,-(2**31+1)*86400+1,2**31*86400-1)]:
    assert imm[y]-imm[x]==lo and mask-imm[x]==hi
    print("inclusive seconds",lo,hi)
    for d in [lo-1,lo,0,hi,hi+1]:
        assert (((d+imm[x])&mask)>=imm[y])==(lo<=d<=hi)
m=imm[0x162a209]
# On exact multiples the excess is positive and below one quotient unit.
assert 0 < (m*86400-2**77)*2**31 < 2**77
print("reciprocal error numerator at max magnitude",(m*86400-2**77)*2**31)
tables=image[0x46bcaa:0x46be3b+400]
print("calendar",tables.hex())
with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    flags = ["rustc","--edition=2024","-O","-C","overflow-checks=yes","-L",root]
    deps=[]
    for name in ("node115_daycount_date","signed_days","clock_shift","clock_writer","date_writer","stamp_writer","stamp_subtract"):
        src = Path("src/node115-date-time-display/src")/(name+".rs")
        if name=="node115_daycount_date":
            src=Path("src/node115-daycount-date/src/lib.rs")
        print(src,sha256(src.read_bytes()).hexdigest())
        args = [*flags,"--crate-type=rlib","--crate-name",name,src,*deps]
        if name=="stamp_subtract":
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
