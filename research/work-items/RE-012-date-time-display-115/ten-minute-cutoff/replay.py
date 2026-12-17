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

def caller(base,table,location):
    ins = body(base,base+0x1254,base+0x1ed)
    assert table+struct.unpack_from("<i",image,table)[0]==base+0x38
    expected = [table,0x64e0f78,0x64e0aa0,0x4679d0,0x4679d8,0x4679d4,
                0x64e0990,0x459568,0x64e0a78,0x64e0998,0x43e047,location,0x64df6b8]
    assert [t for _,t in references(ins)]==expected
    print("resolved",[(hex(a),hex(b)) for a,b in references(ins)])
    result = bytearray()
    for i in ins:
        data = bytearray(i.bytes)
        if references([i]):
            assert i.disp_size==4
            data[i.disp_offset:i.disp_offset+4]=bytes(4)
        result.extend(data)
    return result

a = caller(0x2ae6d70,0x604188,0x6447de8)
b = caller(0x2cb2570,0x60bae0,0x644e188)
assert a==b
for pos in (0x8b,0x185,0x18f,0x198):
    bad = b.copy()
    bad[pos]^=1
    assert bad!=a
print("caller prefixes agree outside resolved RIP fields",len(a))
assert a[0x8a:0x8f]==bytes.fromhex("ba58020000")
assert a[0x184:0x187]==bytes.fromhex("0f9dc0")
assert a[0x18e:0x191]==bytes.fromhex("0f93c0")
assert a[0x198:0x19a]==bytes.fromhex("7353")
# Conservative bound even with one fractional correction after adding 600.
maximum = (2**32-1+601)//86400
mask = 2**64-1
for days in range(maximum+1):
    displacement = days*86400
    assert (displacement+0xffdf3b645a1cac08)&mask > 0xffbe76c8b4395810
    assert (displacement+0xffff574000000000)&mask >= 0xfffeae7ffffeae81
    assert (displacement*0x1845c8a0ce512957) >> 77 == days
print("both guards and quotient pass for whole-day carries",0,maximum)
for slot,dest in [(0x64e0f78,0x162a9a0),(0x64e0aa0,0x16290d0),(0x64e0990,0x1629690),
                  (0x64e0a78,0x1688740),(0x64e0998,0x156d7f0),(0x64df6b8,0x1680e80)]:
    row, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$",rela,re.M)
    print(row)
date = body(0x16290d0,0x16292fc)
assert [x for _,x in references(date)][:2]==[0x46bcaa,0x46be3b]
tables = image[0x46bcaa:0x46be3b+400]
print("calendar",tables.hex())
assert struct.unpack_from("<III",image,0x4679d0)==(0x7fffd6de,86399,999999999)
assert struct.unpack_from("<d",image,0x459568)==(600.,)
template=image[0x43e047:0x43e047+90]
print("template",template.hex())
assert (template[0],template[26],template[27],template[88:])==(25,192,60,b"\xc0\0")
expected=template[1:26]+b"600"+template[28:88]+b"2024-12-31 23:49:59.999999999"

with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    flags = ["rustc","--edition=2024","-O","-C","overflow-checks=yes","-L",root]
    deps=[]
    for name in ("node115_daycount_date","clock_shift","clock_writer","date_writer","stamp_writer","state_cutoff"):
        src = Path("src/node115-date-time-display/src")/(name+".rs")
        if name=="node115_daycount_date":
            src=Path("src/node115-daycount-date/src/lib.rs")
        print(src,sha256(src.read_bytes()).hexdigest())
        args = [*flags,"--crate-type=rlib","--crate-name",name,src,*deps]
        if name=="state_cutoff":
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
    assert output.splitlines()[1].encode()==expected
    damaged=bytearray(tables)
    damaged[401]^=1
    (root/"tables").write_bytes(damaged)
    failure=subprocess.run([root/"test",root/"tables"],capture_output=True)
    assert failure.returncode==101 and b"assertion" in failure.stderr
    print("corrupt flag table rejected")
