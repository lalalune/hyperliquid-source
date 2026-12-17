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
start, end = 0x162a9a0, 0x162ab02
line, = [r for r in frames.splitlines() if f"pc={start:016x}..{end:016x}" in r]
print(line)
for slot, dest in [(0x64e0f78,start),(0x64df520,0x1681da0),(0x64df848,0x1681e40),
                   *((x,0x44f2f3) for x in range(0x6405830,0x64058a9,24))]:
    row, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$", rela, re.M)
    print(row)
dis = run("objdump","-dw","-Mintel","--start-address="+hex(start),"--stop-address="+hex(end),node)
print(dis)
target = image[start-4096:end-4096]
assert target == bytes.fromhex("".join(re.findall(r"^ +[0-9a-f]+:\t([0-9a-f ]+)\t",dis,re.M)))
for site in (0x2ae6e04,0x2cb2604):
    code = image[site-4096:site-4096+6]
    assert code[:2] == b"\xff\x15" and site+6+int.from_bytes(code[2:],"little",signed=True)==0x64e0f78
    print("caller",hex(site),code.hex())

with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    src = Path("src/node115-date-time-display/src/clock_shift.rs")
    print(src,sha256(src.read_bytes()).hexdigest())
    flags = ["rustc","--edition=2024","-O","-C","overflow-checks=yes"]
    lib = [*flags,"--crate-type=rlib",src]
    obj = root/"a.o"
    for out in (obj,root/"b.o"):
        run(*lib,"--emit=obj","-o",out)
    assert obj.read_bytes()==out.read_bytes()
    print("two identical objects",sha256(obj.read_bytes()).hexdigest())
    assert "0000000000000000 0000000000000162 T shift_clock" in run("nm","-S",obj)
    section = ".text.shift_clock"
    def extract(name):
        run("objcopy","-O","binary","-j",name,obj,root/"raw")
        return (root/"raw").read_bytes()
    raw = extract(section)
    print("source",raw.hex())
    print("target",target.hex())
    records = run("objdump","-r","-j",section,obj)
    print(records.replace(str(obj.resolve()),obj.name))
    rows = re.findall(r"^([0-9a-f]+) +(R_X86_64_\w+) +(\S+)-0x0000000000000004$",records,re.M)
    assert records.count("R_X86_64_")==len(rows)==12
    placed = bytearray(raw)
    for i,loc in enumerate([0x6405848,0x6405860,0x64058a8,0x6405890,0x6405878,0x6405830]):
        sub = i in (2,3)
        for j,dest in enumerate([loc,0x64df848 if sub else 0x64df520]):
            off,kind,sym = rows[2*i+j]
            pos = int(off,16)
            assert pos==0x117+13*i+6*j and raw[pos:pos+4]==bytes(4)
            if j:
                assert kind=="R_X86_64_GOTPCREL" and sym.endswith("panic_const_"+("sub" if sub else "add")+"_overflow")
            else:
                assert kind=="R_X86_64_PC32" and sym.startswith(".data.rel.ro.")
                print("location records differ",hex(dest),extract(sym).hex(),image[dest-8192:dest-8192+24].hex())
            placed[pos:pos+4]=(dest-start-pos-4).to_bytes(4,"little",signed=True)
    assert placed==target
    print("raw equal",sum(a==b for a,b in zip(raw,target)),"placed equal",len(target),"sha256",sha256(target).hexdigest())
    for i in range(len(placed)):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != target
    print("all single-position mutations rejected",len(placed))
    run(*lib,"--out-dir",root)
    run(*flags,Path(__file__).with_name("check.rs"),"--extern",f"clock_shift={root}/libclock_shift.rlib","-o",root/"test")
    print(run(root/"test").rstrip())
