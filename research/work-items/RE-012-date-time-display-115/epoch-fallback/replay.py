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

def verify(ins):
    assert sha256(b"".join(i.bytes for i in ins)).hexdigest()=="9d2dd30a9f95c5f75d1e775bdf3728bfebf93c5ed2c50d87f0aec0afcb27968f"
    slots = dict(references(ins))
    for addr,dest in [(0x1628030,0x1628f50),(0x16281fb,0x162a160),
                      (0x1628377,0x1627430),(0x162847d,0x1627d60),
                      (0x16284c1,0x1680bd0),(0x1627e7c,0x1627430)]:
        row,=re.findall(rf"^{slots[addr]:016x} .*?R_X86_64_RELATIVE +{dest:x}$",rela,re.M)
        print(hex(addr),row)
    assert slots[0x16284ae]==0x46bc72
    literal=image[0x46bc72:0x46bc72+38]
    assert literal==b"`NaiveDateTime - TimeDelta` overflowed"
    print(literal)

def replay(packet,extra=()):
    ins=body(0x1627e60,0x16284c7)
    verify(ins)
    raw=bytearray(b''.join(i.bytes for i in ins))
    raw[0x1628146-0x1627e60]^=1
    assert next(i for i in md.disasm(raw,0x1627e60) if i.address==0x1628144).operands[1].imm==61
    try:
        verify(list(md.disasm(raw,0x1627e60)))
    except AssertionError:
        pass
    else:
        raise AssertionError('mutation accepted')
    print("second comparison mutated to 61 changes body digest")
    if extra:
        body(0x1627d60,0x1627e55)
    with TemporaryDirectory(dir="work") as tmp:
        root=Path(tmp)
        manifest=Path("src/node115-base/Cargo.toml")
        for src in [manifest.with_suffix(".lock"),manifest.parent/"vendor/chrono-0.4.38/src/format/parsed.rs"]:
            print(src,sha256(src.read_bytes()).hexdigest())
        run("cargo","build","--manifest-path",manifest,"--offline","--locked","--release","-p","chrono","--target-dir",root)
        libs=root/"release/deps"
        chrono,=sorted(libs.glob("libchrono-*.rlib"))
        flags=["rustc","--edition=2024","-O","-C","overflow-checks=yes","-L",root,"-L",libs]
        deps=[]
        names=("node115_daycount_date","signed_days","clock_shift","clock_writer","date_writer","stamp_writer","stamp_subtract","epoch_fallback",*extra)
        for name in names:
            src=Path("src/node115-date-time-display/src")/(name+".rs")
            if name=="node115_daycount_date":
                src=Path("src/node115-daycount-date/src/lib.rs")
            print(src,sha256(src.read_bytes()).hexdigest())
            args=[*flags,"--crate-type=rlib","--crate-name",name,src,*deps]
            if name==names[-1]:
                for obj in (root/"a.o",root/"b.o"):
                    run(*args,"--emit=obj","-o",obj)
                assert (root/"a.o").read_bytes()==obj.read_bytes()
                print("two identical objects",sha256(obj.read_bytes()).hexdigest())
            run(*args,"--out-dir",root)
            deps.extend(["--extern",f"{name}={root}/lib{name}.rlib"])
        run(*flags,packet/"check.rs",*deps,"--extern",f"chrono={chrono}","-o",root/"test")
        print(run(root/"test").rstrip())

if __name__=="__main__":
    replay(Path(__file__).parent)
