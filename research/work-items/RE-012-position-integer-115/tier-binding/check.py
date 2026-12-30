"""RE-012 #3921 static call chain and synthetic snapshot oracle."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from subprocess import check_output as run
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
src = Path("src/node115-position-integer")
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 #115", digest)
for tool in ("rustc","python3","objdump","readelf"):
    print(run([tool,"--version"]).decode().splitlines()[0])
frames = run(["readelf","-wf",node]).decode().splitlines()
for a,b in [(0x2c7fd80,0x2c80666),(0x3c43150,0x3c432f4),
            (0x4556c50,0x4556d6b),(0x3cd80d0,0x3cd8292)]:
    print(next(l for l in frames if f"pc={a:016x}..{b:016x}" in l))
rel = run(["readelf","-rW",node]).decode().splitlines()
print(next(l for l in rel if l.startswith("00000000064e6dc0 ") and l.endswith("3c43150")))
for a,b in [(0x2c7fd80,0x2c7fda5),(0x2c7fe63,0x2c7fed8),(0x2c801f6,0x2c802da),
            (0x2c804b3,0x2c804b9),(0x3c43150,0x3c432f4),(0x3cd8134,0x3cd826e)]:
    asm=run(["objdump","-dw","-Mintel",f"--start-address={a}",f"--stop-address={b}",node]).decode()
    print("\n".join(l.split(" <")[0].rstrip() for l in asm.splitlines() if ":\t" in l))

def oracle(ready,key,size,mark):
    if key<50 and not ready:
        return -1
    i = 73 if key==2**32-1 else key
    if i>72 and key!=2**32-1:
        return -2
    if i in (53,54,55,56):
        return -3
    if i in (51,52):
        return 50
    exposure = abs(size)*mark
    slot = sum(k<=exposure or exposure>2**63-2 for k in (1,6,2**64-1))
    return i*3+slot-1 if slot else 50

s = 2**63
expected = [oracle(ready,key,size,mark)
            for shift,ready,key,size,mark in product(range(24),[False,True],
                [*range(76),2**32-2,2**32-1],[1,-2,-s],[0,1,3,5,6,7,s-1])
            if -s<=size*mark<s]
print("cases", len(expected), sha256(str(expected).encode()).hexdigest())
deps = {"selection":src/"selection.rs", "tier_search":src/"tier_search.rs",
        "node115_margin_range":Path("src/node115-margin-range/src/lib.rs"),
        "node115_margin_tree_range":Path("src/node115-margin-tree-range/lib.rs"),
        "tier":src/"tier.rs"}
unit = src/"tier_binding.rs"
for f in [*deps.values(),unit,here/"driver.rs"]:
    print(f.name if f.is_absolute() else f,sha256(f.read_bytes()).hexdigest())
with TemporaryDirectory() as tmp:
    out=Path(tmp)
    for opt in ("0","3"):
        args=["rustc","--edition=2021","-Copt-level="+opt,"-L",tmp]
        for name,f in deps.items():
            lib=out/f"lib{name}.rlib"
            run(args+["--crate-type=rlib","--crate-name",name,f,"-o",lib])
            args+=["--extern",f"{name}={lib}"]
        for old,new in [("",""),("56..60","52..56"),("key < 50","key < 49"),
                        ("3..7","2..6"),("token, head))","token, len))"),
                        ("head as usize","0"),("len as usize","len.min(1) as usize"),
                        ("Stop::MissingMetadata","Stop::InvalidSnapshot")]:
            if opt=="0" and old:
                continue
            code=unit.read_text(encoding="utf-8")
            assert not old or code.count(old)==1, old
            (out/"tier_binding.rs").write_text(code.replace(old,new), encoding="utf-8")
            lib=out/"libtier_binding.rlib"
            run(args+["--crate-type=rlib",out/"tier_binding.rs","-o",lib])
            run(args+["--extern",f"tier_binding={lib}",here/"driver.rs","-o",out/"driver"])
            actual=list(map(int,run([out/"driver"]).split()))
            diff=sum(x!=y for x,y in zip(actual,expected,strict=True))
            print(opt,repr(old),repr(new),"mismatches",diff)
            assert bool(diff)==bool(old)
