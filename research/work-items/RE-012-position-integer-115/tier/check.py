"""RE-012 static oracle. Executes only independent Rust."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output as run
from tempfile import TemporaryDirectory
from itertools import product

here = Path(__file__).resolve().parent
src = Path("src/node115-position-integer")
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 #115",digest)
for tool in ("rustc","python3","objdump","readelf"):
    print(run([tool,"--version"]).decode().splitlines()[0])
for l in run(["readelf","-wf",node]).decode().splitlines():
    if any("pc="+format(a,"016x") in l for a in (0x2c7fd80,0x3cd80d0,0x3913c60,0x35c14a0,0x4550ee0)):
        print(l)
for l in run(["readelf","-rW",node]).decode().splitlines():
    if l.startswith("00000000064e6dc0 "):
        print(l.rstrip())
for a,b in [(0x2c7fd91,0x2c7fda0),(0x2c7ff01,0x2c7ff3b),(0x2c801f6,0x2c8035e),
            (0x2c804b3,0x2c804dd),(0x3cd80d0,0x3cd8292),(0x3913c60,0x3913e15)]:
    asm=run(["objdump","-dw","-Mintel",f"--start-address={a}",f"--stop-address={b}",node]).decode()
    print("\n".join(l.split(" <")[0].rstrip() for l in asm.splitlines() if ":\t" in l))

s=2**63
lines, expected=[],[]
for kind,size,mark in product(range(1+13),[-s,-s//2,-3,-1,1,2,3,s-1],
                              [0,1,2,3,4,5,6,7,9,10,11,12,15,16,17,s//2,s-2,s-1,s]):
    for keys in ([],[1,2,4,6,8,10,12,14,16,s-1,2*s-1],[0,1,2,3,4,4,4,5,6,7,8]):
        if kind==0 and len(keys)!=len(set(keys)):
            continue
        rows=list(zip(keys,[255,0,3,4,5,81,7,8,9,10,11]))
        lines.append(" ".join(map(str,[mark,size%(2*s),kind,*sum(rows,())])))
        if mark>=s or not -s<=size*mark<s:
            expected.append(-1)
            continue
        high,low=divmod(mark*abs(size),2*s)
        prefix=[v for k,v in rows if high or low>s-2 or k<=low]
        expected.append(prefix[-1] if prefix else 0x32)
data=("\n".join(lines)+"\n").encode()
print("fixtures",len(lines),sha256(data).hexdigest(), "expected",sha256(bytes(str(expected),"ascii")).hexdigest())
deps={"selection":src/"selection.rs","node115_margin_range":Path("src/node115-margin-range/src/lib.rs"),
      "node115_margin_tree_range":Path("src/node115-margin-tree-range/lib.rs")}
unit=src/"tier.rs"
for f in [*deps.values(),unit,here/"driver.rs"]:
    print(f.name,sha256(f.read_bytes()).hexdigest())
with TemporaryDirectory() as tmp:
    out=Path(tmp)
    for opt in ("0","3"):
        args=["rustc","--edition=2021","-Copt-level="+opt,"-L",tmp]
        for name,f in deps.items():
            run(args+["--crate-type=rlib","--crate-name",name,f,"-o",out/f"lib{name}.rlib"])
            args+=["--extern",f"{name}={out}/lib{name}.rlib"]
        for old,new in [("",""),(">=",">"),("u64::MAX","exposure"),("50","0"),
                        ("[24]","[23]"),("row.divisor","row.row[31]"),("else {\n        exposure","else {\n        exposure.saturating_sub(1)")]:
            if opt=="0" and old:
                continue
            code=unit.read_text(encoding="utf-8")
            assert not old or code.count(old)==1
            (out/"tier.rs").write_text(code.replace(old,new), encoding="utf-8")
            run(args+["--crate-type=rlib",out/"tier.rs","-o",out/"libtier.rlib"])
            run(args+["--extern",f"tier={out}/libtier.rlib",here/"driver.rs","-o",out/"driver"])
            actual=list(map(int,run([out/"driver"],input=data).split()))
            diff=sum(x!=y for x,y in zip(actual,expected,strict=True))
            print(opt,repr(old),repr(new),"mismatches",diff)
            assert bool(diff)==bool(old)
