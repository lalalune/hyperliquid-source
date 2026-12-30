"""Static #115 handoff oracle. Only executes newly built Rust."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack_from, pack
from subprocess import check_output as run
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
src = Path("src/node115-position-integer").resolve()
risk = src.with_name("node115-risk-candidate-scan")
node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
digest = lambda data: sha256(data).hexdigest()
assert digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 node115",digest(elf))
for tool in ["python3","rustc","objdump","readelf"]:
    print(run([tool,"--version"]).decode().splitlines()[0])
for f in [src/"lib.rs",src/"selection.rs",src/"candidate.rs",risk/"lib.rs",risk/"base.rs"]:
    print(f.parent.name,f.name,digest(f.read_bytes()))
for line in run(["readelf","-rW",node]).decode().splitlines():
    if line.startswith(("00000000064e7f28 ","00000000064e8bb0 ","00000000064df4a0 ")):
        print(line.rstrip())
for lo,hi in [(0x2c7ff0e,0x2c7ff3b),(0x2c7ffc4,0x2c7ffd8),
              (0x2c80078,0x2c8014b),(0x2c8018c,0x2c801f6),
              (0x2c803fd,0x2c80413),(0x2c8056a,0x2c805c4),
              (0x2f063f0,0x2f06420),(0x2f06639,0x2f069ab)]:
    asm = run(["objdump","-dw","-Mintel",f"--start-address={lo}",
               f"--stop-address={hi}",node]).decode()
    print("\n".join(l.split(" <")[0].rstrip() for l in asm.splitlines() if ":\t" in l))

def doubles(addr,count=1):
    print(hex(addr),elf[addr:addr+8*count].hex())
    return unpack_from("<"+"d"*count,elf,addr)

direction = doubles(0x455200,2)
powers = doubles(0x6426a0,22)
scale, = doubles(0x4599a0)
limit, = doubles(0x459128)
one, = doubles(0x4592b0)
sign = 2**63

def sat(x):
    return min(sign-1,max(-sign,x))

def observe(mode,size,mark,entry,divisor,decimals,helper,adj,kind):
    held = size*mark
    if mark < 0 or not -sign <= held < sign:
        return "Prefix(MarkOrProductBoundary)"
    if entry < 0:
        return "Prefix(EntrySignBoundary)"
    if entry >= abs(size) and decimals >= 7:
        return "EntryDecimals"
    if divisor == 0:
        return "ZeroDivisor"
    if mode == -1:
        return "skip 0 None"
    if adj < 0:
        return "NegativeAdjustment"
    r8 = -700000 if mode == 0 else 0
    base = sat(sat(helper+r8)+adj)
    # Fixtures have d=1, lower=0. Tag 2 and empty stop before row loads.
    for word,upper in [[],[],[(-1,None)],[(100000,None)],
                       [(200000,1),(100000,None)]][kind]:
        if word < 0:
            return "Scan(NegativeWord)"
        n = abs(size)/powers[decimals]
        xmm1 = (one/2-direction[int(size<=0)])*n
        xmm4 = (float(sat(sat(base+word)-held))/scale)/xmm1
        if 0 < xmm4 <= limit and (upper is None or upper/scale >= n*xmm4):
            bits = int.from_bytes(pack("<d",xmm4),"little")
            return f"hit 1 Some({bits})"
    return "miss 0 None"

cases = list(product([-1,0,1,2],[-3,2],[400000],[0,1,6],[0,7],[0,6,7],
                     [-sign,0,sign-1],[-1,350000],range(5)))
cases += [(0,q,m,e,1,0,0,0,3) for q,m,e in [(2,-1,0),(2,sign-1,0),(1,1,-1)]]
inputs = "".join(" ".join(map(str,c))+"\n" for c in cases).encode()
expected = [observe(*c) for c in cases]
print(len(cases),digest(inputs),Counter(e.split()[0] for e in expected))

with TemporaryDirectory() as tmp:
    path = Path(tmp)
    for level in [0,3]:
        flags = ["rustc","--edition=2021","-C",f"opt-level={level}","-L","."]
        deps = []
        for name,file in [("selection",src/"selection.rs"),("node115_position_integer",src/"lib.rs"),
                          ("node115_risk_candidate_scan",risk/"lib.rs")]:
            run(flags+["--crate-type=lib","--crate-name",name,file],cwd=tmp)
            deps.extend(["--extern",f"{name}=lib{name}.rlib"])
        def check(old="",new=""):
            code = (src/"candidate.rs").read_text(encoding="utf-8")
            if old:
                assert code.count(old) == 1
                code = code.replace(old,new)
            (path/"candidate.rs").write_text(code, encoding="utf-8")
            run(flags+deps+["--crate-type=lib","candidate.rs"],cwd=tmp)
            run(flags+deps+["--extern","candidate=libcandidate.rlib",packet/"driver.rs"],cwd=tmp)
            output = run(["./driver"],input=inputs,cwd=tmp)
            rows = output.decode().splitlines()
            bad = [(c,e,r) for c,e,r in zip(cases,expected,rows,strict=True) if e != r]
            print(level,old,new,digest(output),len(bad),bad[:1])
            assert bool(old) == bool(bad)
        check()
        if level == 3:
            for old,new in [("base, product,","base, product.unsigned_abs() as i64,"),
                            ("word, resolved.adjustment","word.abs(), resolved.adjustment"),
                            ("decimals >= 7","decimals > 7"),
                            ("(0, None)","(0, Some(0))"),
                            ("price.to_bits()","price.to_bits() ^ 1"),
                            ("Ok(Candidate::Bypassed)","Ok(Candidate::Exhausted)")]:
                check(old,new)
