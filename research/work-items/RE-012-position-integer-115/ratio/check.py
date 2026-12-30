"""#115 static response lane comparison. Run at repository root."""
import itertools
import struct
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from subprocess import check_output as run
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
src = Path("src/node115-position-integer").resolve()
node = Path("artifacts/node/115/hl-node")
digest = lambda data: sha256(data).hexdigest()
target = digest(node.read_bytes())
assert target == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 node115",target)
for command in ["python3","rustc","objdump"]:
    print(run([command,"--version"]).decode().splitlines()[0])
for name in ["lib.rs","margin.rs","ratio.rs"]:
    print(name,digest((src/name).read_bytes()))
for start,end in [(0x2c7fdef,0x2c7fdfc),(0x2c7fe1e,0x2c7fe22),
                  (0x2c7fe5a,0x2c7fe5f),(0x2c7ff33,0x2c7ff64),
                  (0x2c7ff95,0x2c7ffac),(0x2c80121,0x2c8018c),
                  (0x2c801cc,0x2c801f6),(0x2c805c4,0x2c805d8),
                  (0x2c8048e,0x2c80499)]:
    asm = run(["objdump","-dw","-Mintel",f"--start-address={start}",
               f"--stop-address={end}",node]).decode()
    print("\n".join(l.split(" <")[0].rstrip() for l in asm.splitlines() if ":\t" in l))

sign = 1 << 63
mask = 2*sign-1
counts = Counter()

def relation(size,mark,entry,tag,mul,adj):
    product = size*mark
    if mark >= sign or not -sign <= product < sign:
        return "MarkOrProductBoundary"
    if entry >= sign:
        return "EntrySignBoundary"
    if not mul:
        return "div0"
    selected = abs(product)//mul if tag != 1 else min(sign-1,max(0,product+adj))
    if entry:
        pnl = product - (entry if size > 0 else -entry)
        wide = pnl * mul
        low = wide & mask
        signed = low if low < sign else low - 2*sign
        if wide != signed:
            # JO: SHR 63 on original PnL, add R15 and increment modulo 64.
            low = ((pnl & mask) >> 63) + (sign-2) + 1
            signed = low if low < sign else low - 2*sign
            counts["negative JO" if pnl < 0 else "positive JO"] += 1
        # Convert each operand independently before exact rational division.
        value = float(Fraction(round(float(signed)),round(float(entry))))
        counts["normal nonzero entry"] += 1
    else:
        counts["zero entry"] += 1
        value = 0.0
    return struct.pack(">d",value).hex()+f" {selected}"

cases = list(itertools.product([-sign,-5,-1,1,3],[0,1,7,2**53+1,sign-1,sign],
              [0,1,3,11,2**53+3,sign-1,sign],[0,1],[0,1,2,3,2**32-1],[-1,7]))
expected = [relation(*c) for c in cases]
inputs = "".join(" ".join(map(str,c))+"\n" for c in cases).encode()
print("cases",len(cases),digest(inputs),dict(counts))
for case in [(1,7,0,1,3,7),(1,sign-1,1,0,3,7),(-sign,1,1,0,2,7),
             (3,7,1,1,3,-1),(1,2**53+1,3,0,3,7)]:
    print(case,expected[cases.index(case)])

def check(d,opt,change=None):
    args = ["rustc","--edition=2021",f"-Copt-level={opt}"]
    lib = args+["--crate-type=rlib"]
    if not change:
        run(lib+["--crate-name=node115_position_integer",src/"lib.rs"],cwd=d)
        run(lib+[src/"margin.rs"],cwd=d)
    code = (src/"ratio.rs").read_text(encoding="utf-8")
    if change:
        assert code.count(change[0]) == 1
        code = code.replace(*change)
    (d/"ratio.rs").write_text(code, encoding="utf-8")
    run(lib+["ratio.rs","--extern","margin=libmargin.rlib","--extern",
             "node115_position_integer=libnode115_position_integer.rlib"],cwd=d)
    run(args+[packet/"driver.rs","-L",".","--extern","ratio=libratio.rlib"],cwd=d)
    out = run([d/"driver"],input=inputs)
    rows = out.decode().splitlines()
    assert len(rows) == len(expected)
    bad = sum(a!=b for a,b in zip(rows,expected))
    print(opt,change,digest(out),"mismatches",bad)
    assert bool(bad) == bool(change)

with TemporaryDirectory() as tmp:
    for opt in (0,3):
        check(Path(tmp),opt)
    for pair in [("saturating_mul","wrapping_mul"),("entry == 0","entry <= 1"),
                 ("entry as f64","mark as f64"),("i64::from(multiplier)","multiplier as i32 as i64"),
                 ("numerator as f64","pnl as f64 * f64::from(multiplier)")]:
        check(Path(tmp),3,pair)
