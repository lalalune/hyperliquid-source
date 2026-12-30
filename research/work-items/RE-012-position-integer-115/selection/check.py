"""Offline #115 selection check from repository root."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from subprocess import check_output as run
from tempfile import TemporaryDirectory
from collections import Counter

packet = Path(__file__).resolve().parent
source = Path("src/node115-position-integer/selection.rs")
node = Path("artifacts/node/115/hl-node")
digest = lambda data: sha256(data).hexdigest()
assert digest(node.read_bytes()) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 node115",digest(node.read_bytes()),source,digest(source.read_bytes()))
for tool in ["python3","rustc","objdump"]:
    print(run([tool,"--version"]).decode().splitlines()[0])
for lo,hi in [(0x2371089,0x237108e),(0x23712df,0x23712e4),
              (0x2c7fd80,0x2c7ff33),(0x2c7ffd8,0x2c80078),
              (0x2c804b9,0x2c804ce),(0x2c805d8,0x2c805e8)]:
    asm = run(["objdump","-dw","-Mintel",f"--start-address={lo}",
               f"--stop-address={hi}",node]).decode()
    print("\n".join(l.split(" <")[0].rstrip() for l in asm.splitlines() if ":\t" in l))
    if lo == 0x2c7fd80:
        magic = int(asm.split("movabs rdx,")[1].split()[0],16)
        assert magic*10000 - 2**75 == 432

def observe(grouped, asset, size, tag):
    if not size:
        return "EmptyResponse"
    high = (asset * magic) >> 64
    group = high >> 11
    index = asset - group * 0x2710
    if grouped and group >= 3:
        return "GroupBounds"
    length = [1,10000,0][group] if grouped else 10000
    if index >= length:
        return "MarkBounds"
    offset = ((index + 2*index) << 5) + 0x20
    mark = int.from_bytes(table[offset:offset+8],"little")
    if grouped and group == 0:
        mark = 0x1111111111111111
    word = "None" if not grouped else ("Some(0)" if tag else "Some(-19)")
    return f"{size} {tag} {group} {index} {mark} {word}"

table = bytearray(960000)
for i in range(10000):
    table[96*i+32:96*i+40] = (2**64-1-13*i).to_bytes(8,"little")
assets = [0,1,9999,10000,10001,19999,20000,29999,30000,2**32,2**63,2**64-1]
assets += [2**64-1616+i for i in (-1,0,1)]
cases = list(product([0,1],assets,[0,-2**63,-1,7],[0,1,2,2**32-1]))
inputs = "".join(" ".join(map(str,c))+"\n" for c in cases).encode()
expected = [observe(*c) for c in cases]
print(len(cases),digest(inputs),Counter(e if " " not in e else e.split()[-1] for e in expected))

with TemporaryDirectory() as tmp:
    path = Path(tmp)
    def check(level, old="", new=""):
        code = source.read_text(encoding="utf-8")
        if old:
            assert code.count(old) == 1
            code = code.replace(old,new)
        (path/"selection.rs").write_text(code, encoding="utf-8")
        flags = ["rustc","--edition=2021","-C",f"opt-level={level}"]
        run(flags+["--crate-type=lib","selection.rs"],cwd=tmp)
        run(flags+[packet/"driver.rs","--extern","selection=libselection.rlib"],cwd=tmp)
        output = run(["./driver"],cwd=tmp,input=inputs)
        rows = output.decode().splitlines()
        bad = [(c,e,r) for c,e,r in zip(cases,expected,rows,strict=True) if e != r]
        print(level,old,new,digest(output),len(bad),bad[:1])
        assert bool(old) == bool(bad)
    check(0)
    check(3)
    for old,new in [("/ 10_000","/ 10_001"),("% 10_000","% 9999"),
                    ("32..40","24..32"),("tag == 0","tag == 1"),
                    ("(rows, None)","(rows, Some(0))")]:
        check(3,old,new)
