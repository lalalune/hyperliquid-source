"""From repository root, python3 -B research/work-items/RE-009-i3910-ssthash45/verify.py."""
from collections import Counter
from pathlib import Path
from hashlib import sha256
import argparse
import subprocess
import trace as image

if not __debug__:
    raise SystemExit("Assertions required")
arg = argparse.ArgumentParser()
arg.add_argument("--root",type=Path,default=Path("."))
args=arg.parse_args()
here=Path(__file__).resolve().parent
src=args.root/"src/node115-db/src/block_reader/block_contents"
def sha(p):
    return sha256(p.read_bytes()).hexdigest()
for row in (here/"MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
    digest,name=row.split()
    assert sha(here/name)==digest,name
for name in ("hash.rs","properties.rs"):
    assert sha(src/name)+"  block_reader/block_contents/"+name in (here/"rust.log").read_text(encoding="utf-8")
assert sha(here/"reference.cc") in (here/"native.log").read_text(encoding="utf-8")
assert sha(here/"probe.rs")+"  block_reader/block_contents.rs" in (here/"rust.log").read_text(encoding="utf-8")
old=subprocess.check_output(["patch","-s","-R","-o","-",str(src/"properties.rs"),str(here/"properties.patch")],stderr=subprocess.PIPE)
assert sha256(old).hexdigest()=="bed6f1356fe180518143e931e6cfcd5c6cd2afd72578a1a013aa0b5f79c10905"
obj,rows=image.trace()
assert image.encoded(obj)==(here/"records.json").read_bytes()
assert rows==(here/"instructions.tsv").read_bytes()
def load(name):
    return [r.split() for r in (here/(name+".txt")).read_text(encoding="utf-8").splitlines()]
files=load("fixtures")
queries=load("lookups")
blocks=load("blocks")
aux=load("aux")
seeks=load("seeks")
assert len(files)==12 and len(load("rows"))==276
assert Counter(r[4] for r in queries)==dict(hit=456,deleted=96,miss=324)
assert Counter(r[5] for r in blocks if r[0]=="block")=={"1":55,"0":8}
assert Counter(r[3] for r in aux if r[0]=="open")==dict(ok=11,corruption=3)
assert Counter(r[3] for r in aux if r[0]=="name")=={"1":15,"0":14}
assert sum(r[0]=="narrow" for r in aux)==25
assert len(seeks)==280 and sum(r[7]!=r[8] for r in seeks)==50
assert Counter(r[5] if r[5] in ("-","254","255") else "other" for r in seeks)=={"-":112,"254":32,"255":62,"other":74}
assert "7 passed; 0 failed" in (here/"rust.log").read_text(encoding="utf-8")
print(obj["target"],len(obj["bodies"]),"FDEs",len(obj["references"]),"operands",obj["instructions"],"instructions")
print("12 SSTs, 55 annexes, 8 binary data blocks, 876 point results, 280 block seeks, 29 names, 14 open controls")
