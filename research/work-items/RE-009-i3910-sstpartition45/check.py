"""Verify the saved synthetic outputs, source and node artifact digests."""
from pathlib import Path
from collections import Counter
from hashlib import sha256
import re

p = Path(__file__).resolve().parent
db = Path("src/node115-db")
def check(path, expected):
    if sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(str(path))

check(Path("artifacts/node/115/hl-node"), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
check(db/"src/block_reader/block_contents/partition.rs", "80a9e623894e7fc850ca4f366837bb9ec0c28c2cf3cd006a1efd902ba6abc9c6")
check(db/"src/block_reader/block_contents/index.rs", "bdf2694242f35d538bb9ad34f1b7a496f1a281b8b5c17dc68e551dccb7b27b66")
for digest, path in re.findall(r"(?m)^([0-9a-f]{64})  (\S+)$", (p/"native.log").read_text(encoding="utf-8")):
    if path.endswith(".a"):
        continue
    root = db/"vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb" if "/" in path else p
    check(root/path, digest)

def rows(name):
    return [r.split() for r in (p/name).read_text(encoding="utf-8").splitlines()]

def width(s):
    return 0 if s == "-" else len(s.split(","))

groups = Counter((width(q[12]),width(q[13])) for q in rows("lookups.txt"))
if groups != {(0,0):82,(1,1):385,(2,1):145,(2,2):44} or len(rows("fixtures.txt")) != 13:
    raise ValueError(groups)
print("Verified input pins and licensed native fixture hashes")
print("13 SSTs, 656 native queries, 44 crossing an index partition")
print("Data and partition read counts", sorted(groups.items()))
