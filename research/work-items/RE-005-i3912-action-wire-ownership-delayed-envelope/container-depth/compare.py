"""Project #115 outer branches to first value or dispatch error."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import Image, DIGEST, collect

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
image = Image(data)
collect(image)
ins = {}
for start, stop, spans in [
    (0x2675fd0, 0x2676200, [(0x2676091,0x2676096)]),
    (0x1f5ab90, 0x1f5c340, [(0x1f5ab90,0x1f5ac65),(0x1f5b362,0x1f5b3a8),
                            (0x1f5b437,0x1f5b474),(0x1f5b6df,0x1f5b71c),
                            (0x1f5bbc0,0x1f5bbc5),(0x1f5bd93,0x1f5bda3),
                            (0x1f5be87,0x1f5bebf),(0x1f5c1e6,0x1f5c21e)])]:
    assert image.fdes[start] == stop
    print("FDE",hex(start),hex(stop),sha256(image.read(start,stop-start)).hexdigest())
    for i in image.insns(start,stop):
        ins[i.address] = i
        if any(a <= i.address < b for a,b in spans):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

assert imm(0x2676091) == 0x1f5ab90
assert imm(0x1f5ac24) == 0x1f5b362 and imm(0x1f5ac2d) == 0x1f5be87
assert imm(0x1f5be96) == 0x1d76fd0
for entry, restore in [(0x1f5ac33,0x1f5b6df),(0x1f5b362,0x1f5b437)]:
    assert ins[entry].operands[0].mem.disp == 0x48 and imm(entry) == 0
    assert ins[entry+5].mnemonic == "jne" and imm(entry+5) == entry+32
    assert ins[entry+7].operands[1].mem.disp == 0x49
    assert ins[entry+20].mnemonic == "dec"
    assert ins[entry+22].operands[0].mem.disp == 0x49
    assert ins[entry+26].mnemonic == "je" and imm(entry+26) == 0x1f5beae
    assert ins[restore+12].mnemonic == "cmp" and imm(restore+12) == 255
    assert ins[restore+20].mnemonic == "inc"
    assert ins[restore+22].operands[0].mem.disp == 0x49

array, obj = imm(0x1f5ac21), imm(0x1f5ac2a)
whitespace = imm(0x1f5abbe)
eof, limit = imm(0x1f5abf5), imm(0x1f5beae)
def project(budget,b,limit_code):
    if b <= imm(0x1f5abd5) and whitespace >> b & 1:
        return f"syntax {eof}"
    if b not in (array,obj):
        return f"other {b}"
    # 0 in the fixture denotes disabled checks, never a zero native counter.
    if budget == 1:
        return f"syntax {limit_code}"
    return ("array User " if b == array else "map Id ") + str(max(0,budget-1))

actual = subprocess.check_output([sys.argv[1]], text=True).splitlines()
assert len(actual) == 65536
counts = Counter()
changed = 0
for i, got in enumerate(actual):
    n,b = divmod(i,256)
    want = project(n,b,limit)
    assert got == want, (n,b,got,want)
    counts[got.split()[0]] += 1
    changed += got != project(n,b,limit ^ 1)
assert changed == 2
print("RE-005",DIGEST,"matched 65536/65536",dict(counts))
print("limit code bit flip disagreements",changed)
