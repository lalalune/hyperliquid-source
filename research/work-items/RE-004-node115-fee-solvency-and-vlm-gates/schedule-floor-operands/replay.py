"""Static #115 floor call sites and boundary controls. Run from repo root."""
from fractions import Fraction
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #3913 Linux x86-64 #115", digest, sys.version.split()[0])
for tool in ("objdump", "rustc", "cargo"):
    print(subprocess.check_output([tool, "--version"], text=True).splitlines()[0])

index = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()
for start, end in [(0x36a1c20, 0x36a31ff), (0x36a58d0, 0x36a5d40)]:
    row, = (r for r in index if r.startswith(f"{start:#x}\t{end:#x}\t"))
    print(row)
    lines = subprocess.check_output([
        "objdump", "-d", "-Mintel", "-w", f"--start-address={start:#x}",
        f"--stop-address={end:#x}", node], text=True).splitlines()
    for line in lines:
        if not line.startswith(" "):
            continue
        va = int(line.split(":")[0], 16)
        if any(a <= va < b for a, b in [
            (0x36a1c6c, 0x36a1c7b), (0x36a265e, 0x36a2674),
            (0x36a2a31, 0x36a2a47), (0x36a2d91, 0x36a2ec7),
            (0x36a58d0, 0x36a5c24)]):
            print(line.split(" <")[0].rstrip())

def scalar(va):
    value, = struct.unpack_from("<d", data, va)
    print(hex(va), data[va:va+8].hex(), value)
    return value

floor = scalar(0x459388)
scales = [scalar(a) for a in (0x4592b0, 0x4592d8, 0x458e08, 0x4593e0, 0x458eb0, 0x4597a8)]
assert scales == list(struct.unpack_from("<6d", data, 0x79d4d0))
assert floor == 5e-6 and scales[3] == 0.1
for call in (0x36a2e1c, 0x36a2eba):
    off = call - 0x1000  # .text sh_addr - sh_offset
    assert data[off] == 0xe8
    assert call + 5 + struct.unpack_from("<i", data, off+1)[0] == 0x36a58d0

# Exact rational product and sum, with one final binary64 rounding for FMA.
def check(x, maker):
    values = [float(Fraction(x)*Fraction(s) + Fraction(maker*s)) for s in scales]
    print(x.hex(), maker.hex(), [v.hex() for v in values])
    return [i for i, v in enumerate(values) if v < floor]

x, r, s, k = .000101, .04, .2, .1
target = x*(1-r)*(1-s)*(1-k)
swapped = x*(1-s)*(1-r)*(1-k)
maker = -1.981120000000001e-05
assert check(target, maker) == [3]
assert check(swapped, maker) == []
assert check(target, -1.98112e-05) == []
assert check(x*(1-r)*(1-k), maker) == []
assert check(x*(1-r)*(1-1.), 0.) == list(range(6))
print("PASS first-pass controls")
