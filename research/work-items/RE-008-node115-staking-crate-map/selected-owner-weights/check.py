"""Static #115 checks and independent integer reference for selected owners."""
from itertools import product
import subprocess
import sys

raw = subprocess.check_output(["objdump", "-Mintel", "-dw", "--start-address=0x4224b30",
                               "--stop-address=0x42258c8", sys.argv[1]], text=True)
code = {int(line.split(":")[0],16): bytes.fromhex(line.split("\t")[1])
        for line in raw.splitlines() if line.startswith(" ") and "\t" in line}
pins = {0x4224d84:"0f85c1010000",0x4224e9f:"74bf",0x4225089:"0f82ca000000",
        0x422529c:"b8e8030000",0x42252a4:"0f806d010000",0x42252bd:"49f7f5",
        0x42252da:"488901",0x42253af:"480f47c1",0x42253c6:"bf03000000",
        0x42253f0:"4d01f6",0x4225403:"4829c1",0x4225406:"720f",
        0x422540d:"4883fb04",0x42254d1:"488d73fd",0x42254f7:"4883fa01",
        0x42254fb:"4983dcff",0x4225723:"4c01e2"}

def matches(data):
    return all(data[k].hex() == v for k,v in pins.items())

assert matches(code)
for k in pins:
    changed = bytearray(code[k])
    changed[-1] ^= 1
    assert not matches({**code,k:changed})
print("rejected operand/branch mutations", len(pins))
scale = int.from_bytes(code[0x422529c][1:], "little")
factor = code[0x42253c6][1]
minimum = code[0x422540d][-1]

def reference(rows, mask):
    p = [i for i in range(6) if mask >> i & 1]
    w = list(rows)
    if not any(w):
        w = [int(not p or i in p) for i in range(len(w))]
    t = sum(w)
    if t >= 2**64 or (w and not t):
        return w
    for i,v in enumerate(w):
        if v * scale >= 2**64:
            return w
        w[i] = v * scale // t
    if len(p) >= minimum:
        subset = sorted(w[i] for i in p if i < len(w))
        # Smallest positive addition satisfying strict inequality.
        bound = 2*sum(w) - factor*sum(subset[:-1])
        if bound >= 0:
            step = 1 + bound // (len(p)-factor)
            w.extend([step for i in p if i >= len(rows)])
            for i in p:
                if i < len(rows):
                    w[i] += step
    return w

cases = [(m,r) for m in range(64) for n in range(6)
         for r in product([0,1,7],repeat=n)]
cases += [(m,r) for m in range(64) for r in product([1,2**64-1,2**64//scale,2**64//scale+1],repeat=3)]
stream = "".join(" ".join(map(str,(m,*r)))+"\n" for m,r in cases)
out = subprocess.check_output([sys.argv[2]],input=stream,text=True).splitlines()
for (m,r),line in zip(cases,out,strict=True):
    assert list(map(int,line.split())) == reference(r,m), (m,r,line,reference(r,m))
print("owner vectors matched",len(out))
