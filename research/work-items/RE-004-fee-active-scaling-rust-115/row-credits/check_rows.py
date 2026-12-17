"""Static #115 SSE lane, conversion and ledger projection. MIT."""
from collections import Counter
import itertools
from pathlib import Path
import struct
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "secondary-entry"))
from replay import compare
from check import v, decode

assert v.fde(0x3c1ae50) == (0x3c1ae50,0x3c1b378)
body = decode(0x3c1b12d,0x3c1b31a)
for pc in (0x3c1b29b,0x3c1b315):
    assert body[pc].op_str == "0x3c1a250"
for pc, op in [(0x3c1b209,"divsd"),(0x3c1b217,"mulsd"),(0x3c1b234,"cvttsd2si"),
               (0x3c1b249,"cvttsd2si"),(0x3c1b262,"cmova"),(0x3c1b277,"sub"),
               (0x3c1b27a,"jb")]:
    assert body[pc].mnemonic == op
assert body[0x3c1b217].op_str == "xmm1, xmm3"
assert body[0x3c1b27a].op_str == "0x3c1b1d0"


def constant(pc,fmt="d"):
    i = body[pc]
    addr = pc+i.size+i.disp
    raw = v.read(addr,struct.calcsize("<"+fmt))
    value = struct.unpack("<"+fmt,raw)
    print(hex(pc),hex(addr),raw.hex(),value)
    return value


hi = constant(0x3c1b16e,"II")
bias = constant(0x3c1b176,"dd")
divisor, limit, inf, split, top, clamp = [
    constant(pc)[0] for pc in (0x3c1b17e,0x3c1b186,0x3c1b18e,0x3c1b197,0x3c1b1a7,0x3c1b1b7)]
mask = 2**64-1
counts = Counter()


def unpack(x):
    low = struct.unpack("<II",struct.pack("<Q",x))
    a,b = struct.unpack("<dd",struct.pack("<IIII",low[0],hi[0],low[1],hi[1]))
    return (b-bias[1])+(a-bias[0])


def cvtt(f):
    return int(f)&mask if -2**63 <= f < 2**63 else 2**63


def trace(raw,start,seed,stop,*rows):
    mem = [[seed,seed//2] for _ in range(3)]
    events = []

    def finish(status):
        counts[status] += 1
        return "".join(events)+status+" "+" ".join(str(x) for pair in mem for x in pair)

    def credit(i,p):
        if p:
            for j in range(2):
                events.append(f"L{i}{j} ")
                old = mem[i][j]
                if old+p > mask:
                    events.append(f"H{j}/{old} ")
                    if stop == j+2:
                        return False
                mem[i][j] = min(mask,old+p)
        return True

    rcx = raw*100
    if rcx > mask:
        return finish("scale")
    if not rcx:
        return finish("skip")
    xmm3 = unpack(rcx)
    for i,n in enumerate(rows):
        events.append(f"R{(start+32*i)&mask} ")
        if stop == 1 and i == 1:
            return finish("read")
        xmm0 = unpack(n)/divisor
        if limit < xmm0:
            counts["fraction"] += 1
            continue
        x = xmm0*xmm3
        x = 0 if x == inf else min(x,clamp)
        rdx = cvtt(x)
        rax = rdx | (cvtt(x-split) if rdx >> 63 else 0)
        if x > top:
            counts["upper"] += 1
            rax = mask
        elif x >= split:
            counts["split"] += 1
        if rcx < rax:
            counts["borrow"] += 1
            continue
        if not credit(i%3,rax):
            return finish("hook")
        rcx -= rax
    return finish("ok" if credit(2,rcx) else "hook")


sequences = [(),(70000,40000,20000,10000),(0,0,0),(50000,50000,1,50000),
             (100000,1,0),(33333,33333,33333,1),(101001,101000,100001,99999),
             (1,2,3,4,5,6),(mask,2**63,2**32,29000)]
sequences += [(n,) for n in (1,29000,49999,50000,50001,99999,100000,100001,101000,101001)]
totals = [0,1,2,10,1000,mask//100,mask//100+1]
for k in (53,63,64):
    totals += [(2**k)//100-i for i in (1,11,21,41)]
cases = []
for value,start,seed,stop,rows in itertools.product(
        totals,(4096,mask-15),(0,mask-1,2**63),range(4),sequences):
    w = (value,start,seed,stop,*rows)
    cases.append((w,trace(*w)))
print("counts",sorted(counts.items()))
for w in [(1,4096,0,0,29000),(mask//100,4096,0,0,100000),
          (1,mask-15,0,0,70000,40000,20000,10000)]:
    print(w,trace(*w))
compare(q,cases,"fraction * total","fraction * total.min(remaining as f64)")
