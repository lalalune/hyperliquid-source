"""#115 static credit arithmetic through saved stack word. MIT."""
from pathlib import Path
import itertools
import struct
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "fill-route"))
from check_route import setup, step, base, sp, compare, x, m, mem, r, ins, v, decode, edge
from check import rel

for a,b in [(0x3c1029b,0x3c10360),(0x3c10410,0x3c105eb),(0x3c1121b,0x3c11256)]:
    ins.update(decode(a,b))
edge(ins[0x3c1123a],0x64df6a0,rel[0x64df6a0][0])
for pc in (0x3c1029b,0x3c102c0):
    dest = ins[pc].operands[0].imm
    print(hex(pc), "call FDE", *map(hex,v.fde(dest)))
    assert v.fde(dest)[0] == dest
for a in (0x459808,0x459360,0x458e50):
    print(hex(a),v.read(a,8).hex(),struct.unpack("<d",v.read(a,8))[0])


def scale(raw,tag,candidate,mode,bits):
    r[x.R14],r[x.R13],r[x.RAX],r[x.RDX] = raw,raw,tag,candidate
    mem.write(base+800+456,8,bits)
    pc = 0x3c102ba if tag == 256 else 0x3c102a0
    for _ in range(90):
        if pc == 0x3c102c0:
            assert r[x.RSI] == r[x.R12]
            for reg in x.VOLATILE+(x.RDX,):
                r[reg] = x.POISON
            r[x.RAX] = mode
            pc += ins[pc].size
        elif pc in (0x3c10496,0x3c1123a,0x3c1120b):
            return pc
        else:
            pc = step(pc)
    raise AssertionError("scale")


def oracle(*w):
    setup(0,0,1,2,1,1,0,2,4)
    for offset in (0x210,0x68):
        mem.write(base+800+offset,8,0)
    pc = scale(*w)
    if pc == 0x3c1123a:
        assert r[x.RDI] == 0x7db94c and r[x.RSI] == 43
        return f"{r[x.R13]} fail"
    for _ in range(16):
        if pc == 0x3c105eb:
            return f"{r[x.R13]} {mem.read(sp+344,8)} {mem.read(sp+16,8)}"
        pc = step(pc)
    raise AssertionError("save")


if __name__ == "__main__":
    h = 1<<63
    limit = 0x28f5c28f5c28f5c
    factors = [0.,-0.,1.,-1.,0.2,0.9999999999999999,1.0000000000000002,
               2.**63-1024,2.**63,2.**64,sys.float_info.max,float("inf"),float("-inf"),float("nan")]
    bits = [int.from_bytes(struct.pack("<d",f),"little") for f in factors]+[1,0x7ff0000000000001]
    rows = [(a,256,0) for a in (0,1,999999,1000000,1000001,4999999,5000000,5000001,
                               (1<<53)+1,h-1,h,h+1,2*h-1)]
    rows += list(itertools.product([17,h],[0,1,2,255],[limit-1,limit,limit+1]))
    cases = []
    for row,(mode,b) in itertools.product(rows,itertools.product([0,1,2,255],bits)):
        w = (*row,mode,b)
        cases.append((w,oracle(*w)))
    for w,result in cases[::197]:
        print(w,result)
    compare(q,cases,"value < 0x028f","value <= 0x028f")
    compare(q,cases,"product.is_finite()","!product.is_nan()")
