"""Static #115 route from saved flags to first lookup or distribution. MIT."""
from pathlib import Path
import itertools
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "fill-clone"))
from check_clone import compare, x, m, mem, r, ins, v, decode, edge

for a,b in [(0x3c1004f,0x3c10056),(0x3c105eb,0x3c106d3),
            (0x3c10749,0x3c1076c),(0x3c10855,0x3c1087e),(0x3c1120b,0x3c1121b)]:
    ins.update(decode(a,b))
edge(ins[0x3c11215],0x64df620,0x1680cbf)
for pc in (0x3c106ce,0x3c10879):
    assert ins[pc].op_str == "0x4717440"
base = x.HEAP_BASE
sp = x.STACK_TOP - 1024


def setup(sel,flag,index,count,kind,offset,tag,threshold,gross):
    mem.reset(2048)
    r[:] = [x.POISON]*16
    r[x.RSP],r[x.R12] = sp,index
    for addr,value in [(sp,base+800),(sp+8,sel),(sp+12,flag),(sp+80,base+1200),
                       (sp+184,base),(base+824,base+960),(base+832,count),
                       (base+968,41),(base+1000,42)]:
        mem.write(addr,4 if addr in (sp+8,sp+12) else 8,value)
    for i in range(2):
        mem.put_bytes(base+i*296+256,bytes([i+1])*20)
    for off,value in zip([56,64,96,120,152],[kind,offset,tag,threshold,gross]):
        mem.write(base+296*bool(sel)+off,8,value)
    assert step(step(0x3c1004f)) == 0x3c10056


def step(pc):
    assert ins[pc].mnemonic != "call"
    return m.step(x.decode(m.read_code, pc))


def oracle(*w):
    setup(*w)
    pc = 0x3c105eb
    peer = None
    for _ in range(90):
        if pc == 0x3c10bed:
            return "skip"
        if pc == 0x3c11215:
            assert r[x.RDX] == 0x6476678
            return f"B{r[x.RDI]} {r[x.RSI]}"
        if pc in (0x3c106ce,0x3c10879,0x3c1097d,0x3c1099e,0x3c109b9):
            result = str(mem.read(sp+72,8))
            if pc == 0x3c106ce:
                result += " "+str(mem.read(r[x.RDX],1))
                peer = result
                pc = 0x3c10855  # assume peer lookup and add returned
                continue
            if pc == 0x3c10879:
                if peer is not None:
                    result = peer
                result += " "+str(mem.read(r[x.RDX],1))
            return result
        pc = step(pc)
    raise AssertionError("no exit")


if __name__ == "__main__":
    h = 1<<63
    cases = []
    for sel,flag,kind,tag,(index,count),(gross,offset,threshold) in itertools.product(
            [0,255],[0,2],[0,1,2,3,h+2],[0,h,h+1],[(0,1),(1,2),(1,1),(2*h-1,0)],
            [(0,1,0),(1,2,0),(5,2,2),(5,2,3),(5,2,4),(h,0,h-1),(2*h-1,1,2*h-1)]):
        w = (sel,flag,index,count,kind,offset,tag,threshold,gross)
        cases.append((w,oracle(*w)))
    compare(q,cases,"net > threshold","net >= threshold")
