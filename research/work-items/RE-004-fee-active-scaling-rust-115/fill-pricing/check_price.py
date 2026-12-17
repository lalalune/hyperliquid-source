"""Static caller entry with nested price and mode calls. MIT."""
from collections import Counter
from pathlib import Path
import itertools
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "spot-fill"))
from check_spot import base, sp, compare, x, mem, r, ins, v, decode, edge, m, put, node, state, top
from check import rel

for start,end in [(0x434f660,0x434f789),(0x3c49360,0x3c49433),
                  (0x45547e0,0x4554901)]:
    assert v.fde(start) == (start,end)
    print("FDE",hex(start),hex(end))
    ins.update(decode(start,end))
for start,end in [(0x3c10000,0x3c1029b),(0x3c10360,0x3c10410),
                  (0x3c1076c,0x3c107dc),(0x3c11136,0x3c11167)]:
    ins.update(decode(start,end))
for pc in [0x3c1020c,0x3c107ce]:
    edge(ins[pc],0x64e7168,0x3c49360)
for pc in [0x434f749,0x434f76c,0x3c49413,0x3c49420,0x3c4942d]:
    slot = 0x64df848 if pc == 0x3c4942d else 0x64df830
    edge(ins[pc],slot,rel[slot][0])
targets = {0x3c101c2:0x45547e0,0x3c1077e:0x45547e0,0x3c1029b:0x434f660,
           0x3c102c0:0x3d4e450}
for pc,target in targets.items():
    assert ins[pc].operands[0].imm == target
targets.update({0x3c1020c:0x3c49360,0x3c107ce:0x3c49360,0x3d4e526:0x3c07600})
locations = {0x434f749:(0x6476a48,"scale"),0x434f76c:(0x64768d8,"token"),
             0x3c49413:(0x6476a18,"power"),0x3c49420:(0x64768d8,"token"),
             0x3c4942d:(0x6476a30,"underflow")}
cache = {}
visits = Counter()


def oracle(owner,quote,price,mult,store,value,size,wei,zero,length,count):
    mem.reset(9000)
    r[:] = [x.POISON]*16
    r[x.RSP],r[x.RDI],r[x.RSI],r[x.RDX],r[x.RCX] = sp+456,state,base,0,base+700
    for off,n in [(56,0),(64,0),(96,0),(120,0),(152,0),(592,price),(600,1),(608,mult)]:
        put(base+off,n)
    mem.put_bytes(base+256,bytes([1])*20)
    for off,n in [(24,base+2000),(32,count),(48,base+6000),(56,length),
                  (0x350,base+2400),(0x358,0),(0x338,base+2700),(0x340,0),
                  (0x2f8,1<<63),(0x300,base+3000),(0x308,0),(0x210,base+3300),
                  (0x218,0),(104,0),(456,0x3fe0000000000000)]:
        put(state+off,n)
    put(base+2032,owner)
    put(base+2040,quote)
    node(base+2400,[1,4,7])
    node(base+2700,[1,2,7])
    node(base+3000,[2])
    node(base+3300,[1])
    for i in range(length):
        addr = base+6000+i*344
        mem.put_bytes(addr+72,bytes([size,wei if i else zero]))
    values = [7,value,3000000,4000000]
    pos = base+4000
    if store == 2:
        for i,n in enumerate([5,pos,4,4]):
            put(state+664+i*8,n)
        for k,n in enumerate(values):
            addr = pos+16*((4+k)%5)
            put(addr,k)
            put(addr+8,n)
    else:
        put(state+664,1<<63)
        put(state+672,pos if store else 0)
        put(state+680,0)
        mem.write(pos+186,2,4)
        for k,n in enumerate(values):
            put(pos+8+8*k,k)
            put(pos+96+8*k,n)
    pc = 0x3c10000
    for _ in range(900):
        visits[pc] += 1
        if pc == 0x3c11215:
            assert r[x.RDX] == 0x6476678
            return f"row {r[x.RDI]} {r[x.RSI]}"
        if pc in locations:
            loc,reason = locations[pc]
            assert r[x.RDI] == loc
            return reason
        if pc == 0x3c102ba:
            assert r[x.RSP] == sp
            raw = r[x.R13]
        if pc in (0x3c10879,0x3c1097d,0x3c1099e,0x3c109b9):
            current = int(pc == 0x3c10879)
            if current:
                assert mem.read(r[x.RDX],1) == 1
            return f"{raw} {mem.read(sp+344,8)} {mem.read(sp+16,8)} {mem.read(sp+72,8)} {current}"
        if pc in targets:
            m.push(pc+ins[pc].size)
            pc = targets[pc]
            continue
        if pc not in cache:
            assert ins[pc].mnemonic != "call", hex(pc)
            cache[pc] = x.decode(m.read_code,pc)
            assert cache[pc].next == pc+ins[pc].size, hex(pc)
        pc = m.step(cache[pc])
    raise AssertionError("no exit")


h = 1<<63
limit = 0x28f5c28f5c28f5c
numbers = [(1,1,limit-1),(1,1,limit),(h-2,1,1),(h-1,1,1),
           (h,2,1),(top,top,top),(10000001,3,7),(h-3,1,200),
           (9999999,1,top),(1<<32,1,1<<32)]
tokens = [(0,0,0,5),(1,3,2,5),(3,2,5,5),(2,4,1,5),(0,20,19,5),
          (0,19,20,5),(0,255,255,5),(1,1,2,0)]
cases = []
for owner,quote in [(1,0),(1,1),(2,1),(3,4),(2,7),(1,3),(2,3),(7,2),(3,3)]:
    for store,num,token in itertools.product(range(3),numbers,tokens):
        w = (owner,quote,*num[:2],store,num[2],*token,2)
        cases.append((w,oracle(*w)))
for count in [0,1]:
    w = (1,7,1,1,0,1,0,0,0,0,count)
    cases.append((w,oracle(*w)))
for pc in sorted([*targets,*locations,0x434f74f,0x434f779,0x3c11215]):
    print(hex(pc),visits[pc])
    assert visits[pc]
for w,res in cases[::79]:
    print(w,res)
compare(q,cases,"n < i64::MAX as u64","n <= i64::MAX as u64")
compare(q,cases,"(original / divisor).checked_mul(value)","None")
compare(q,cases,"self.decimals[0][1]","self.decimals[key as usize][1]")
