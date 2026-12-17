"""Static #115 spot mode through the first credit lookup or earlier exit. MIT."""
from pathlib import Path
import itertools
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "fill-scale"))
from check_scale import setup, step, base, sp, compare, x, mem, r, ins, v, decode, edge, m

for start,end in [(0x3d4e450,0x3d4e558),(0x3c07600,0x3c077a0)]:
    assert v.fde(start) == (start,end)
    print("FDE",hex(start),hex(end))
    ins.update(decode(start,end))
ins.update(decode(0x3c1001d,0x3c10073))
edge(ins[0x3d4e526],0x64e4ec8,0x3c07600)
for pc in [0x3d4e552,0x3c07784,0x3c0779a,0x3c11250]:
    edge(ins[pc],0x64df620,0x1680cbf)
assert ins[0x3c102c0].operands[0].imm == 0x3d4e450
for pc in [0x3c076b6,0x3c076c7,0x3c07745,0x3c07755]:
    target = ins[pc].operands[0].imm
    assert v.fde(target)[0] == target
    print(hex(pc),*map(hex,v.fde(target)))

state = base+800
top = (1<<64)-1
root = base+2400


def put(addr,value):
    mem.write(addr,8,value)


def node(addr,keys,children=()):
    mem.write(addr+98,2,len(keys))
    for i,k in enumerate(keys):
        put(addr+8+8*i,k)
    for i,c in enumerate(children):
        put(addr+112+8*i,c)


def tree():
    put(state+0x2f8,1<<63)
    put(state+0x300,root)
    put(state+0x308,1)
    node(root,[20],[root+200,root+400])
    node(root+200,[9])
    node(root+400,[1<<63,top])


def oracle(key,hit,length,t,i,linked,u,j,raw,count,kind,gross,install=tree):
    setup(0,0,1,count,kind,1,0,2,gross)
    install()
    node(root+600,[29])
    for off,value in [(192,key),(0x210,root+600 if hit else 0),(0x218,0),
                      (96,base+3400),(104,length),(144,31),(152,32),
                      (240,base+3600),(248,linked),(288,33),(296,34),
                      (456,0x3fe0000000000000)]:
        put(state+off,value)
    for off,value in enumerate([10,19,111,20,29,222]):
        put(base+3400+8*off,value)
    put(base+3600+152,111)
    r[x.R15],r[x.R13] = state+16,raw
    pc = 0x3c102ba
    out = ""
    for _ in range(700):
        if pc == 0x3c1123a:
            return out+"fail"
        if pc in (0x3d4e552,0x3c07784,0x3c0779a,0x3c11250):
            prefix = "S" if pc == 0x3d4e552 else "B" if pc == 0x3c11250 else "F"
            assert r[x.RDX] == (0x6479c38 if prefix == "S" else 0x6493b30)
            return out+prefix+f"{r[x.RDI]},{r[x.RSI]}"
        if pc == 0x3c105eb:
            assert r[x.RSP] == sp
            out += f"{mem.read(sp+344,8)} {mem.read(sp+16,8)} "
        if pc == 0x3c10bed:
            return out+"skip"
        if pc in (0x3c106ce,0x3c10879,0x3c1097d,0x3c1099e,0x3c109b9):
            uid = mem.read(r[x.RDX],1) if ins[pc].mnemonic == "call" else 0
            return out+f"{mem.read(sp+72,8)} {uid}"
        op = ins[pc]
        if op.mnemonic != "call":
            pc = step(pc)
            continue
        a,b,c = r[x.RDI],r[x.RSI],r[x.RDX]
        if pc in (0x3c102c0,0x3d4e526):
            m.push(pc+op.size)
            pc = 0x3d4e450 if pc == 0x3c102c0 else 0x3c07600
            continue
        if op.op_str == "0x47172c0":
            assert (a,b) in [(31,32),(33,34)]
            ret,data = 123,x.POISON
        else:
            assert op.op_str in ("0x3ed2180","0x3ed2280")
            first = op.op_str == "0x3ed2180"
            assert a == state+(88 if first else 232) and b == 123
            out += ("P" if first else "Q")+str(mem.read(c,8))+" "
            ret,data = (t,i) if first else (u,j)
        for reg in x.VOLATILE:
            r[reg] = x.POISON
        r[x.RAX],r[x.RDX] = ret,data
        pc += op.size
    raise AssertionError("no exit")


maps = [(0,1,2,2,1,2),(1,0,0,1,1,1),(2,2,top,2,1,top),
        (2,3,2,1,1,0),(2,1,0,0,1,0),(2,1,1,1,1,0),
        (2,1,1,2,2,top),(2,1,1,2,3,2),(2,1,0,2,1,1)]
paths = [(4999999,2,1,4),(5000000,2,1,3),(1<<63,2,2,4),
         (top,2,1,4),(2000000,2,2,4),(top,1,2,4)]

if __name__ == "__main__":
    cases = []
    for key,hit,mapping,path in itertools.product(
            [8,9,19,20,29,1<<63,top],[0,1],maps,paths):
        w = (key,hit,*mapping,*path)
        cases.append((w,oracle(*w)))
    for w,result in cases[::31]:
        print(w,result)
    compare(q,cases,"fifth_keys.binary_search(&row[0])","fifth_keys.binary_search(&row[1])")
    compare(q,cases,"map_err(FillStop::Fallback)?","map_err(FillStop::Fallback)? == false")
