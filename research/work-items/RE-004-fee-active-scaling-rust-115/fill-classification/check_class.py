"""Static #115 caller, from mode dispatch to packing or first stop. MIT."""
from pathlib import Path
import itertools
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "fill-scale"))
from check_scale import setup, step, base, sp, compare, x, mem, r, ins, v, decode, edge, scale

for a,b in [(0x3c106d3,0x3c10749),(0x3c107dc,0x3c10855),
            (0x3c1087e,0x3c1095f),(0x3c11167,0x3c11191),(0x3c111e1,0x3c1120b)]:
    ins.update(decode(a,b))
edge(ins[0x3c11250],0x64df620,0x1680cbf)
for pc in (0x3c111ed,0x3c11173):
    edge(ins[pc],0x64e4ea8,0x4524e40)
for pc in (0x3c1054d,0x3c10560,0x3c105b1,0x3c105c4):
    dest = ins[pc].operands[0].imm
    assert v.fde(dest)[0] == dest
    print(hex(pc), "call FDE", *map(hex,v.fde(dest)))

top = (1<<64)-1
state = base+800
cells = base+1800
root = base+2048
entries = base+3000


def put(a,value):
    mem.write(a,8,value)


def node(addr,keys,children=()):
    mem.write(addr+98,2,len(keys))
    for i,k in enumerate(keys):
        put(addr+8+8*i,k)
    for i,c in enumerate(children):
        put(addr+104+8*i,c)


def oracle(sel,kind,gross,count,key,tree,length,t,i,linked,u,j,raw,mode,n,dst):
    setup(sel,0,1,count,kind,1,0,2,gross)
    put(base+992,key)
    put(base+296*sel+104,8000)
    put(base+296*sel+112,n)
    put(cells,top-1)
    put(cells+8,7)
    put(state+528,root if tree else 0)
    put(state+536,1)
    node(root,[19,1<<63],[root+200,root+400,root+600])
    for k,off in [(9,200),(29,400),(top,600)]:
        node(root+off,[k])
    for off,value in [(96,entries),(104,length),(144,31),(152,32),
                      (248,linked),(288,33),(296,34)]:
        put(state+off,value)
    for off,value in enumerate([10,19,111,20,29,222]):
        put(entries+8*off,value)
    pc = scale(raw,256,0,mode,0x3fe0000000000000)
    out = ""
    for _ in range(550):
        if pc == 0x3c1123a:
            return "fail"
        if pc in (0x3c11215,0x3c11250):
            assert r[x.RDX] == (0x6476678 if pc == 0x3c11215 else 0x6493b30)
            return out+f"B{r[x.RDI]},{r[x.RSI]}"
        if pc == 0x3c10bed:
            return out+"skip"
        if pc == 0x3c10aa0:
            out += f"D{r[x.RBP]}"
            break
        op = ins[pc]
        if op.mnemonic != "call":
            pc = step(pc)
            continue
        a,b,c = r[x.RDI],r[x.RSI],r[x.RDX]
        ret = data = x.POISON
        if pc in (0x3c1054d,0x3c105b1):
            assert (a,b) == ((31,32) if pc == 0x3c1054d else (33,34))
            ret = 123
        elif pc in (0x3c10560,0x3c105c4):
            first = pc == 0x3c10560
            assert a == state+(88 if first else 232) and b == 123
            out += ("P" if first else "Q")+str(mem.read(c,8))+" "
            ret,data = (t,i) if first else (u,j)
        elif op.op_str == "0x4717440":
            uid = mem.read(c,1)
            assert mem.bytes_at(c,20) == bytes([uid])*20 and uid in (1,2)
            ret = 99
        elif op.op_str == "0x3ee6280":
            ret = base+1600
        elif op.op_str == "0x4717c50":
            ret = base+1500
        elif op.op_str == "0x3cd7aa0":
            assert b == base+1660
            out += f"L{uid},{c} "
        elif op.op_str == "0x3f14bc0":
            cell = cells+8*(uid-1)
            ret = cell
        elif pc in (0x3c111ed,0x3c11173):
            out += f"O{uid},{mem.read(cell,8)} "
        elif pc in (0x3c109e1,0x3c1125e):
            out += f"E{a},{b}"
            break
        elif pc == 0x3c10a0f:
            out += f"A{a} "
            ret = dst
        else:
            assert pc == 0x3c10a5b
            out += f"C{a},{b},{c} "
            ret = a
        for reg in x.VOLATILE:
            r[reg] = x.POISON
        r[x.RAX],r[x.RDX] = ret,data
        pc += op.size
    else:
        raise AssertionError("no exit")
    return out+" "+str([mem.read(cells+off,8) for off in (0,8)])


cases = []
maps = [(0,1,2,2,1,2),(1,0,0,1,1,1),(1,0,0,2,1,2),
        (2,2,top,2,1,top),(2,3,2,1,1,0),(2,1,0,0,1,0),
        (2,1,1,2,2,top),(2,1,1,2,3,2),(2,1,0,2,1,1)]
paths = [(1,4,2,2000000,0,1,4096),(1,3,2,9999999,1,0,0),
         (1,4,2,3999999,2,1,0),(2,4,2,top,0,0,0),
         (2,4,1,top,1,0,0),(2,4,1,top,2,0,0)]
for sel,tree,key,mapping,path in itertools.product(
        [0,1],[0,1],[8,9,19,20,29,1<<63,top],maps,paths):
    kind,gross,count,*tail = path
    w = (sel,kind,gross,count,key,tree,*mapping,*tail)
    cases.append((w,oracle(*w)))
for w,result in cases[::61]:
    print(w,result)
compare(q,cases,"current_only(row[0]","current_only(row[1]")
compare(q,cases,"index >= self.linked_count","index > self.linked_count")
