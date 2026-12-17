"""Continuous static caller replay with synthetic lookup returns. MIT."""
from pathlib import Path
import itertools
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "fill-route"))
from check_route import setup, step, base, sp, compare, x, m, mem, r, ins, v, decode, edge

for a,b in [(0x3c106d3,0x3c10749),(0x3c107dc,0x3c10855),
            (0x3c1087e,0x3c1095f),(0x3c11167,0x3c11191),(0x3c111e1,0x3c1120b)]:
    ins.update(decode(a,b))
for pc in (0x3c111ed,0x3c11173):
    edge(ins[pc],0x64e4ea8,0x4524e40)
for address in (0x4717440,0x3ee6280,0x4717c50,0x3cd7aa0,0x3f14bc0,0x4524e40):
    lo,hi = v.fde(address)
    assert lo == address
    print("helper FDE",hex(lo),hex(hi))


def oracle(sel,flag,gross,same,a,b,credit,stop,n,dst):
    setup(sel,flag,1,2,1,1,0,2,gross)
    if same:
        mem.put_bytes(base+296+256,bytes([1])*20)
    cells = base+1800
    for addr,value in [(sp+16,credit),(cells,a),(cells+8,b),
                       (base+296*sel+104,8000),(base+296*sel+112,n)]:
        mem.write(addr,8,value)
    pc = 0x3c105eb
    out = ""
    for _ in range(350):
        if pc == 0x3c10aa0:
            out += f"D{r[x.RBP]}"
            break
        i = ins[pc]
        if i.mnemonic != "call":
            pc = step(pc)
            continue
        u,t,z = r[x.RDI],r[x.RSI],r[x.RDX]
        ret = x.POISON
        if pc in (0x3c106ce,0x3c10879):
            user = mem.bytes_at(z,20)
            uid = user[0]
            assert user == bytes([uid])*20 and uid in (1,2)
            out += f"L{uid},{mem.read(sp+72,8)} "
            if stop == uid:
                out += "stop"
                break
            ret = 99
        elif i.op_str == "0x3ee6280":
            assert t == 99 and mem.bytes_at(mem.read(z,8),20) == user
            ret = 0 if sel else base+1600
        elif i.op_str == "0x4717c50":
            if sel:
                assert mem.bytes_at(u+24,20) == user
            ret = base+1500
        elif i.op_str == "0x3cd7aa0":
            assert t == base+1500+160 and z == 42
        elif i.op_str == "0x3f14bc0":
            cell = cells+8*(uid-1)
            ret = cell
        elif pc in (0x3c111ed,0x3c11173):
            assert (u,t) == (0,0x6493948)
            out += f"O{uid},{mem.read(cell,8)} "
            if stop == uid+2:
                out += "stop"
                break
        elif pc in (0x3c109e1,0x3c1125e):
            out += f"E{u},{t}"
            break
        elif pc == 0x3c10a0f:
            out += f"A{u} "
            ret = dst
        else:
            assert pc == 0x3c10a5b
            out += f"C{u},{t},{z} "
            ret = u
        for reg in x.VOLATILE+(x.RDX,):
            r[reg] = x.POISON
        r[x.RAX] = ret
        pc += i.size
    else:
        raise AssertionError("no exit")
    return out+" "+str([mem.read(cells+i,8) for i in (0,8)])


top = (1<<64)-1
cases = []
for sel,(flag,gross),same,(a,b,credit),stop,(n,dst) in itertools.product(
        [0,1],[(0,3),(0,4),(1,3)],[0,1],
        [(top,0,0),(0,top,1),(top,top,1),(top-1,top-2,1),(1,0,top),(3,4,5)],
        range(5),[(0,0),(1,4096),(1,0),(1<<58,0)]):
    w = (sel,flag,gross,same,a,b,credit,stop,n,dst)
    cases.append((w,oracle(*w)))
for w,trace in cases:
    if w[:7] == (0,0,4,0,top,top,1) and w[8:] == (1,0):
        print(w,trace)
compare(q,cases,"[self.peer, self.current]","[self.current, self.peer]")
compare(q,cases,"overflow(user, *word)", "*word = 0; overflow(user, *word)")
