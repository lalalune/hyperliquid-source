"""RE-004 static fill entry through distribution. MIT."""
from collections import Counter
from pathlib import Path
import itertools
import struct
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "spot-fill"))
from check_spot import base, sp, compare, x, mem, r, v, decode, edge, m, put, node, state, top

ins = {}
for entry in (0x3c10000,0x434f660,0x3d4e450,0x3c07600,0x3c1ae50):
    lo,hi = v.fde(entry)
    assert lo == entry
    print("FDE",hex(lo),hex(hi))
    if entry != 0x3c1ae50:
        ins.update(decode(lo,hi))
for pc in (0x3c111ed,0x3c11173):
    edge(ins[pc],0x64e4ea8,0x4524e40)
edge(ins[0x3d4e526],0x64e4ec8,0x3c07600)
assert ins[0x3c10bc9].op_str == "0x3c1ae50"
targets = {0x3c1029b:0x434f660,0x3c102c0:0x3d4e450,0x3d4e526:0x3c07600}
cache = {}
visits = Counter()
high = 1<<63


def argument(addr):
    # Exclude padding, and payloads without an active discriminant.
    data = mem.bytes_at(addr,120)
    kind = mem.read(addr,8)
    assert kind in (0,1)
    end = 48 if mem.read(addr+40,8) == high else 92
    return (data[:36 if kind else 8]+data[40:end]+data[96:]).hex()


def oracle(sel,owner,quote,price,a,b,stop,dst,context,*pair):
    mem.reset(9000)
    r[:] = [x.POISON]*16
    r[x.RSP],r[x.RDI],r[x.RSI],r[x.RDX],r[x.RCX] = sp+456,state,base,sel,context
    mem.put_bytes(base,struct.pack("<74Q",*pair))
    cells = base+1800
    for off,n in [(592,price),(600,1),(608,3),(1800,a),(1808,b),(2032,owner),(2040,quote)]:
        put(base+off,n)
    for off,n in [(24,base+2000),(32,2),(48,base+6000),(56,4),
                  (0x350,base+2400),(0x358,0),(0x338,base+2700),(0x340,0),
                  (0x2f8,high),(0x300,base+3000),(0x308,0),(0x210,base+3300),
                  (0x218,0),(104,0),(456,0x3fe0000000000000),
                  (664,high),(672,base+4000),(680,0)]:
        put(state+off,n)
    for off,keys in [(2400,[1]),(2700,[1,2]),(3000,[2]),(3300,[1])]:
        node(base+off,keys)
    mem.write(base+4186,2,3)
    for k,n in enumerate([7,11,3000000]):
        put(base+4008+8*k,k)
        put(base+4096+8*k,n)
        mem.put_bytes(base+6072+k*344,bytes([1,2]))
    pc = 0x3c10000
    out = ""
    for _ in range(1200):
        visits[pc] += 1
        if pc in targets:
            if pc != 0x3d4e526:
                assert ins[pc].operands[0].imm == targets[pc]
            m.push(pc+ins[pc].size)
            pc = targets[pc]
            continue
        if pc in (0x3c10bc9,0x3c10bed):
            out += f"S{mem.read(sp+344,8)} "
            if pc == 0x3c10bed:
                out += "skip"
            else:
                assert (r[x.RSI],r[x.RCX]) == (sp+384,sp+200)
                out += f"D{r[x.RDI]},{mem.bytes_at(r[x.RSI],20).hex()},{r[x.RDX]},{argument(r[x.RCX])}"
            break
        i = ins[pc]
        if i.mnemonic != "call":
            if pc not in cache:
                cache[pc] = x.decode(m.read_code,pc)
                assert cache[pc].next == pc+i.size
            pc = m.step(cache[pc])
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
            assert t == base+1500+160 and z == quote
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


def fixture(sel,owner,quote,price,a,b,stop,kind,gross,tag,n,remaining,dst,same):
    pair = bytearray((i*17+5)%256 for i in range(592))
    for i in range(2):
        j = i*296+256
        pair[j:j+20] = bytes([1 if same else i+1])*20
    for off,num in [(56,kind),(64,1),(96,tag),(104,8000),(112,n),(120,remaining),(152,gross)]:
        struct.pack_into("<Q",pair,296*sel+off,num)
    return (sel,owner,quote,price,a,b,stop,dst,base+700,*struct.unpack("<74Q",pair))


if __name__ == "__main__":
    cases = []
    for sel,path,cells,stop,side,same in itertools.product(
            [0,1],[(1,0,47619),(1,0,47620),(1,1,3000001),(2,3,1),(3,1,3000001),(3,3,top)],
            [(top,top-1),(1,2)],range(5),
            [(2,5,0,2,1,0),(0,0,high,7,3,0),(3,3,0,0,2,0),(1,4,0,1,2,4096),
             (0,9,7,2,0,8192),(1,5,0,1,0,0),(1,3,0,1<<58,0,0)],[0,1]):
        w = fixture(sel,*path,*cells,stop,*side,same)
        cases.append((w,oracle(*w)))
    for pc in sorted([*targets,0x3c10bc9,0x3c10bed,0x3c109e1,0x3c1125e,0x3c111ed,0x3c11173]):
        print(hex(pc),visits[pc])
        assert visits[pc]
    for w,out in cases[::151]:
        print(w[:9],out)
    compare(q,cases,".credit_then_distribute(ledger, amount.credit", ".credit_then_distribute(ledger, amount.scaled")
    compare(q,cases,"put(&mut argument, 40, h.length);","put(&mut argument, 40, 0);")
