"""Static volume continuation of the priced-dispatch caller. MIT."""
from pathlib import Path
from collections import Counter
import sys
import itertools

q = Path(__file__).resolve().parent
sys.path.insert(0,str(q.parent / "priced-dispatch"))
from check_call import oracle, fixture, mem, m, x, r, base, state, sp, put, ins, cache, edge, v, compare, top

diagnostics = {0x3c10d82:"UserRaw",0x3c10fc2:"UserScaled",0x3c10fe6:"UserRaw",
               0x3c11010:"Key",0x3c1119d:"AggregateScaled",0x3c111c5:"AggregateRaw"}
for pc in diagnostics:
    edge(ins[pc],0x64e4ea8,0x4524e40)
edge(ins[0x3c10be7],0x64df4a0,0x635de30)
for pc in (0x3c10cb1,0x3c10cf2,0x3c10d4c,0x3c10ea6,0x3c10ee7,0x3c10f4c,
           0x3c10f86,0x3c10f8e,0x3c110c7,0x3c110cf):
    target = ins[pc].operands[0].imm
    assert v.fde(target)[0] == target
    print(hex(pc),"FDE",*map(hex,v.fde(target)))
visits = Counter()
totals = [base+5000,base+5200]
pairs = [a+64 for a in totals]+[base+5400,base+5416,base+5432]


def returned(pc,value):
    for reg in x.VOLATILE+(x.RDX,):
        r[reg] = x.POISON
    r[x.RAX] = value
    return pc+ins[pc].size


def volume(w,key,marker,seed,halt):
    first = oracle(*w)
    out = first.split("S")[0]
    if "skip" in first:
        pc = 0x3c10bed
    else:
        assert " D" in first
        out += "D "
        pc = returned(0x3c10bc9,x.POISON)
    mem.write(base+632,4,key)
    mem.write(base+644,1,marker)
    for i,addr in enumerate(pairs):
        put(addr,(seed-i)&top)
        put(addr+8,seed)
    events = 0
    for _ in range(600):
        visits[pc] += 1
        if pc == 0x3c11110:
            assert r[x.RSP] == sp+456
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
        event = ""
        if pc == 0x3c10be7:
            assert (u,t,z) == (4096,32,0)
        elif i.op_str == "0x4717440":
            user = mem.bytes_at(z,20)
            uid = user[0]
            assert uid in (1,2) and user == bytes([uid])*20
            event = f"U{uid}"
            ret = 99
        elif i.op_str == "0x3ee69c0":
            assert u == state+0x388 and t == 99 and mem.bytes_at(mem.read(z,8),20) == user
            ret = 0 if marker else base+5500
        elif i.op_str == "0x4717fb0":
            if marker:
                assert mem.bytes_at(u+24,20) == user
            ret = totals[uid-1]
        elif pc == 0x3c10f86:
            assert t == totals[uid-1]+32
            event = f"K{uid},{z}"
        elif pc == 0x3c10f8e:
            ret = pairs[uid+1]
        elif pc == 0x3c110c7:
            assert t == state+0x4d0
            event = f"G{z}"
        elif pc == 0x3c110cf:
            ret = pairs[4]
        else:
            assert (u,t) == (0,0x6493948)
            name = diagnostics[pc]
            if name == "Key":
                lane = r[x.RBX]
                name += f"({lane})"
                addr = pairs[uid+1]+lane*8
            else:
                addr = pairs[4 if name.startswith("Aggregate") else uid-1]+8*name.endswith("Raw")
            event = f"O{name},{mem.read(addr,8)}"
        if event:
            events += 1
            out += event+" "
            if events == halt:
                out += "stop "
                break
        pc = returned(pc,ret)
    else:
        raise AssertionError("no return")
    def read(addr):
        return [mem.read(addr+i,8) for i in (0,8)]
    return out+str(read(base+1800))+" "+str(list(map(read,pairs)))


if __name__ == "__main__":
    cases = []
    paths = [(1,0,47620),(1,0,95238),(1,1,606061),(1,0,95239),(1,1,12000001),
             (2,3,1),(3,1,19000001),(3,3,1)]
    for sel,path,side,marker,same,seed in itertools.product(
            [0,1],paths,[(2,1),(1,3),(1,4)],[0,1,255],[0,1],[100,top]):
        w = fixture(sel,*path,1,2,0,*side,0,1,2,4096,same)
        for halt in ([0] if seed == 100 or marker == 255 else range(14)):
            args = (0xf0123456,marker,seed,halt)
            cases.append((w+args,volume(w,*args)))
    for pc in sorted([*diagnostics,0x3c10be7,0x3c10cb1,0x3c10ea6,0x3c110c7,0x3c11110]):
        print(hex(pc),visits[pc])
        assert visits[pc]
    for w,out in cases[::113]:
        print(w[:4],w[-4:],out)
    compare(q,cases,"raw_credit: raw / 1_000_000","raw_credit: amount.credit")
    compare(q,cases,"(self.peer, !matched)","(self.peer, matched)")
    compare(q,cases,"current_only && selected != 0","current_only")
    compare(q,cases,"if self.scaled >= 1_000_000 {\n                add(","if self.scaled > 1_000_000 {\n                add(")
