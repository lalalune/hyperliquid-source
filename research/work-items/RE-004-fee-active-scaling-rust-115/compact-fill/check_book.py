"""Static #115 caller -> entry -> or_default -> fill writes. MIT."""
import itertools, sys
from pathlib import Path
from collections import Counter
q=Path(__file__).resolve().parent
sys.path[:0]=[str(q.parent/s) for s in ("fill-volume","volume-ring")]
from check_volume import (oracle,fixture,base,state,mem,r,m,x,returned,compare,
                          diagnostics,top,put,ins,cache,sp)
import check_ring as ring

# Continue in one instruction machine, including the caller's stack record.
ring.m,ring.mem,ring.r=m,mem,r
users=[base+5000,base+5200]
headers=[p+32 for p in users]+[state+0x4d0]
routes={pc:(a,stop) for pc,a,b,c,stop in ring.calls}
routes.update({pc+8:(b,0) for pc,a,b,c,stop in ring.calls})
counts=Counter()

def words(addr):
    return [mem.read(addr,8),mem.read(addr+8,8)]

def row(p,j):
    cap,data=words(p)
    return data+24*((mem.read(p+16,8)+j)%cap)

def book(w,key,marker,seed,sizes):
    first=oracle(*w)
    out=first.split("S")[0]
    if "skip" in first:
        pc=0x3c10bed
    else:
        assert " D" in first
        pc=returned(0x3c10bc9,x.POISON)
        out+="D "
    mem.write(base+632,4,key)
    mem.write(base+644,1,marker)
    args=[key,marker,seed]
    for i,(p,n) in enumerate(zip(headers,sizes)):
        if i<2:
            ring.put(p+32,seed,i+1)
        ring.put(p,67,base+12000+i*2048,66-i,n)
        args.append(n)
        for j in range(n):
            label=(4*(j-n//2)) & ring.mask
            values=(label,(seed-j-i)&top,(seed-2*i)&top)
            ring.put(row(p,j),*values)
            args.extend(values)
    touched={}
    for _ in range(700):
        if pc==0x3c11110:
            assert r[x.RSP]==sp+456
            out+="done "
            counts["return"]+=1
            break
        i=ins[pc]
        if i.mnemonic!="call":
            if pc not in cache:
                cache[pc]=x.decode(m.read_code,pc)
                assert cache[pc].next==pc+i.size
            pc=m.step(cache[pc])
            continue
        u,t,z=r[x.RDI],r[x.RSI],r[x.RDX]
        ret=x.POISON
        if pc in routes:
            target,stop=routes[pc]
            assert i.operands[0].imm==target
            if stop:
                idx=uid-1 if pc==0x3c10f86 else 2
                header=headers[idx]
                assert t==header and z==key
                record=u
            else:
                assert u==record
                hit=mem.read(record,8)
                counts["hit" if hit else "insert"]+=1
                if idx in touched:
                    assert hit
                    counts["alias"]+=1
                    counts["alias after hit" if touched[idx] else "alias after insert"]+=1
                touched[idx]=hit
            before=r[x.RSP]
            if ring.run(target,stop):
                assert stop and mem.read(header+24,8)==0
                saved=r[x.RSI]
                assert mem.read(saved+24,8)==64
                mem.put_bytes(header,mem.bytes_at(saved,32))
                out+=f"G{key} " if idx==2 else f"P{uid},{key} "
                counts["aggregate promotion" if idx==2 else "user promotion"]+=1
                break
            assert r[x.RSP]==before
            if not stop:
                pair=r[x.RAX]
                assert mem.read(pair-8,4)==key
            pc+=i.size
            continue
        if pc==0x3c10be7:
            assert (u,t,z)==(4096,32,0)
        elif i.op_str=="0x4717440":
            user=mem.bytes_at(z,20)
            uid=user[0]
            assert uid in (1,2) and user==bytes([uid])*20
            ret=99
        elif i.op_str=="0x3ee69c0":
            assert u==state+0x388 and t==99 and mem.bytes_at(mem.read(z,8),20)==user
            ret=base+5500
        elif i.op_str=="0x4717fb0":
            ret=users[uid-1]
        else:
            assert (u,t)==(0,0x6493948)
            name=diagnostics[pc]
            if name=="Key":
                lane=r[x.RBX]
                addr=pair+8*lane
                name+=f"({lane})"
            elif name.startswith("Aggregate"):
                addr=pair+8*name.endswith("Raw")
            else:
                addr=users[uid-1]+64+8*name.endswith("Raw")
            counts[name]+=1
            out+=f"O{name},{mem.read(addr,8)} "
        pc=returned(pc,ret)
    else:
        raise AssertionError("caller failed to stop")
    out+=str(words(base+1800))
    for i,p in enumerate(headers):
        if i<2:
            out+=" "+str(words(p+32))
        out+=" |"
        for j in range(mem.read(p+24,8)):
            a=row(p,j)
            out+=f" {mem.read(a,4)} {mem.read(a+8,8)} {mem.read(a+16,8)}"
    return w+tuple(args),out

if __name__=="__main__":
    cases=[]
    for sel,same,marker,seed,key,sizes in itertools.product(
        [0,1],[0,1],[0,1,255],[100,top],[0,1,0xffffffff,0x80000000,4],
        [(0,0,0),(3,5,2),(64,0,1),(1,64,3),(3,2,64)]):
        for path,side in [((1,1,12000001),(1,4)),((1,0,47620),(1,4)),((1,1,606061),(2,1))]:
            w=fixture(sel,*path,1,2,0,*side,0,1,2,4096,same)
            cases.append(book(w,key,marker,seed,sizes))
    print("events",sorted(counts.items()))
    assert all(counts[k] for k in ("alias","insert","hit","user promotion","aggregate promotion","Key(1)","AggregateRaw"))
    for j in (0,450,453,477,812,1251,1377,1566):
        args,result=cases[j]
        print(args[:4],args[83:86],result)
    compare(q,cases,"self.resolved(user)?.rows, key","self.resolved(user)?.rows, key ^ 1")
    compare(q,cases,"self.aggregate, key","self.aggregate, key ^ 1")
    compare(q,cases,"(self.peer, !matched)","(self.peer.filter(|id| Some(*id) != self.current), !matched)")
