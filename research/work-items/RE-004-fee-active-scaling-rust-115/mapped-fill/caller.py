"""RE-004 #3913. Physical volume map through priced fill. MIT."""
from pathlib import Path
from itertools import product
from collections import Counter
import sys
q=Path(__file__).resolve().parent
sys.path[:0]=[str(q.parent/d) for d in ("tree-fill","tree-shrink","user-probe")]
import check_fill as f
import shrink
import probe as p
from check_fill import m,mem,r,x,tree,base,state,ins,cache,returned,top
from probe import find,push,word
assert m is shrink.m
counts=Counter()
vec=state+0x370
head=vec+24
ctrl=base+9000
data=base+5000
agg=state+0x4d0

def run(w,key,marker,mode):
    first=f.oracle(*w)
    out=first.split("S")[0]
    if "skip" in first:
        pc=0x3c10bed
    else:
        assert " D" in first
        pc=returned(0x3c10bc9,x.POISON)
        out+="D "
    mem.write(base+632,4,key)
    mem.write(base+644,1,marker)
    tree.reset(m)
    shrink.live={}
    tree.put(agg,0,8,0,0)
    t=push.RawTable(16)
    rows=[]
    growth,items=14,0
    keys=(1806 if marker else 123,456)
    tree.put(state+0x3a8,*keys)
    hs=[find.run_hash(p.image,p.fc,find.S_H20,*keys,bytes([i])*20)[0][2] for i in (1,2)]
    if marker:
        assert hs[0]!=hs[1] and (hs[0]^hs[1])&((127<<57)|15)==0
    if mode:
        _,growth,items=p.resolve(t,rows,growth,items,bytes([1])*20,hs[0])
        rows[0]=rows[0][:64]+word(top)*2+rows[0][80:]
        if mode in (2,3):
            items=0 if mode==2 else 2
    def sync():
        tree.put(vec,4,data,len(rows),ctrl,15,growth,items)
        mem.put_bytes(ctrl,bytes(t.ctrl))
        for j,i in enumerate(t.vals):
            tree.put(ctrl-8*(j+1),i)
        for j,row in enumerate(rows):
            mem.put_bytes(data+112*j,row)
    sync()
    for _ in range(700):
        if pc==0x3c11110:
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
        u,a,b=r[x.RDI],r[x.RSI],r[x.RDX]
        ret=x.POISON
        if pc in f.routes:
            target,stop=f.routes[pc]
            assert i.operands[0].imm==target
            if stop:
                assert a==(address+32 if pc==0x3c10f86 else agg) and b==key
                counts["user key" if a!=agg else "aggregate"]+=1
            tree.run(target,shrink.allocate,shrink.indirect)
            pc+=i.size
            continue
        if pc==0x3c10be7:
            assert (u,a,b)==(4096,32,0)
        elif i.op_str=="0x4717440":
            assert (u,a)==keys
            user=mem.bytes_at(b,20)
            assert user in (bytes([1])*20,bytes([2])*20)
            out+=f"H{user[0]} "
            h=ret=hs[user[0]-1]
        elif i.op_str=="0x3ee69c0":
            assert (u,a)==(head,h) and mem.bytes_at(mem.read(b,8),20)==user
            assert f.words(b+8)==[data,len(rows)]
            rows[:]=[mem.bytes_at(data+112*j,108) for j in range(len(rows))]
            slot=find.run_find(p.image,p.fc,find.S_FB,(t,[row[88:] for row in rows],user,h))[0][2]
            ret=0 if slot is None else ctrl-8*slot
        elif i.op_str=="0x4717fb0":
            vacant=slot is None
            assert f.words(u)==[head if vacant else 0,vec]
            assert mem.read(u+16,8)==(h if vacant else ctrl-8*slot)
            if vacant:
                assert mem.bytes_at(u+24,20)==user
            counts[hex(pc),vacant]+=1
            label,growth,items=p.resolve(t,rows,growth,items,user,h)
            sync()
            if label.startswith("Err"):
                assert label==f"Err(EntryBounds({items-1}))"
                out+=f"bounds{items-1} "
                counts["bounds"]+=1
                break
            index=int(label[3:-1])
            address=ret=data+112*index
            if rows[index][88:]!=user:
                counts["redirect"]+=1
        else:
            name=f.diagnostics[pc]
            assert name in ("UserRaw","UserScaled")
            out+=f"O{name},{mem.read(address+64+8*(name=='UserRaw'),8)} "
            counts[name]+=1
            if mode==4:
                counts["stop"]+=1
                out+="halt "
                break
        pc=returned(pc,ret)
    else:
        raise AssertionError("loop")
    out+=f"{f.words(base+1800)} {growth} {items} {list(t.ctrl)} {t.vals}"
    for j in range(len(rows)+1):
        header=agg
        if j<len(rows):
            pos=data+112*j
            out+=f" {mem.read(pos+88,1)} {mem.read(pos+80,8)} {f.words(pos+64)}"
            header=pos+32
        out+=" R"
        for label,addr in tree.rows(header):
            out+=f" {label} {mem.read(addr,8)} {mem.read(addr+8,8)}"
    return w+(key,marker,mode,*hs),out

cases=[]
for sel,same,marker,key,mode,(quote,price) in product(
        (0,1),(0,1),(0,255),(2,0x80000000),range(5),[(1,12000001),(0,95238),(0,95239),(1,606061)]):
    w=f.fixture(sel,1,quote,price,1,2,0,1,4,0,1,2,4096,same)
    cases.append(run(w,key,marker,mode))
print("events",counts)
tree.report()
for j in (0,4,8,12,16,40):
    print("sample",j,cases[j][1])
p.compare(q,cases,"self.selected = Some(slot);","self.selected = Some(self.table.rows.len()-1);")
p.compare(q,cases,"if row.user == user","if row.user == user || row.hash >> 57 == hash >> 57")
p.compare(q,cases,"let index = usize::from(lane);","let index = usize::from(!lane);")
