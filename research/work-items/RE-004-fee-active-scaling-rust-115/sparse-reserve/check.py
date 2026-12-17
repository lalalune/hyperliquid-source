"""MIT. Trace the sparse reserve arm through vacant volume entry."""
from pathlib import Path
from collections import Counter
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "user-probe"))
from probe import (image, pe, push, shape, pc, default, key, word, compare, v, find, fc)

lo, hi = pe[push.R_B]
assert v.fde(lo)[:2] == (lo, hi)
print("reserve",hex(lo),hex(hi), image.read(lo,hi-lo).hex())
print("tag mask",image.read(0x454f80,16).hex())
stats = Counter()

def trace(t, hashes, h, corrupt):
    n = t.n
    rows = [default+word(x)+key(i) for i,x in enumerate(hashes,1)]
    user = key(250)
    found,_ = find.run_find(image,fc,find.S_FB,(t,[r[88:] for r in rows],user,h))
    assert found[2] is None
    m = push.new_machine(image,pc,shape)
    run = m.run
    m.run = lambda entry: run(entry,limit=30000)
    ref = push.lay_case(m,shape,dict(table=t,growth=0,items=len(rows),cap=len(rows)+1,
                                      rows=rows,key=user,value=bytes(80),fail=[]))
    head,vec = ref["head"],ref["vec"]
    ent = m.arena(96)
    push.fill(ent,0,word(head)+word(vec)+word(h)+user+push.PAD[:20])
    m.regs[7] = ent.base
    status,loc = push.outcome(m,push.S_EB)
    assert push.R_B in m.seen and 0x3ee1d32 in m.seen,(n,len(rows),status,loc,m.rehash,hex(max(m.seen)),list(t.ctrl))
    for addr,name in [(0x3ee1eb0,"keep"),(0x3ee200a,"swap"),(0x3ee2040,"move")]:
        stats[name] += int(addr in m.seen)
    if corrupt:
        assert loc == 0x647a8e0
        label = f"Err(ReserveBounds({m.regs[7]}))"
    else:
        assert status == "ok" and m.rehash == 1
        index,rem = divmod(m.regs[0]-m.load(vec+8,8),112)
        assert not rem
        label = f"Ok({index})"
        rows.append(default+word(h)+user)
    stats[status] += 1
    ctrl = m.load(head,8)
    assert m.load(head+8,8)+1 == n and m.load(vec+16,8)==len(rows)
    c = list(push.peek(m,ctrl,n+16))
    b = [m.load(ctrl-8*(i+1),8) for i in range(n)]
    out = f"{label} {m.load(head+16,8)} {m.load(head+24,8)} {c} {b}"
    for i,row in enumerate(rows):
        assert push.peek(m,m.load(vec+8,8)+112*i,108)==row
        out += f" {row[107]} {int.from_bytes(row[80:88],'little')}"
    return out

def corpus():
    for n in [4,8,16,32,64,128]:
        cap = push.full_cap(n)
        for seed in range(24):
            t = push.RawTable(n)
            count = [0,cap//2-1,min(cap//3,cap//2-1)][seed%3]
            hashes = []
            for i in range(cap):
                h = ((i%126)<<57) | ((seed*7 + (i%3 if seed%2 else 0))%n)
                t.insert(h,i)
            slots = sorted((t.vals[j],j) for j in range(n) if t.ctrl[j]<128)
            for i,j in slots:
                if (i - int(seed%2 and count>1)) % cap < cap-count:
                    t.set_ctrl(j,128)
                else:
                    hashes.append(((i%126)<<57) | ((seed*7 + (i%3 if seed%2 else 0))%n))
                    t.vals[j] = len(hashes)-1
            h = (127<<57) | t.ctrl.index(255)
            for corrupt in range(1+int(count>0)):
                if corrupt:
                    t.vals[next(j for j in range(n) if t.ctrl[j]<128)] = count
                args = [n,count,0,count,250,h,*t.ctrl,*t.vals,*hashes]
                yield args,trace(t,hashes,h,corrupt)

cases = list(corpus())
print(sorted(stats.items()))
for old,new in [("self.items >= capacity / 2","self.items + 1 >= capacity / 2"),
                ("group(i) == group(next)","group(i) == group(next) && i == next"),
                ("self.buckets.swap(i, next);","self.buckets[next] = index; self.mark(i, 255);")]:
    compare(q,cases,old,new)
