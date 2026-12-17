"""MIT. Trace the dense reserve arm through vacant volume entry."""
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

def trace(t, hashes, h, items, corrupt):
    n = t.n
    rows = [default+word(x)+key(i) for i,x in enumerate(hashes,1)]
    user = key(250)
    found,_ = find.run_find(image,fc,find.S_FB,(t,[r[88:] for r in rows],user,h))
    assert found[2] is None
    m = push.new_machine(image,pc,shape)
    run = m.run
    m.run = lambda entry: run(entry,limit=30000)
    ref = push.lay_case(m,shape,dict(table=t,growth=0,items=items,cap=len(rows)+1,
                                      rows=rows,key=user,value=bytes(80),fail=[]))
    head,vec = ref["head"],ref["vec"]
    ent = m.arena(96)
    push.fill(ent,0,word(head)+word(vec)+word(h)+user+push.PAD[:20])
    m.regs[7] = ent.base
    status,loc = push.outcome(m,push.S_EB)
    assert push.R_B in m.seen and 0x3ee20d2 in m.seen
    if corrupt:
        assert loc == 0x647a8e0 and 0x3ee22e5 not in m.seen
        label = f"Err(ReserveBounds({m.regs[7]}))"
    else:
        assert status == "ok" and m.rehash == 1 and 0x3ee22e5 in m.seen
        index,rem = divmod(m.regs[0]-m.load(vec+8,8),112)
        assert not rem
        label = f"Ok({index})"
        stats["redirect"] += int(index<len(rows))
        rows.append(default+word(h)+user)
    stats[status] += 1
    ctrl = m.load(head,8)
    size = m.load(head+8,8)+1
    assert size == (n if corrupt else n*2) and m.load(vec+16,8)==len(rows)
    c = list(push.peek(m,ctrl,size+16))
    b = [m.load(ctrl-8*(i+1),8) if c[i]<128 else 0 for i in range(size)]
    out = f"{label} {m.load(head+16,8)} {m.load(head+24,8)} {c} {b}"
    for i,row in enumerate(rows):
        assert push.peek(m,m.load(vec+8,8)+112*i,108)==row
        out += f" {row[107]} {int.from_bytes(row[80:88],'little')}"
    return out

def corpus():
    for n in [4,8,16,32,64,128]:
        cap = push.full_cap(n)
        for seed in range(12):
            for mode in range(4):
                t = push.RawTable(n)
                hashes = []
                for i in range(cap):
                    h = ((i%126)<<57) | ((seed*13 + i*(seed%3))%(2*n))
                    t.insert(h,i)
                    hashes.append(h)
                slots = [j for j in range(n) if t.ctrl[j]<128]
                items = cap
                if mode == 1:
                    items = cap//2
                    for j in slots[items:]:
                        t.set_ctrl(j,128)
                    hashes = [hashes[t.vals[j]] for j in slots[:items]]
                    for i,j in enumerate(slots[:items]):
                        t.vals[j] = i
                if mode == 2:
                    t.vals[slots[-1]] = cap
                if mode == 3:
                    items -= 1
                    t.vals[slots[-1]] = cap
                h = (127<<57) | (seed%2*n + t.ctrl.index(255))
                args = [n,len(hashes),0,items,250,h,*t.ctrl,*t.vals,*hashes]
                yield args,trace(t,hashes,h,items,mode==2)

cases = list(corpus())
print(sorted(stats.items()))
for old,new in [("controls.iter().zip(buckets.iter())","controls.iter().zip(buckets.iter()).rev()"),
                ("let mut remaining = self.items;","let mut remaining = next.rows.len();"),
                ("next.space(stored)?","next.space(stored & (old - 1) as u64)?")]:
    compare(q,cases,old,new)
