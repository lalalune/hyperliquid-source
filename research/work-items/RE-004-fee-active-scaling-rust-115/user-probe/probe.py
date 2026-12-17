"""RE-004 #3913. Join decoded find_b and entry_b on one table snapshot. MIT."""
from collections import Counter
from pathlib import Path
from itertools import product
import sys

q = Path(__file__).resolve().parent
sys.path[:0] = ["tools", str(q.parent / "secondary-entry")]
import ledger_maps_115 as find
import ledger_push_115 as push
from replay import compare, v

data = Path(push.BINARY).read_bytes()
print("node", push.check_digest(data))
image = push.Image(data)
fc, fe = find.decode_subjects(image, find.Fdes(image))
pc, pe = push.decode_subjects(image, push.Fdes(image))
shape = push.SHAPE[push.S_PB]
for fn in (find.S_FB, push.S_EB, push.S_PB):
    lo, hi = (fe | pe)[fn]
    assert v.fde(fn)[:2] == (lo, hi)
    print("FDE",hex(lo),hex(hi),image.read(lo,hi-lo).hex())
for site in (0x3c10cf2,0x3c10d4c,0x3c10ee7,0x3c10f4c,0x471800b):
    raw = image.read(site,5)
    assert raw[0] == 232
    print(hex(site),raw.hex(),hex(site+5+int.from_bytes(raw[1:],"little",signed=True)))

def word(n):
    return n.to_bytes(8,"little")

def key(i):
    return bytes(19)+bytes([i])

def resolve(t, rows, growth, items, user, h):
    result,probe = find.run_find(image,fc,find.S_FB,(t,[r[88:] for r in rows],user,h))
    if result[0]=="panic":
        assert result[1]==0x647a850
        return f"Err(ProbeBounds({probe.regs[7]}))",growth,items
    slot=result[2]
    m=push.new_machine(image,pc,shape)
    ref=push.lay_case(m,shape,dict(table=t,growth=growth,items=items,cap=len(rows)+1,
                                  rows=rows,key=user,value=bytes(80),fail=[]))
    head,vec=ref["head"],ref["vec"]
    ctrl=m.load(head,8)
    ent=m.arena(96)
    push.fill(ent,0,word(head if slot is None else 0)+word(vec)+
              word(h if slot is None else ctrl-8*slot)+user+push.PAD[:20])
    m.regs[7]=ent.base
    status,loc=push.outcome(m,push.S_EB)
    assert not m.rehash and not m.grow_calls
    t.ctrl[:]=push.peek(m,ctrl,t.n+16)
    t.vals[:]=[m.load(ctrl-8*(i+1),8) for i in range(t.n)]
    ptr=m.load(vec+8,8)
    rows[:]=[push.peek(m,ptr+112*i,108) for i in range(m.load(vec+16,8))]
    if status=="ok":
        index,rem=divmod(m.regs[0]-ptr,112)
        assert not rem and index<len(rows)
        label=f"Ok({index})"
    elif loc==0x647aa78:
        label="Err(ItemOverflow)"
    else:
        assert loc==0x6493b60
        label=f"Err(EntryBounds({m.regs[7]}))"
    return label,m.load(head+16,8),m.load(head+24,8)

default = word(0)+word(8)+bytes(24)+word(8)+bytes(32)
def corpus():
    stats=Counter()
    for n,start,tag,mode in product((4,8,16,32,64,128),(0,1,-1,-3),(0,55,127),range(10)):
        t=push.RawTable(n)
        h=(tag<<57)|(start%n)
        length=min(n-2,33)
        for j in range(length):
            slot=(start+j)%n
            t.set_ctrl(slot,tag)
            t.vals[slot]=j
        rows=[default+word(i)+key(i) for i in range(1,length+1)]
        user=[1,length,99,99,99,length,99,99,99,99][mode]
        growth=3
        items=length
        if mode in (3,5):
            t.set_ctrl(start%n,128)
            growth=0
        if mode==4:
            t.vals[start%n]=length
        if mode==6:
            items=length-1
        if mode==7:
            items=length+1
        if mode==8:
            items=2**64-1
        if mode==9:
            t.set_ctrl(start%n,tag^64)
        args=[n,length,growth,items,user,h,*t.ctrl,*t.vals]
        label,growth,items=resolve(t,rows,growth,items,key(user),h)
        stats[label.split("(")[0] if label.startswith("Ok") else label.split("(")[1].rstrip(")")]+=1
        out=f"{label} {growth} {items} {list(t.ctrl)} {t.vals}"
        for row in rows:
            assert row[:80]==default and row[88:107]==bytes(19)
            out+=f" {row[107]} {int.from_bytes(row[80:88],'little')}"
        yield args,out
    print("results",sorted(stats.items()))

if __name__=="__main__":
    cases=list(corpus())
    for old,new in [("let index = self.items;","let index = self.rows.len();"),
                    ("if row.user == user","if row.user[..16] == user[..16]"),
                    ("start + group * 16","start + group.min(1) * 16")]:
        compare(q,cases,old,new)
