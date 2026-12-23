"""MIT. The B-tree form of a funding row's samples in node #115
begin_block 0x54a9c70 (distribute_funding, run to the phase end 0x54aa9df
with the settlement cut, as distribute.py --through).

A row's sample map at row+0x138 is either the ring used by distribute.py
(capacity, pointer, head, length) or, when the word at row+0x138 is 1<<63,
a B-tree (root +0x140, height +0x148, length +0x150). Node layout as read
at 0x54aa3a8..0x54aa560: parent +0, keys +8, values (capacity, pointer,
length) from +0x60 with stride 24, parent index u16 +0x168, length u16
+0x16a, edges from +0x170 in internal nodes.

Each case of distribute.cases(), plus wider maps that need internal nodes,
is run with the B-tree form and with the ring form. The rate inserts and
missing keys must agree; the vectors use the format of
distribute_funding_through_115.tsv, with the sample lengths read back from
the tree.

  --save / --check   write or compare the vectors
"""
import hashlib,random,struct,sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import distribute as d
from distribute import g,x,require,bits

VECTORS=d.ROOT/"src/exchange/tests/data/distribute_funding_btree_115.tsv"
MIN=1<<63; LEAF=0x170; INTERNAL=0x1d0


def build_tree(w,entries,height):
    """entries: sorted (key, value address triple) list; returns root and
    {key: node value address}."""
    where={}
    def node(items,h):
        n=w.zero(INTERNAL if h else LEAF)
        if h==0:
            require(len(items)<=11,"leaf too wide")
            for i,(k,v) in enumerate(items):
                w.words(n+8+8*i,k); w.words(n+0x60+24*i,*v); where[k]=n+0x60+24*i
            w.memory.write(n+0x16a,2,len(items)); return n
        # Children of roughly equal size, a separator key between each pair.
        cap=11
        for _ in range(h-1): cap=11+12*cap
        parts=max(2,-(-(len(items)+1)//(cap+1))); require(parts<=12,"tree too wide")
        size=(len(items)-(parts-1))/parts
        kids=[];seps=[];i=0
        for p in range(parts):
            j=round(size*(p+1)+p) if p<parts-1 else len(items)
            kids.append(items[i:j])
            if p<parts-1: seps.append(items[j]); i=j+1
        for i,(k,v) in enumerate(seps):
            w.words(n+8+8*i,k); w.words(n+0x60+24*i,*v); where[k]=n+0x60+24*i
        w.memory.write(n+0x16a,2,len(seps))
        require(all(len(ch)>=(1 if h==1 else 3) for ch in kids),"child too small")
        for i,ch in enumerate(kids):
            c=node(ch,h-1); w.words(n+0x170+8*i,c); w.words(c,n); w.memory.write(c+0x168,2,i)
        return n
    return (node(entries,height) if entries else 0),where


def run(image,case,height,patches=None):
    dex,count,samples,interest,clamp,mult,default,excluded=case
    if patches is None: w=d.Distribute(image,{})
    else:
        class P(d.Distribute):
            def __init__(s,image,stops):
                g.copy_replay.Copy.__init__(s,image,patches); s.stops=stops; s.slots[g.CLOCK_SLOT]=s.clock_gettime
        w=P(image,{})
    w.inserts=[]; w.stub_settlement()
    w.build([g.r.USERS["A"]])
    S=w.S; CH=w.q(S+0x1338)
    w.words(S+0x60,d.DATE|(d.SEC<<32)); w.memory.write(S+0x68,4,0)
    for f,_,_,_ in g.PHASES.values(): w.words(S+f,g.NEVER,0)
    w.words(S+0x4cc8,1000,0)
    w.words(CH+0x10,count); w.words(CH+0x50,dex)
    if excluded:
        node=w.zero(0x68); w.memory.write(node+0x62,2,len(excluded))
        for i,k in enumerate(sorted(excluded)): w.words(node+8+8*i,k)
        w.words(CH+0x4c8,node,0,len(excluded))
    ROW=w.zero(0x200); w.words(S+0x4630,1,ROW,1); o=ROW+0x18
    for off,table in ((0x48,mult),(0x90,interest),(0xd8,clamp)):
        if table:
            (k,v),=table.items(); e=w.zero(24); w.words(e,0,k,bits(v)); w.words(o+off,1,e,1)
        else: w.words(o+off,0,8,0)
        w.words(o+off+0x38,1,2)
    entries=[]
    for k,vals in sorted(samples.items()):
        V=w.new(8*max(1,len(vals)),b"".join(struct.pack("<d",v) for v in vals) or bytes(8))
        entries.append((k,(max(1,len(vals)),V,len(vals))))
    root,where=build_tree(w,entries,height if entries else 0)
    w.words(o+0x120,MIN,root,height if entries else 0,len(entries)); w.words(o+0x140,bits(default))
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(g.BEGIN,(ctx,))
    except d.Stop: pass
    else: raise AssertionError("phase end not reached")
    rows=[(k,w.q(where[k]),w.q(where[k]+8),w.q(where[k]+16)) for k,_ in entries]
    return dict(settled=w.settled,locks=w.locks,timers=w.timers,rows=rows,S=S,CH=CH,ROW=ROW,
                inserts=w.inserts,missing=w.missing)


def cases():
    for c in d.cases(): yield c,1 if len(c[2])>=3 else 0
    rng=random.Random(0x54aa3a8)
    for n,h in ((11,0),(12,1),(23,1),(40,1),(9,2),(30,2)):
        keys=list(range(n))
        samples={k:[rng.choice((-1,1))*rng.random()*1e-3 for _ in range(rng.randrange(0,3))] for k in keys}
        excluded=tuple(sorted(rng.sample(keys,2)))
        yield (0,n,samples,{},{},{},0.0005,excluded),h


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301","node #115")
    lines=[];same=0;heights={}
    for case,h in cases():
        out=run(image,case,h)
        ring=d.run(image,case)
        same+=(out["inserts"],out["missing"])==ring
        require((out["inserts"],out["missing"])==ring,f"rates differ from the ring form: {case}")
        lines.append(d.through_line(case,out)); heights[h]=heights.get(h,0)+1
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"btree vectors drift")
    print(f"btree cases {len(lines)} heights "+" ".join(f"{h}:{n}" for h,n in sorted(heights.items()))+
          f" rates and missing keys equal to the ring form {same}/{len(lines)}")
    print("btree vectors sha256",hashlib.sha256(text.encode()).hexdigest())
    if "--controls" in sys.argv:
        sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
        from verify import inverted
        wide=[(i,c,h) for i,(c,h) in enumerate(cases()) if h]
        for at,what in CONTROLS:
            changed=0
            for i,c,h in wide:
                try: got=d.through_line(c,run(image,c,h,inverted(image,at)))
                except Exception as e: got=type(e).__name__
                changed+=got!=lines[i]
            print(f"btree control {at:#x} {what}: {changed}/{len(wide)} cases with internal nodes change")


CONTROLS=((0x54aa293,"jne ring form (word +0x138 is not 1<<63)"),
          (0x54aa3b3,"jae leaf index past the node length (ascend)"),
          (0x54aa4c6,"je height 0 below the current key (no descent)"))


if __name__=="__main__":
    main()
