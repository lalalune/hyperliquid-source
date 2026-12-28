"""MIT. Two dexes and unequal row counts for the distribute_funding phase of
node #115 begin_block 0x54a9c70, run to the phase end 0x54aa9df with the
settlement cut (distribute.py --through). Vectors are consumed by
src/exchange/tests/distribute_funding_115.rs.

  --save / --check   write or compare the vectors
"""
import hashlib,random,struct,sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import distribute as d
from distribute import g,x,require,bits

VECTORS=d.ROOT/"src/exchange/tests/data/distribute_funding_two_115.tsv"
CH_SIZE=0x510; ROW_SIZE=0x200


def put_row(w,o,spec):
    _,count,samples,interest,clamp,mult,default,excluded=spec
    for off,table in ((0x48,mult),(0x90,interest),(0xd8,clamp)):
        if table:
            (k,v),=table.items(); e=w.zero(24); w.words(e,0,k,bits(v)); w.words(o+off,1,e,1)
        else: w.words(o+off,0,8,0)
        w.words(o+off+0x38,1,2)
    cap=max(1,len(samples)); RING=w.zero(32*cap)
    for i,(k,vals) in enumerate(sorted(samples.items())):
        V=w.new(8*max(1,len(vals)),b"".join(struct.pack("<d",v) for v in vals) or bytes(8))
        w.words(RING+32*i,k,max(1,len(vals)),V,len(vals))
    w.words(o+0x120,cap,RING,0,len(samples)); w.words(o+0x140,bits(default))
    return RING,len(samples)


def run(image,case,patches=None):
    ndex,specs=case
    if patches is None: w=d.Distribute(image,{})
    else:
        class P(d.Distribute):
            def __init__(s,image,stops):
                g.copy_replay.Copy.__init__(s,image,patches); s.stops=stops; s.slots[g.CLOCK_SLOT]=s.clock_gettime
        w=P(image,{})
    w.inserts=[]; w.stub_settlement()
    w.build([g.r.USERS["A"]])
    S=w.S; CH0=w.q(S+0x1338)
    w.words(S+0x60,d.DATE|(d.SEC<<32)); w.memory.write(S+0x68,4,0)
    for f,_,_,_ in g.PHASES.values(): w.words(S+f,g.NEVER,0)
    w.words(S+0x4cc8,1000,0)
    CHS=w.zero(CH_SIZE*ndex)
    w.memory.put_bytes(CHS,w.b(CH0,CH_SIZE))
    for i in range(ndex):
        ch=CHS+CH_SIZE*i
        spec=specs[i] if i<len(specs) else (i,0,{},{},{},{},0.0,())
        w.words(ch+0x10,spec[1]); w.words(ch+0x50,i)
        if spec[7]:
            node=w.zero(0x68); w.memory.write(node+0x62,2,len(spec[7]))
            for j,k in enumerate(sorted(spec[7])): w.words(node+8+8*j,k)
            w.words(ch+0x4c8,node,0,len(spec[7]))
        else: w.words(ch+0x4c8,0,0,0)
    w.words(S+0x1338,CHS,ndex)
    ROWS=w.zero(ROW_SIZE*len(specs)); w.words(S+0x4630,len(specs),ROWS,len(specs))
    rings=[put_row(w,ROWS+ROW_SIZE*i+0x18,s) for i,s in enumerate(specs)]
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(g.BEGIN,(ctx,))
    except d.Stop: pass
    else: raise AssertionError("phase end not reached")
    settles=[(c[1]-CHS)//CH_SIZE for c in w.settled if c[0]=="settle"]
    require(all((c[1]-CHS)%CH_SIZE==0 for c in w.settled if c[0]=="settle"),"settle clearinghouse")
    afters=sum(1 for c in w.settled if c[0]=="after")
    lens=[[(w.q(R+32*j),w.q(R+32*j+24)) for j in range(n)] for R,n in rings]
    return w.inserts,w.missing,settles,afters,lens,len(w.logs)


def spec_text(s):
    return d.line(s,[],[]).split(" =>")[0].replace(" ","|")


def line(case,out):
    ndex,specs=case
    inserts,missing,settles,afters,lens,logs=out
    resets="/".join(",".join(f"{k}:{n}" for k,n in sorted(l)) or "-" for l in lens) or "-"
    return " ".join([str(ndex)," ".join(spec_text(s) for s in specs),"=>",
                     ",".join(f"{k}:{v:016x}" for k,v in inserts) or "-",
                     ",".join(map(str,missing)) or "-",
                     ",".join(map(str,settles)) or "-",str(afters),resets,str(logs)])


def cases():
    rng=random.Random(0x54aa16d)
    def spec(dex):
        count=rng.randrange(1,4); keys=[10000*dex+i for i in range(count)]
        samples={k:[rng.choice((-1,1))*rng.random()*1e-3 for _ in range(rng.randrange(1,4))]
                 for k in keys if rng.random()<0.7}
        excluded=tuple(sorted({rng.choice(keys) for _ in range(rng.randrange(0,2))}))
        return (dex,count,samples,{},{},{},0.0005,excluded)
    yield 2,[(0,2,{0:[0.001],1:[0.002,0.004]},{},{},{},0.0005,()),(1,2,{10000:[0.003]},{},{},{},0.0005,())]
    yield 2,[(0,1,{},{},{},{},0.0005,()),(1,1,{},{},{},{},0.0005,())]
    yield 1,[(0,1,{0:[0.001]},{},{},{},0.0005,()),(1,1,{10000:[0.003]},{},{},{},0.0005,())]
    yield 2,[(0,2,{0:[0.001]},{},{},{},0.0005,(1,))]
    for _ in range(16):
        ndex=rng.choice((1,2,2,3)); nrows=rng.choice((ndex,ndex,max(1,ndex-1),ndex+1))
        yield ndex,[spec(i) for i in range(nrows)]


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301","node #115")
    lines=[line(c,run(image,c)) for c in cases()]
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text, encoding="utf-8")
    elif "--check" in sys.argv: require(VECTORS.read_text(encoding="utf-8")==text,"two-dex vectors drift")
    unequal=sum(1 for c in cases() if c[0]!=len(c[1]))
    print(f"two cases {len(lines)} unequal row counts {unequal} settle calls {sum(len(l.split(' => ')[1].split()[2].split(',')) for l in lines if l.split(' => ')[1].split()[2]!='-')}")
    print("two vectors sha256",hashlib.sha256(text.encode()).hexdigest())
    if "--controls" in sys.argv:
        sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
        from verify import inverted
        first=list(cases())[:4]
        for at,what in CONTROLS:
            changed=0
            for c,l in zip(first,lines):
                try: got=line(c,run(image,c,inverted(image,at)))
                except Exception as e: got=type(e).__name__
                changed+=got!=l
            print(f"two control {at:#x} {what}: {changed}/4 named cases change")


CONTROLS=((0x54aa17b,"je row count equals dex count (settle loop)"),
          (0x54aa1ac,"je no paired rows"),
          (0x54aa203,"je end of the paired rows"))


if __name__=="__main__":
    main()
