"""MIT. Node #115 begin_block 0x54a9c70 with the per-dex settlement
0x44770f0 run whole (rayon split, map, reduce, sort, collection), up to
the end of the distribute_funding phase 0x54aa9df.

World: RE-008-node115-begin-block-distribute-funding (distribute.py
--through): one dex, one funding row, the phase timer record skipped, and
0x51fc8f0 cut at its entry (its arguments are recorded).

Stubs, exactly (everything else on the settlement path is target code):
  0x5bbd780  returns the address of rayon's WORKER_THREAD_STATE slot
             (target: fs:[0]-0x488). The stub returns TLS, a zeroed block
             with [TLS] = WORKER = TLS+0x100, [WORKER+0x110] = REGISTRY =
             TLS+0x300 and [REGISTRY+0x208] = the thread count.
  0x3b914d3, 0x3b914f4  `mov rdx, fs:[r15]` with r15 = -0x488 (the same
             slot read directly). tools/x86_115.py ignores segment
             prefixes, so both instructions are replaced by rdx = WORKER.
  0x432bd30  pop from the worker's local deque. The target's push writes
             the job (pointer, vtable) to slot [QUEUE+0x108] of SLOTS and
             increments it; the stub decrements and returns the last job
             (the target's own LIFO order) or, with order="fifo", the
             oldest job still queued. WORKER+0x118 = QUEUE, +0x120 = SLOTS,
             +0x128 = 32 slots.
Without the fs replacement 0x3b914c0 finds no worker and goes to the
global registry 0x5bbc210 -> 0x5c87d50 -> 0x5bbd570 -> 0x5bbc310 ->
0x5bc07a0 -> 0x5c9a340 and stops at the getenv call 0x5c8198d.

  python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --probe
"""
import collections,hashlib,random,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-008-node115-begin-block-distribute-funding"))
import distribute as d
from distribute import g,x,require

DIGEST="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORKER_SLOT=0x5bbd780; FS_READS=(0x3b914d3,0x3b914f4); POP=0x432bd30
PATH=(0x44770f0,0x3c6d940,0x3d9cb20,0x3ebf5a0,0x3b8b8c0,0x3914040,0x4205370,0x35c3610,0x3d73430,0x51fc8f0)
NAMES={0x44770f0:"settle",0x3c6d940:"collect",0x3d9cb20:"scheduler",0x3ebf5a0:"bridge",0x3b8b8c0:"join",
       0x3914040:"map",0x4205370:"user",0x35c3610:"reduce",0x3d73430:"records",0x51fc8f0:"event"}


class Settle(d.Distribute):
    threads=1; order="lifo"
    def setup_rayon(self):
        t=self.TLS=self.zero(0x1000); self.WORKER=t+0x100
        self.words(t,self.WORKER); self.words(self.WORKER+0x110,t+0x300); self.words(t+0x508,self.threads)
        self.QUEUE=self.zero(0x200); self.SLOTS=self.zero(16*32)
        self.words(self.WORKER+0x118,self.QUEUE,self.SLOTS,32)
        self.path=[]; self.pops=[]

    def step(self,row):
        va=row.va
        if va in NAMES: self.path.append(NAMES[va])
        if va==WORKER_SLOT:
            self.regs[x.RAX]=self.TLS; return self.pop()
        if va in FS_READS:
            self.regs[x.RDX]=self.WORKER; return va+4
        if va==POP:
            n=self.q(self.QUEUE+0x108)
            if n==0:
                self.regs[x.RAX]=0; self.regs[x.RDX]=0; self.pops.append(None)
            else:
                j=n-1 if self.order=="lifo" else 0
                job=(self.q(self.SLOTS+16*j),self.q(self.SLOTS+16*j+8))
                # Close the gap so the deque stays contiguous.
                for k in range(j,n-1):
                    self.memory.put_bytes(self.SLOTS+16*k,self.memory.bytes_at(self.SLOTS+16*(k+1),16))
                self.words(self.QUEUE+0x108,n-1)
                self.regs[x.RAX],self.regs[x.RDX]=job; self.pops.append((j,n))
            return self.pop()
        if va==d.SETTLE:
            self.settled.append(("settle",self.regs[x.RSI],self.regs[x.RDX]&255,self.regs[x.R8]))
            return super(d.Distribute,self).step(row)
        return super().step(row)


def world(image,users,threads=1,order="lifo",select_all=False,patches=None):
    class W(Settle):
        if patches is not None:
            def __init__(s,image,stops):
                g.copy_replay.Copy.__init__(s,image,patches); s.stops=stops; s.slots[g.CLOCK_SLOT]=s.clock_gettime
    W.threads=threads; W.order=order
    w=W(image,{}); w.inserts=[]; w.stub_settlement(); w.setup_rayon()
    w.build([g.r.USERS[c] for c in users])
    if select_all: w.memory.write(w.CH+0x140,1,1)
    return w


def probe(image,users,threads,select_all=True):
    w=world(image,users,threads,select_all=select_all)
    case=(0,1,{0:[0.001]},{},{},{},0.0005,())
    S=w.S; CH=w.CH
    w.words(S+0x60,d.DATE|(d.SEC<<32)); w.memory.write(S+0x68,4,0)
    for f,_,_,_ in g.PHASES.values(): w.words(S+f,g.NEVER,0)
    w.words(S+0x4cc8,1000,0); w.words(CH+0x10,1); w.words(CH+0x50,0)
    ROW=w.zero(0x200); w.words(S+0x4630,1,ROW,1); o=ROW+0x18
    for off in (0x48,0x90,0xd8): w.words(o+off,0,8,0); w.words(o+off+0x38,1,2)
    RING=w.zero(32); V=w.new(8,d.struct.pack("<d",0.001)); w.words(RING,0,1,V,1)
    w.words(o+0x120,1,RING,0,1); w.words(o+0x140,d.bits(0.0005))
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(g.BEGIN,(ctx,))
    except d.Stop: return w
    raise AssertionError("phase end not reached")


MIN=1<<63
VECTORS=d.ROOT/"src/exchange/tests/data/begin_block_settlement_115.tsv"


def signed(v): return v-(1<<64) if v>>63 else v


def ring_words(w,at): return [w.q(at+8*i) for i in range(4)]


def put_ring(w,at,rows,stride):
    """Replace the ring at `at` with contiguous rows (bytes, in key order)."""
    buf=w.new(stride*max(1,len(rows)),b"".join(rows) or bytes(stride))
    w.words(at,max(1,len(rows)),buf,0,len(rows))


def accounts(w):
    return {w.b(a+0x80,20):a for a in w.index_rows(w.CH+0x60,0x98)}


def snapshot(w):
    """Every field the settlement may change or read, in a fixed text form."""
    CH=w.CH; out=[]
    for user,a in sorted(accounts(w).items()):
        rows=[]
        for p in w.ring_rows(a,72):
            rows.append("/".join(str(v) for v in (w.q(p),w.u(p+8,4),w.u(p+12,4),signed(w.q(p+16)),signed(w.q(p+24)),
                                                     signed(w.q(p+32)),signed(w.q(p+40)),signed(w.q(p+48)))))
        out.append(f"{user.hex()}:{signed(w.q(a+0x48))}:{w.q(a+0x20)}:"+(";".join(rows) or "-"))
    accts=",".join(out)
    totals=",".join(f"{w.q(r)}:{signed(w.q(r+8))}" for r in w.ring_rows(CH+0xf0,16)) or "-"
    touched=",".join(u.hex() for u in w.address_set(CH+0x128)) or "-"
    return accts,totals,touched


def scenario(image,spec,threads=1,order="lifo",patches=None):
    """spec: name, users, fill ops (RE-006 vector format), extra rows
    {user: [(asset, mode, isolated, size)]}, mode changes {user: (asset,
    isolated)}, prices per asset, samples per asset, select_all."""
    name,users,ops,extra,iso,prices,samples,select_all=spec
    w=world(image,users,threads,order,select_all,patches)
    for op in ops: w.transact(op)
    CH=w.CH; S=w.S; count=len(prices); acc=accounts(w)
    for c,(asset,balance) in iso.items():
        for p in w.ring_rows(acc[g.r.USERS[c]],72):
            if w.q(p)==asset: w.memory.write(p+8,4,1); w.words(p+16,balance&(2**64-1))
    template=None
    for a in acc.values():
        for p in w.ring_rows(a,72): template=w.b(p,72)
    require(template is not None,f"{name}: no fill-written position")
    for c,rows in extra.items():
        a=acc[g.r.USERS[c]]; have={w.q(p):w.b(p,72) for p in w.ring_rows(a,72)}
        for asset,mode,isolated,size in rows:
            row=bytearray(template); row[0:8]=asset.to_bytes(8,"little"); row[8:12]=mode.to_bytes(4,"little")
            row[16:24]=(isolated&(2**64-1)).to_bytes(8,"little"); row[24:32]=(size&(2**64-1)).to_bytes(8,"little")
            row[32:56]=bytes(24); have[asset]=bytes(row)
        put_ring(w,a,[have[k] for k in sorted(have)],72)
        w.words(a+0x20,sum(1 for r in have.values() if int.from_bytes(r[24:32],"little")))
    # Absolute size totals per asset (the fill-written asset 0 entry kept).
    totals={w.q(r):w.q(r+8) for r in w.ring_rows(CH+0xf0,16)}
    for c,rows in extra.items():
        for asset,_,_,size in rows:
            if asset: totals[asset]=totals.get(asset,0)+abs(size)
    put_ring(w,CH+0xf0,[k.to_bytes(8,"little")+v.to_bytes(8,"little") for k,v in sorted(totals.items())],16)
    # Oracle rows of 96 bytes: price at +0 and +0x20, as built for asset 0.
    first=w.b(w.q(CH+0x150),96)
    rows=[]
    for px in prices:
        row=bytearray(first); row[0:8]=px.to_bytes(8,"little"); row[32:40]=px.to_bytes(8,"little"); rows.append(bytes(row))
    buf=w.new(96*count,b"".join(rows)); w.words(CH+0x148,count,buf,count)
    w.words(S+0x60,d.DATE|(d.SEC<<32)); w.memory.write(S+0x68,4,0)
    for f,_,_,_ in g.PHASES.values(): w.words(S+f,g.NEVER,0)
    w.words(S+0x4cc8,1000,0); w.words(CH+0x10,count); w.words(CH+0x50,0)
    ROW=w.zero(0x200); w.words(S+0x4630,1,ROW,1); o=ROW+0x18
    for off in (0x48,0x90,0xd8): w.words(o+off,0,8,0); w.words(o+off+0x38,1,2)
    cap=max(1,len(samples)); RING=w.zero(32*cap)
    for i,(k,vals) in enumerate(sorted(samples.items())):
        V=w.new(8*max(1,len(vals)),b"".join(d.struct.pack("<d",v) for v in vals) or bytes(8))
        w.words(RING+32*i,k,max(1,len(vals)),V,len(vals))
    w.words(o+0x120,cap,RING,0,len(samples)); w.words(o+0x140,d.bits(0.0005))
    before=snapshot(w)
    active="*" if select_all else (",".join(u.hex() for u in w.address_set(CH+0x110)) or "-")
    time=w.b(S+0x60,12)
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(g.BEGIN,(ctx,))
    except d.Stop: pass
    else: raise AssertionError("phase end not reached")
    after=snapshot(w)
    ev=[c for c in w.settled if c[0]=="after"]; require(len(ev)==1,"one event call")
    vec=ev[0][2]; ptr,n=w.q(vec+8),w.q(vec+16); recs=[]
    for i in range(n):
        r=ptr+72*i
        require(w.b(r+60,12)==time,"record time")
        recs.append(f"{w.q(r)}:{signed(w.q(r+8))}:{signed(w.q(r+16))}:{w.q(r+24):016x}:{signed(w.q(r+32))}:{w.b(r+40,20).hex()}")
    rates=",".join(f"{k}:{v:016x}" for k,v in w.inserts) or "-"
    head=" ".join([name,rates,",".join(map(str,prices)),time.hex(),active,*before])
    tail=" ".join([",".join(recs) or "-",*after])
    return head,tail,collections.Counter(w.path),w.pops


U={c:f"{c}" for c in "ABCDEF"}
def p(u,side,px,lots): return f"place {u} {side} {px} {lots} 2 0 - 0"
BASIC=[p("A",1,50000,1000),p("B",0,50000,600),p("C",0,50001,400)]


def specs():
    yield ("cross_positive","ABCD",BASIC,{},{},[50000],{0:[0.001]},False)
    yield ("cross_negative","ABCD",BASIC,{},{},[50000],{0:[-0.0007,-0.0011]},False)
    yield ("no_rate","ABCD",BASIC,{},{},[50000],{},False)
    yield ("select_all","ABCD",BASIC,{},{},[50000],{0:[0.0003]},True)
    yield ("isolated","ABCD",BASIC,{},{"A":(0,5_000_000),"C":(0,-7)},[50000],{0:[0.0009]},False)
    yield ("three_assets","ABCD",BASIC,{"A":[(1,0,0,-333),(2,0,0,7)],"B":[(1,1,1_000_000,333)],"C":[(2,0,0,-7)]},
           {},[50000,12345,987654],{0:[0.0004],1:[-0.0013],2:[0.0021,0.0002]},False)
    yield ("three_assets_all","ABCD",BASIC,{"A":[(1,0,0,-333),(2,1,77,7)],"B":[(1,1,1_000_000,333)],"D":[(2,0,0,-7)]},
           {"B":(0,3)},[50000,12345,987654],{0:[-0.0004],1:[0.0013],2:[-0.0021]},True)
    yield ("six_users","ABCDEF",[p("A",1,50000,500),p("B",1,50001,500),p("C",0,50001,700),p("D",0,50002,250),
           p("E",1,49990,40),p("F",0,50005,40)],{"E":[(1,0,0,11)],"F":[(1,0,0,-11)]},{"D":(0,123456)},
           [50000,3],{0:[0.00051],1:[-0.0009]},False)
    rng=random.Random(0x44770f0)
    for i in range(10):
        users="ABCDEF"[:rng.randrange(3,7)]
        maker,taker=rng.sample(users,2)
        ops=[p(maker,1,50000,rng.randrange(200,1200)),p(taker,0,50000,rng.randrange(200,1200))]
        for _ in range(rng.randrange(0,5)):
            ops.append(p(rng.choice(users),rng.randrange(2),50000+rng.randrange(-3,4),rng.randrange(200,1200)))
        count=rng.randrange(1,4); prices=[50000]+[rng.choice((7,1234,99991,250000)) for _ in range(count-1)]
        extra={}
        for c in rng.sample(users,rng.randrange(0,len(users))):
            rows=[(k,rng.choice((0,0,1)),rng.randrange(-10**6,10**6),rng.choice((-1,1))*rng.randrange(1,5000))
                  for k in range(1,count) if rng.random()<0.6]
            if rows: extra[c]=rows
        samples={k:[rng.choice((-1,1))*rng.random()*rng.choice((1e-4,1e-3,3e-3)) for _ in range(rng.randrange(0,3))]
                 for k in range(count) if rng.random()<0.85}
        yield (f"random_{i}",users,ops,extra,{},prices,samples,rng.random()<0.4)


CONFIGS=((1,"lifo"),(2,"lifo"),(4,"lifo"),(4,"fifo"))
CONTROLS=((0x3ebf5df,"bridge: jae split while half the length is at least the minimum"),
          (0x3ebf673,"bridge: je no splits left (sequential)"),
          (0x3ebf756,"reduce: je left list empty"),
          (0x3ebf763,"reduce: je right list empty"))
CONTROL_CASES=("cross_positive","three_assets","six_users")


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==DIGEST,"node #115")
    if "--probe" in sys.argv:
        for users,threads in (("A",1),("ABC",1),("ABC",4),("ABCDEF",4),("ABCDE",2)):
            w=probe(image,users,threads)
            c=collections.Counter(w.path)
            print(f"probe users {len(users)} threads {threads}: phase end 0x54aa9df reached; "
                  +" ".join(f"{n}:{c[n]}" for n in NAMES.values())+f" pops {[pp[0] if pp else pp for pp in w.pops]}")
        return
    if "--controls" in sys.argv:
        sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
        from verify import inverted
        want={l.split(" ")[0]:l for l in VECTORS.read_text().splitlines()}
        picked=[sp for sp in specs() if sp[0] in CONTROL_CASES]
        base=sum(scenario(image,sp,4,"lifo")[2]["join"] for sp in picked)
        for at,what in CONTROLS:
            changed=0;joins=0
            for sp in picked:
                try:
                    h,t,c,_=scenario(image,sp,4,"lifo",inverted(image,at)); got=h+" => "+t; joins+=c["join"]
                except Exception as e: got=type(e).__name__
                changed+=got!=want[sp[0]]
            print(f"control {at:#x} {what}: {changed}/{len(picked)} cases change (4 threads); joins {joins} (unpatched {base})")
        return
    lines=[];same=0;records=0;joins=collections.Counter();reordered=0
    for spec in specs():
        print("scenario",spec[0],file=sys.stderr,flush=True)
        outs=[scenario(image,spec,t,o) for t,o in CONFIGS]
        head,tail=outs[0][:2]
        for (t,o),out in zip(CONFIGS,outs):
            require(out[:2]==(head,tail),f"{spec[0]}: threads {t} {o} differ")
            joins[(t,o)]+=out[2]["join"]
            if o=="fifo": reordered+=sum(1 for pp in out[3] if pp and pp[0]!=pp[1]-1)
        same+=1; records+=0 if tail.split()[0]=="-" else len(tail.split()[0].split(","))
        lines.append(head+" => "+tail)
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"settlement vectors drift")
    print(f"scenarios {len(lines)} records {records} equal across "+" ".join(f"{t}/{o}" for t,o in CONFIGS)+f" in {same}/{len(lines)}")
    print("joins "+" ".join(f"{t}/{o}:{joins[(t,o)]}" for t,o in CONFIGS)+f"; fifo pops that took an older job than lifo would: {reordered}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
