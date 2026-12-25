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
        self.path=[]; self.pops=[]; self.event_records=[]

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
        if va==d.AFTER:
            # The record vector lives in begin_block's frame (rsp+0x470) and
            # is reused by the next dex's settlement: read it at the call.
            vec=self.regs[x.RDX]; ptr,n=self.q(vec+8),self.q(vec+16)
            self.event_records.append((self.regs[x.RCX],[self.b(ptr+72*i,72) for i in range(n)]))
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


LEVERAGE_GATE=0x447c7d0  # updateLeverage gate and commit (0x4203000), RE-007-node115-update-leverage-margin-gate
OK=0x1a2


def add_assets(w,prices,CH=None,dex=0):
    """Universe rows, oracle rows and books for assets 1.. (copies of the
    asset 0 world rows with the price replaced)."""
    CH=CH or w.CH; count=len(prices)
    row0=w.b(w.q(CH+8),32); META=w.new(32*count,row0*count); w.words(CH,count,META,count)
    pr=w.b(w.q(CH+0x150),96); PR=w.new(96*count,pr*count); w.words(CH+0x148,count,PR,count)
    for i,px in enumerate(prices): w.words(PR+96*i,px); w.words(PR+96*i+32,px)
    if not dex: w.books={0:w.B}
    for a in range(0 if dex else 1,count):
        B=w.zero(0x120); w.index_map(B,False); w.index_map(B+0x38); w.words(B+0x80,0,8,0,0,0)
        for off in (0xa8,0xc8,0xe8): w.ring(B+off)
        w.words(B+0x110,10000*dex+a); w.books[10000*dex+a]=B


def build_clearinghouse(w,CH,dex,users,cash,px):
    """A further dex's clearinghouse, built as replay.World.build builds
    dex 0 (one asset; add_assets adds more)."""
    LIMIT=g.r.LIMIT; m=w.memory; put=w.words
    name=w.new(16,b"XYZ"+bytes(13))
    META=w.zero(32); put(META,3,name,3); m.write(META+0x18,4,50); m.write(META+0x1d,1,2)
    put(CH,1,META,1)
    TABLES=w.zero(0x400); TIERS=w.zero(40)
    put(CH+0x30,LIMIT,TABLES,0,1); m.write(TABLES+0x2f6,2,1); m.write(TABLES+0x2c8,4,50)
    put(TABLES+0x18,1,TIERS,0,1); put(TIERS,0,0,0,0,25)
    put(CH+0x50,dex)
    AC=w.zero(0x98*len(users)); keys=[]
    for i,u in enumerate(users):
        a=AC+0x98*i
        w.ring(a); put(a+0x48,cash); m.put_bytes(a+0x80,u); keys.append(a+0x80); w.ring(a+0x28)
    w.live[AC]=0x98*len(users)
    w.fill_index(CH+0x60,AC,0x98,keys,0x4717440)
    w.index_map(CH+0xa8); w.ring(CH+0xf0)
    put(CH+0x110,0,0,0); put(CH+0x128,0,0,0)
    PR=w.zero(96); put(CH+0x148,1,PR,1); put(PR,px,0,0,0,px); put(PR+80,0xf6401a|(20<<32),0)
    for i in range(3): w.ring(CH+0x318+32*i)
    put(CH+0x378,LIMIT); w.ring(CH+0x380); w.ring(CH+0x3a0); put(CH+0x3c0,1000)
    put(CH+0x4e0,x.to_bits(1.)); m.write(CH+0x509,1,50)


def act(w,op):
    """("lev", user, asset, is_cross, leverage): the target's updateLeverage
    gate; ("place", user, side, price, lots, asset): a placement through
    the copy entry 0x5900070 on that asset's book. Returns the reply."""
    if op[0]=="lev":
        _,u,asset,cross,lev=op
        CH=w.dexes[asset//10000] if hasattr(w,"dexes") else w.CH
        R=w.zero(16); U=w.new(20,g.r.USERS[u]); w.call(LEVERAGE_GATE,(R,CH,U,asset,cross,lev))
        return "lev %x"%w.u(R,2)
    _,u,side,px,lots,asset=op
    w.B=w.books[asset]
    R,EV=w.place(g.r.USERS[u],side,px,lots)
    return "ok" if w.q(R)!=MIN else "error %x"%(w.q(R+8)^MIN)


def scenario(image,spec,threads=1,order="lifo",patches=None):
    """spec: name, users, actions (see act), oracle prices per asset,
    funding samples per asset, select_all. Every position, mode, balance,
    set and total comes from the target's own actions."""
    name,users,ops,prices,samples,select_all=spec
    w=world(image,users,threads,order,select_all,patches)
    CH=w.CH; S=w.S; count=len(prices)
    # Largest cross leverage of the dex (clearinghouse byte +0x509, read at
    # 0x44802e5): the cross-margin fold divides by min(leverage, byte).
    w.memory.write(CH+0x509,1,50)
    add_assets(w,prices)
    replies=[act(w,op) for op in ops]
    # Named scenarios must be accepted throughout; random ones may contain
    # rejected actions (the target's replies are kept in the line).
    require(name.startswith("random_") or all(r in ("ok","lev 1a2") for r in replies),f"{name}: {replies}")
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
    require(len(w.event_records)==1,"one event call")
    recs=[record_text(r,time) for r in w.event_records[0][1]]
    rates=",".join(f"{k}:{v:016x}" for k,v in w.inserts) or "-"
    w.replies=replies
    head=" ".join([name,rates,",".join(map(str,prices)),time.hex(),active,*before])
    tail=" ".join([",".join(recs) or "-",*after])
    return head,tail,collections.Counter(w.path),w.pops


U={c:f"{c}" for c in "ABCDEF"}
def p(u,side,px,lots,asset=0): return ("place",u,side,px,lots,asset)
def lev(u,asset,cross,leverage): return ("lev",u,asset,cross,leverage)
BASIC=[p("A",1,50000,1000),p("B",0,50000,600),p("C",0,50001,400)]
PRICES3=[50000,12345,98765]
THREE=[lev("A",1,0,5),p("A",1,50000,1000),p("B",0,50000,600),p("C",0,50001,400),
       p("A",1,12345,4000,1),p("B",0,12345,3000,1),p("D",0,12346,1000,1),
       p("B",1,98765,300,2),p("D",0,98765,200,2),p("C",0,98766,150,2)]


def specs():
    yield ("cross_positive","ABCD",BASIC,[50000],{0:[0.001]},False)
    yield ("cross_negative","ABCD",BASIC,[50000],{0:[-0.0007,-0.0011]},False)
    yield ("no_rate","ABCD",BASIC,[50000],{},False)
    yield ("select_all","ABCD",BASIC,[50000],{0:[0.0003]},True)
    yield ("isolated","ABCD",[lev("A",0,0,10),lev("C",0,0,7)]+BASIC,[50000],{0:[0.0009]},False)
    yield ("three_assets","ABCD",THREE,PRICES3,{0:[0.0004],1:[-0.0013],2:[0.0021,0.0002]},False)
    yield ("three_assets_all","ABCD",[lev("B",0,0,3),lev("D",2,0,10)]+THREE,PRICES3,{0:[-0.0004],1:[0.0013],2:[-0.0021]},True)
    yield ("six_users","ABCDEF",[p("A",1,50000,500),p("B",1,50001,500),p("C",0,50001,700),p("D",0,50002,250),
           p("E",1,12345,1000,1),p("F",0,12345,1000,1),lev("D",1,0,4),p("D",1,12340,900,1),p("A",0,12350,900,1)],
           [50000,12345],{0:[0.00051],1:[-0.0009]},False)
    rng=random.Random(0x44770f0)
    for i in range(10):
        users="ABCDEF"[:rng.randrange(3,7)]; count=rng.randrange(1,4); prices=PRICES3[:count]
        ops=[lev(c,rng.randrange(count),rng.randrange(2),rng.choice((3,5,10,20))) for c in rng.sample(users,rng.randrange(0,3))]
        for asset in range(count):
            maker,taker=rng.sample(users,2); px=prices[asset]
            ops+=[p(maker,1,px,rng.randrange(1000,5000)*50000//px),p(taker,0,px,rng.randrange(1000,5000)*50000//px,asset)]
            ops[-2]=ops[-2][:5]+(asset,)
        for _ in range(rng.randrange(0,5)):
            asset=rng.randrange(count); px=prices[asset]+rng.randrange(-3,4)
            ops.append(p(rng.choice(users),rng.randrange(2),px,rng.randrange(1000,5000)*50000//px,asset))
        samples={k:[rng.choice((-1,1))*rng.random()*rng.choice((1e-4,1e-3,3e-3)) for _ in range(rng.randrange(0,3))]
                 for k in range(count) if rng.random()<0.85}
        yield (f"random_{i}",users,ops,prices,samples,rng.random()<0.4)


VECTORS2=d.ROOT/"src/exchange/tests/data/begin_block_settlement_dexes_115.tsv"


def record_text(r,time):
    """A 72-byte payment record: asset, payment, size, rate bits, notional,
    user; the time at +60 must be the exchange time."""
    q=lambda o: int.from_bytes(r[o:o+8],"little")
    require(r[60:72]==time,"record time")
    return f"{q(0)}:{signed(q(8))}:{signed(q(16))}:{q(24):016x}:{signed(q(32))}:{r[40:60].hex()}"


def snapshot_at(w,CH):
    saved=w.CH; w.CH=CH
    try: return snapshot(w)
    finally: w.CH=saved


def scenario_dexes(image,spec,threads=1,order="lifo",patches=None):
    """Two dexes: spec name, users, actions (asset ids 10000*dex+i),
    prices per dex, samples by asset id, select_all per dex."""
    name,users,ops,prices,samples,select=spec
    w=world(image,users,threads,order,False,patches)
    S=w.S; n=len(prices)
    CHS=w.zero(0x510*n); w.memory.put_bytes(CHS,w.b(w.CH,0x510))
    w.dexes=[CHS+0x510*i for i in range(n)]
    everyone=[g.r.USERS[c] for c in users]+[bytes([254])*20]
    for i in range(1,n): build_clearinghouse(w,w.dexes[i],i,everyone,50_000_000,prices[i][0])
    w.words(S+0x1330,n,CHS,n); w.CH=CHS
    w.memory.write(CHS+0x509,1,50)
    for i in range(n):
        add_assets(w,prices[i],w.dexes[i],i)
        if select[i]: w.memory.write(w.dexes[i]+0x140,1,1)
    replies=[act(w,op) for op in ops]
    require(all(r in ("ok","lev 1a2") for r in replies),f"{name}: {replies}")
    w.words(S+0x60,d.DATE|(d.SEC<<32)); w.memory.write(S+0x68,4,0)
    for f,_,_,_ in g.PHASES.values(): w.words(S+f,g.NEVER,0)
    w.words(S+0x4cc8,1000,0)
    ROWS=w.zero(0x200*n); w.words(S+0x4630,n,ROWS,n)
    for i in range(n):
        CH=w.dexes[i]; w.words(CH+0x10,len(prices[i])); w.words(CH+0x50,i)
        o=ROWS+0x200*i+0x18
        for off in (0x48,0x90,0xd8): w.words(o+off,0,8,0); w.words(o+off+0x38,1,2)
        mine={k:v for k,v in samples.items() if k//10000==i}
        cap=max(1,len(mine)); RING=w.zero(32*cap)
        for j,(k,vals) in enumerate(sorted(mine.items())):
            V=w.new(8*max(1,len(vals)),b"".join(d.struct.pack("<d",v) for v in vals) or bytes(8))
            w.words(RING+32*j,k,max(1,len(vals)),V,len(vals))
        w.words(o+0x120,cap,RING,0,len(mine)); w.words(o+0x140,d.bits(0.0005))
    before=[snapshot_at(w,CH) for CH in w.dexes]
    active=["*" if select[i] else (",".join(u.hex() for u in w.address_set(CH+0x110)) or "-") for i,CH in enumerate(w.dexes)]
    time=w.b(S+0x60,12)
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(g.BEGIN,(ctx,))
    except d.Stop: pass
    else: raise AssertionError("phase end not reached")
    after=[snapshot_at(w,CH) for CH in w.dexes]
    settles=[(c[1]-CHS)//0x510 for c in w.settled if c[0]=="settle"]
    require(settles==list(range(n)),f"settle order {settles}")
    require(len(w.event_records)==n,"one event call per dex")
    recs=[]
    for CH,rows in w.event_records:
        require(CH==w.dexes[len(recs)],"event clearinghouse")
        recs.append(",".join(record_text(r,time) for r in rows) or "-")
    rates=",".join(f"{k}:{v:016x}" for k,v in w.inserts) or "-"
    head=" | ".join([" ".join([name,rates,time.hex(),str(n)])]+
                    [" ".join([",".join(map(str,prices[i])),active[i],*before[i]]) for i in range(n)])
    tail=" | ".join(" ".join([recs[i],*after[i]]) for i in range(n))
    return head,tail,collections.Counter(w.path),w.pops


def specs_dexes():
    both=[p("A",1,50000,1000),p("B",0,50000,600),p("C",0,50001,400),
          lev("A",10000,0,5),p("A",1,20000,2000,10000),p("C",0,20000,1400,10000),p("D",0,20001,600,10000)]
    yield ("two_dexes","ABCD",both,[[50000],[20000]],{0:[0.0008],10000:[-0.0012]},(False,False))
    yield ("two_dexes_all","ABCD",both,[[50000],[20000]],{0:[-0.0006],10000:[0.0017,0.0003]},(True,True))
    three=both+[p("B",1,12345,4000,10001),p("A",0,12345,4000,10001)]
    yield ("two_dexes_two_assets","ABCD",three,[[50000],[20000,12345]],{0:[0.0002],10000:[0.0009],10001:[-0.0021]},(False,True))
    yield ("second_dex_only","ABCD",both[3:],[[50000],[20000]],{0:[0.001],10000:[0.0011]},(False,False))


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
    if "--dexes" in sys.argv:
        lines=[]
        for spec in specs_dexes():
            print("scenario",spec[0],file=sys.stderr,flush=True)
            outs=[scenario_dexes(image,spec,t,o) for t,o in CONFIGS]
            for (t,o),out in zip(CONFIGS,outs): require(out[:2]==outs[0][:2],f"{spec[0]}: threads {t} {o} differ")
            lines.append(outs[0][0]+" => "+outs[0][1])
        text="\n".join(lines)+"\n"
        if "--save" in sys.argv: VECTORS2.write_text(text)
        elif "--check" in sys.argv: require(VECTORS2.read_text()==text,"dex vectors drift")
        print(f"dex scenarios {len(lines)} equal across "+" ".join(f"{t}/{o}" for t,o in CONFIGS))
        print("dex vectors sha256",hashlib.sha256(text.encode()).hexdigest())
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
