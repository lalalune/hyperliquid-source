"""RE-008 #3919 begin_block step cancel_aggressive_orders_at_oi_cap.

Calls node #115's begin_block copy 0x54a9c70 from its entry in
tools/x86_115.py (the world of RE-008-node115-begin-block-new-day, same day,
every other timed phase skipped) and stops at the first rayon fan-out
0x54aeeef or at one of the panic blocks of this step. Between them the target
runs its open-interest-cap step 0x54ab437..0x54abc85:

  dex count +0x1340 == 0           -> unwrap panic 0x54b58ee (before the guard)
  q = exchange ms / +0x4ce8; enter only when q > +0x4cf0, then store q
  for each dex row (+0x1338, 0x510 B), each i < row +0x10:
      asset = row +0x50 * 10000 + i  (checked: pdi.rs:32:14)
      at-cap test 0x44883f0(row, asset) (slot 0x64e5a78) -> push asset
  for each pushed asset: d = asset / 10000, k = asset - d * 10000
      book row  = +0x4638[d] (0x200 B; d < +0x4640 else unwrap panic 0x54b583f)
      book      = book row +0x8 [k] (0x120 B; k < +0x10 else panic 0x54af5f2)
      dex       = +0x1338[d]  (d < +0x1340 else unwrap panic 0x54b5870)
      price     = dex +0x378 != i64::MIN and 0x38bb170(dex+0x148, asset, &t, 1)
                  nonzero, else dex +0x150[k] word 0 (k < +0x158 else 0x54b58a1)
      0x58f73d0(book, price, exchange, &mut vec) then 0x593b2f0(vec, d, exchange)

The at-cap test (validated in RE-006-oi-cap-at-cap-test-115), the price routine
0x38bb170 and the two order calls 0x58f73d0 / 0x593b2f0 (orderbook lane) are
recorded with their arguments and answered from the case, not run. Everything
else from the entry to the stop is the target's.

Each line: name, guard (period last -> last after, entered), dexes, book rows,
at-cap set, oracle answers, collect answers, outcome, the calls in order.

  python3 -B research/work-items/RE-008-node115-begin-block-oi-cap-step/verify.py [--save|--check]
"""
import hashlib,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("new_day_verify",HERE.parent/"RE-008-node115-begin-block-new-day"/"verify.py")
nd=importlib.util.module_from_spec(_s); _s.loader.exec_module(nd)
r,x,v,require=nd.r,nd.x,nd.v,nd.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_oi_cap_115.tsv"
BEGIN,FANOUT=nd.BEGIN,nd.FANOUT
BUCKET=0x4ce8                    # (period, last) of this step, copy layout
NAME=0x929e54                    # "cancel_aggressive_orders_at_oi_cap", 0x22 bytes
AT_CAP_SLOT,PRICE_SLOT=0x64e5a78,0x64e78b0
AT_CAP,PRICE,COLLECT,CANCEL=0x44883f0,0x38bb170,0x58f73d0,0x593b2f0
GUARD_JA,GUARD_JBE=0x54ab5ae,0x54ab5c5
AT_CAP_JE=0x54ab6e5              # test al,al; je: skip the push
STORED_JE=0x54ab845              # dex +0x378 == i64::MIN: no price call
PRICE_FLAG=0x54ab859             # mov ecx, 1
PANICS={0x54b58ee:"nodex",0x54b5407:"asset-mul",0x54b5419:"asset-add",0x54b583f:"bookrow",
        0x54af5f2:"book",0x54b5870:"dex",0x54b58a1:"price"}
LOCATIONS={0x54b58ee:0x648b990,0x54b5407:0x64aa638,0x54b5419:0x64aa638,0x54b583f:0x6483e20,
           0x54af5f2:0x64b6660,0x54b5870:0x648b990,0x54b58a1:0x64aa1c0}
NICHE=1<<63
DAY2=0xf6402a                    # packed 1970-01-02
ARG_SECONDS=77                   # the first context time differs from +0x60


class Step(nd.Day):
    def __init__(s,image,spec,patches=None):
        super().__init__(image,patches)
        s.spec=spec; s.log=[]; s.ex=None; s.dexv=0x1338
        for a,f in ((AT_CAP,s.at_cap),(PRICE,s.price),(COLLECT,s.collect),(CANCEL,s.cancel)):
            s.calls[a]=s.slots[a]=f
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def dex_at(s,a,off=0):
        d,rest=divmod(a-off-s.q(s.ex+s.dexv),0x510)
        require(rest==0,"a dex row"); return d
    def step(s,row):
        if row.va in PANICS: s.stopped=row.va; raise nd.Stop
        return super().step(row)
    def at_cap(s,c):
        d,a=s.dex_at(c.regs[x.RDI]),c.regs[x.RSI]
        s.log.append("cap:%d:%x"%(d,a)); c.regs[x.RAX]=int((d,a) in s.spec["cap"])
    def price(s,c):
        d,a=s.dex_at(c.regs[x.RDI],0x148),c.regs[x.RSI]
        t=c.memory.bytes_at(c.regs[x.RDX],12)
        # [rsp+0x208] = exchange + 0x60 (0x54a9e96/0x54a9ed1), copied at 0x54ab4bb
        require(t==c.memory.bytes_at(s.ex+0x60,12) and t!=s.arg_time,"the exchange time words are passed")
        p=s.spec["oracle"].get((d,a),0)
        s.log.append("px:%d:%x:%d=%d"%(d,a,c.regs[x.RCX]&0xffffffff,p)); c.regs[x.RAX]=p
    def collect(s,c):
        b,p,e,o=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX))
        require(e==s.ex,"exchange argument"); require((s.q(o),s.q(o+8),s.q(o+16))==(0,8,0),"empty output Vec")
        row,k=s.book_of[b]
        ids=s.spec["collect"].get((row,k),[])
        buf=s.zero(8*max(1,len(ids))); s.words(buf,*ids)
        if ids: s.live[buf]=8*len(ids)
        s.words(o,len(ids),buf if ids else 8,len(ids))
        s.log.append("collect:%d:%x:%d=%s"%(row,k,p,".".join("%x"%i for i in ids) or "-"))
    def cancel(s,c):
        vec,d,e=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(e==s.ex,"exchange argument")
        cap,ptr,n=s.q(vec),s.q(vec+8),s.q(vec+16)
        ids=[s.q(ptr+8*i) for i in range(n)]
        if cap: s.live.pop(ptr,None)
        s.log.append("cancel:%d=%s"%(d,".".join("%x"%i for i in ids) or "-"))


def run(image,spec,patches=None):
    w=Step(image,spec,patches); w.build([r.USERS["A"]]); S=w.S
    today=spec.get("date",nd.TODAY0)
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(nd.SECONDS<<32))
    w.memory.write(S+0x6c,4,today)          # same day: no new-day step
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    period,last=spec["guard"]
    w.words(S+BUCKET,period,last)
    for a in nd.AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(nd.SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    w.ex=S; place(w,S,spec,0x1330,0x4630,w.memory.bytes_at(ch,0x510))
    t0=w.zero(16); w.words(t0,today|(nd.SECONDS<<32),0)
    t1=w.zero(16); w.words(t1,today|(ARG_SECONDS<<32),0)
    w.arg_time=w.memory.bytes_at(t1,12)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,t1,t0)
    try: w.call(BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    outcome="done" if w.stopped==FANOUT else PANICS[w.stopped]
    entered=w.timed.count("cancel_aggressive_orders_at_oi_cap")
    require(set(w.timed)<={"cancel_aggressive_orders_at_oi_cap"},"no other timed phase")
    if outcome=="done": require(entered==(w.q(S+BUCKET+8)!=last),"timer iff the bucket moved")
    return outcome,w.q(S+BUCKET+8),entered,w.log,w


def place(w,ex,spec,dexv,rowv,template):
    """Dex rows (Vec {cap, ptr, len} at ex+dexv) and book rows (at ex+rowv)."""
    dexes=spec["dexes"]; n=len(dexes)
    base=w.new(0x510*max(1,n))
    for i,(first,count,stored,prices) in enumerate(dexes):
        d=base+0x510*i; w.memory.put_bytes(d,template)
        w.words(d+0x10,count); w.words(d+0x50,first)
        w.words(d+0x378,NICHE if stored else 5)
        pr=w.zero(0x60*max(1,len(prices)))
        for j,p in enumerate(prices): w.words(pr+0x60*j,p)
        w.words(d+0x148,len(prices),pr,len(prices))
    w.words(ex+dexv,n,base,n)
    w.book_of={}
    rows=spec["rows"]; rb=w.zero(0x200*max(1,len(rows)))
    for i,count in enumerate(rows):
        books=w.zero(0x120*max(1,count))
        for k in range(count): w.book_of[books+0x120*k]=(i,k)
        w.words(rb+0x200*i,count,books,count)
    w.words(ex+rowv,len(rows),rb,len(rows))


# The same step inlined in the other two hosts, original layout (fields from
# 0x7c0 up at -0xb70): dexes +0x7c8/+0x7d0, book rows +0x3ac8/+0x3ad0, bucket
# +0x4178/+0x4180. Each is run as a segment from its dex-count check to the
# label its guard skips to; panic blocks by kind.
COPIES={
    "0x54b66b0":dict(start=0x54b7e57,end=0x54b8627,collect=0x58f6d70,cancel=0x593a7a0,stat=nd.STAT,
                     at_cap_je=0x54b8095,stored_je=0x54b81f5,
                     panics={0x54c19b8:"nodex",0x54b9655:"asset-mul",0x54b9667:"asset-add",0x54c1cf0:"bookrow",
                             0x54b95f9:"book",0x54c1d21:"dex",0x54c1d52:"price"}),
    "0x2bdf8f0":dict(start=0x2be106f,end=0x2be1831,collect=0x23e4c80,cancel=0x2419810,stat=0x26d4660,
                     at_cap_je=0x2be12b5,stored_je=0x2be1415,
                     panics={0x2be9d51:"nodex",0x2be2870:"asset-mul",0x2be2882:"asset-add",0x2bea1da:"bookrow",
                             0x2be2814:"book",0x2bea20b:"dex",0x2bea23c:"price"}),
}
ORIG_DEXV,ORIG_ROWV,ORIG_BUCKET=0x7c0,0x3ac0,0x4178
TIME_LOCAL=0x118                 # [rsp+0x118]: pointer to the time words


class Twin(Step):
    def __init__(s,image,spec,copy,patches=None):
        super().__init__(image,spec,patches)
        s.copy=copy; s.dexv=ORIG_DEXV+8
        # the step-timer registry entry: 0x51eaff0, or its copy 0x26d4660 (call at 0x2be17fd)
        for a,f in ((copy["collect"],s.collect),(copy["cancel"],s.cancel),(copy["stat"],s.stat)):
            s.calls[a]=s.slots[a]=f
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def step(s,row):
        if row.va==s.copy["end"]: s.stopped="done"; raise nd.Stop
        if row.va in s.copy["panics"]: s.stopped=s.copy["panics"][row.va]; raise nd.Stop
        return super().step(row)


def run_twin(image,spec,name,patches=None):
    """Start at the copy's dex-count check with rbx = [rsp+0x18] = a zeroed
    state block and [rsp+0x118] = its time words; stop at the guard's skip label or
    a panic block."""
    copy=COPIES[name]
    w=Twin(image,spec,copy,patches); w.build([r.USERS["A"]])
    today=spec.get("date",nd.TODAY0)
    st=w.zero(0x5000); w.words(st+0x60,today|(nd.SECONDS<<32))
    period,last=spec["guard"]; w.words(st+ORIG_BUCKET,period,last)
    w.ex=st; w.arg_time=None
    place(w,st,spec,ORIG_DEXV,ORIG_ROWV,w.memory.bytes_at(w.q(w.S+0x1338),0x510))
    frame=[0]*0x100; frame[(0x18-8)//8]=st; frame[(TIME_LOCAL-8)//8]=st+0x60
    # rbx = [rsp+0x18], loaded just before the start in both copies
    try: w.run(copy["start"],{x.RBX:st},stack=frame)
    except nd.Stop: pass
    else: raise AssertionError("segment returned")
    entered=w.timed.count("cancel_aggressive_orders_at_oi_cap")
    require(set(w.timed)<={"cancel_aggressive_orders_at_oi_cap"},"no other timed phase")
    return w.stopped,w.q(st+ORIG_BUCKET+8),entered,w.log,w


MS=None
def now_ms(image):
    """The exchange time +0x60 in Unix milliseconds, as the guard sees it."""
    global MS
    if MS is None:
        res=run(image,dict(guard=(1,0),dexes=[(0,0,False,[])],rows=[],cap=set(),oracle={},collect={}))
        MS=res[1]
    return MS


def cases(image):
    ms=now_ms(image)
    D=lambda *a,**k: dict(date=k.get("date",nd.TODAY0),guard=k.get("guard",(1,0)),dexes=list(a),rows=k.get("rows",[3]),
                         cap=set(k.get("cap",())),oracle=dict(k.get("oracle",{})),collect=dict(k.get("collect",{})))
    one=lambda count=3,stored=False,prices=(50000,60000,70000),first=0: (first,count,stored,list(prices))
    out=[]
    # the guard: q = ms / period against the stored bucket
    for name,g in (("fire",(1000,ms//1000-1)),("equal",(1000,ms//1000)),("above",(1000,ms//1000+1)),
                   ("zero-last",(60_000,0)),("never",(nd.NEVER,0)),("big-last",(1,(1<<64)-1))):
        out.append(("guard-"+name,D(one(),guard=g,cap=[(0,1)],collect={(0,1):[0x11]})))
    # 1970-01-02 00:00:25: milliseconds and period fit in 32 bits (div ecx at 0x54ab5b7)
    small=86_425_000
    for name,g in (("fire",(1000,small//1000-1)),("equal",(1000,small//1000)),("above",(1000,small//1000+1))):
        out.append(("guard32-"+name,D(one(),date=DAY2,guard=g,cap=[(0,1)],collect={(0,1):[0x11]})))
    # selection and the price source
    out.append(("none",D(one())))
    out.append(("empty-dex",D(one(count=0),cap=[(0,0)])))
    out.append(("all-oracle",D(one(),cap=[(0,0),(0,1),(0,2)],oracle={(0,0):123,(0,1):1,(0,2):(1<<64)-1},
                                collect={(0,0):[1,2],(0,2):[3]})))
    out.append(("oracle-zero",D(one(),cap=[(0,0),(0,2)],oracle={(0,2):0},collect={(0,2):[7]})))
    out.append(("stored",D(one(stored=True),cap=[(0,1),(0,2)],oracle={(0,1):999},collect={(0,1):[4],(0,2):[5,6,7]})))
    out.append(("stored-price-oob",D(one(stored=True,prices=(50000,)),cap=[(0,0),(0,1)],collect={(0,0):[9]})))
    out.append(("oracle-zero-oob",D(one(prices=(50000,)),cap=[(0,1)])))
    out.append(("oracle-masks-oob",D(one(prices=(50000,)),cap=[(0,2)],oracle={(0,2):42},collect={(0,2):[1]})))
    # the book rows: count and presence
    out.append(("book-oob",D(one(),rows=[2],cap=[(0,1),(0,2)],collect={(0,1):[8]})))
    out.append(("no-book-row",D(one(),rows=[],cap=[(0,0)])))
    out.append(("book-row-short",D(one(),rows=[0],cap=[(0,0)])))
    # several dexes; the dex is asset / 10000, not the row's position
    two=(one(first=0),one(first=1,prices=(1,2,3)))
    out.append(("two",D(*two,rows=[3,3],cap=[(0,0),(1,0x2712),(1,0x2710)],oracle={(1,0x2712):55},
                        collect={(0,0):[1],(1,2):[2,3],(1,0):[4]})))
    out.append(("two-stored",D(one(first=0),one(first=1,stored=True,prices=(1,2,3)),rows=[3,3],
                               cap=[(1,0x2711),(0,2)],oracle={(1,0x2711):77},collect={(1,1):[5]})))
    out.append(("swapped",D(one(first=1,prices=(11,12,13)),one(first=0,prices=(21,22,23)),rows=[3,3],
                            cap=[(0,0x2710),(1,1)],collect={(1,0):[1],(0,1):[2]})))
    out.append(("gap-dex",D(one(first=0),one(first=2),rows=[3,3,3],cap=[(1,0x4e20)])))
    out.append(("gap-row",D(one(first=0),one(first=2),one(first=1),rows=[3,3],cap=[(1,0x4e21)])))
    out.append(("dup-first",D(one(first=0),one(first=0,prices=(5,6,7)),rows=[3],cap=[(0,1),(1,1)],
                              oracle={(0,1):0},collect={(0,1):[1,2]})))
    out.append(("wide",D(one(count=0x2712,prices=(1,2,3)),rows=[3,3],cap=[(0,0x2710),(0,0x2711)],
                         collect={(1,0):[6]})))
    # no dex at all, and the checked asset arithmetic
    out.append(("nodex",D(guard=(nd.NEVER,0))))
    out.append(("nodex-fire",D()))
    top=((1<<64)-1)//10000
    out.append(("mul-overflow",D(one(first=top+1))))
    out.append(("mul-edge",D(one(first=top,count=2),cap=[(0,top*10000+1)],rows=[3])))
    out.append(("add-overflow",D(one(first=top,count=(1<<64)-1-top*10000+2))))
    return out


def fmt_spec(spec):
    p,l=spec["guard"]
    date=spec.get("date",nd.TODAY0)
    dex=";".join("%x/%x/%s/%s"%(f,c,"s" if st else "o",".".join("%x"%q for q in pr) or "-") for f,c,st,pr in spec["dexes"]) or "-"
    rows=".".join("%x"%c for c in spec["rows"]) or "-"
    cap=",".join("%d:%x"%k for k in sorted(spec["cap"])) or "-"
    orc=",".join("%d:%x=%x"%(k[0],k[1],val) for k,val in sorted(spec["oracle"].items())) or "-"
    col=",".join("%d:%x=%s"%(k[0],k[1],".".join("%x"%i for i in ids)) for k,ids in sorted(spec["collect"].items())) or "-"
    return ["%x"%date,"%x"%p,"%x"%l,dex,rows,cap,orc,col]


def compress(log):
    """Runs of at-cap calls on one row with consecutive assets as cap:row:first-last."""
    out=[]; run=None
    def flush():
        if run: out.append("cap:%d:%x"%(run[0],run[1]) if run[1]==run[2] else "cap:%d:%x-%x"%run)
    for e in log:
        if e.startswith("cap:"):
            _,d,a=e.split(":"); d=int(d); a=int(a,16)
            if run and run[0]==d and run[2]+1==a: run=(d,run[1],a); continue
            flush(); run=(d,a,a); continue
        flush(); run=None; out.append(e)
    flush()
    return out


def line(case,res):
    name,spec=case
    outcome,last,entered,log,_=res
    return "\t".join([name,*fmt_spec(spec),outcome,"%x"%last,str(entered),",".join(compress(log)) or "-"])


def cites(w,va,text,span=48):
    """Some rip-relative displacement in the first bytes of the block points
    at a panic Location whose file:line:col is text (the copies use their own
    Location records)."""
    image=w.image; o=image.offset(va); b=image.blob[o:o+span]
    for i in range(span-4):
        t=va+i+4+int.from_bytes(b[i:i+4],"little",signed=True)
        if 0x6400000<=t<0x6500000:
            try:
                if location(w,t)==text: return True
            except Exception: pass
    return False


def location(w,a):
    f,n,ln,col=w.q(a),w.q(a+8),w.memory.read(a+16,4),w.memory.read(a+20,4)
    return "%s:%d:%d"%(w.memory.bytes_at(f,n).decode(),ln,col)


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    o=image.offset(NAME); require(image.blob[o:o+0x22]==b"cancel_aggressive_orders_at_oi_cap","step name")
    w=Step(image,{})
    require(w.q(AT_CAP_SLOT)==AT_CAP and w.q(PRICE_SLOT)==PRICE,"slot targets")
    locs={hex(k):location(w,a) for k,a in LOCATIONS.items()}
    require(image.blob[image.offset(PRICE_FLAG):image.offset(PRICE_FLAG)+5]==b"\xb9\x01\x00\x00\x00","mov ecx, 1")
    all_cases=cases(image)
    lines=[]; hit=set(); counts={}
    for case in all_cases:
        res=run(image,case[1])
        lines.append(line(case,res)); hit|=res[4].real.hit
        counts[res[0]]=counts.get(res[0],0)+1
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    named=dict(all_cases); index={c[0]:i for i,c in enumerate(all_cases)}
    def changed(case,patches):
        try: res=run(image,named[case],patches=patches)
        except Exception as e: return "stops "+type(e).__name__
        return "same" if line((case,named[case]),res)==lines[index[case]] else "differs"
    controls=[("ja 0x54ab5ae inverted, guard-fire (64-bit divide)",changed("guard-fire",v.inverted(image,GUARD_JA))),
              ("jbe 0x54ab5c5 inverted, guard32-fire (32-bit divide)",changed("guard32-fire",v.inverted(image,GUARD_JBE))),
              ("je 0x54ab6e5 inverted (at-cap result), two",changed("two",v.inverted(image,AT_CAP_JE))),
              ("je 0x54ab845 inverted (stored set), stored",changed("stored",v.inverted(image,STORED_JE))),
              ("ecx 1 -> 0 at 0x54ab859, all-oracle",changed("all-oracle",{PRICE_FLAG+1:0})),
              ("unchanged, two",changed("two",{}))]
    want=["differs"]*5+["same"]
    require([c[1] for c in controls]==want,"controls %r"%controls)
    # The other two hosts: every case gives the same line as 0x54a9c70.
    kind_at={k:a for a,k in PANICS.items()}
    twin_counts={}
    for name,copy in COPIES.items():
        for va,kind in copy["panics"].items():
            require(cites(w,va,locs[hex(kind_at[kind])]),"%s %s block %#x location"%(name,kind,va))
        for a in (copy["at_cap_je"],copy["stored_je"]):
            require(image.blob[image.offset(a)] in (0x74,0x75) or image.blob[image.offset(a):image.offset(a)+2] in (b"\x0f\x84",b"\x0f\x85"),"jcc at %#x"%a)
        hits=set()
        for i,case in enumerate(all_cases):
            res=run_twin(image,case[1],name)
            require(line(case,res)==lines[i],"%s differs on %s: %s"%(name,case[0],line(case,res)))
            hits|=res[4].real.hit
        twin_counts[name]=len(all_cases)
        def twin_changed(case,patches,name=name):
            try: res=run_twin(image,named[case],name,patches=patches)
            except Exception as e: return "stops "+type(e).__name__
            return "same" if line((case,named[case]),res)==lines[index[case]] else "differs"
        tc=[("%s: je %#x inverted (at-cap result), two"%(name,copy["at_cap_je"]),twin_changed("two",v.inverted(image,copy["at_cap_je"]))),
            ("%s: je %#x inverted (stored set), stored"%(name,copy["stored_je"]),twin_changed("stored",v.inverted(image,copy["stored_je"]))),
            ("%s: unchanged, two"%name,twin_changed("two",{}))]
        require([c[1] for c in tc]==["differs","differs","same"],"twin controls %r"%tc)
        controls+=tc
    print("cases %d outcomes %s"%(len(lines)," ".join("%s=%d"%kv for kv in sorted(counts.items()))))
    print("exchange ms %d"%now_ms(image))
    for name,n in twin_counts.items(): print("copy %s segment %#x..%#x: %d of %d lines equal"%(name,COPIES[name]["start"],COPIES[name]["end"],n,len(lines)))
    for k,loc in sorted(locs.items()): print("panic %s %s at %s"%(k,PANICS[int(k,16)],loc))
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
