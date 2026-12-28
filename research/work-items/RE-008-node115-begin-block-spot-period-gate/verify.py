"""RE-008 #3919 begin_block: the first perp dex lookup 0x54ac702..0x54ac7f8 and
the gate of the spot period step 0x54acdf4..0x54acee6.

Calls node #115's begin_block copy 0x54a9c70 from its entry in
tools/x86_115.py (the world of RE-008-node115-begin-block-new-day, same day,
every timed phase skipped) and stops at the spot step call 0x3bf6950 (slot
0x64e78c8), at the gate's skip target 0x54ae021, or at the unwrap panic
block 0x54b5950. Between the entry and those stops the target runs:

  0x54ac702  if dex count (+0x1340) == 0: 0x54b5950, Result::unwrap() on an
             Err whose u16 tag is 0x156 (unwrap_failed through 0x64df6a0)
             else drop that Err (0x44e0810), then on the first dex's time
             (+0x4fc: date, seconds, nanos) add 30 s (0x15ed960, 0x162a9a0)
             and, when the carried seconds fit i32 days, add_days 0x16290d0;
             the result is not used
  0x54acdf4  previous = *ctx word 2 (12 bytes), now = +0x60, chain = +0x170a
             chain == 2: run unless hour*60+minute of both seconds are equal
             else:       run when previous date < now date (signed)
             run: 0x3bf6950(out, +0x80, &copy of now, chain, +0x4648)

The same code is inlined in begin_block copy 0x54b66b0 and the driver
0x2bdf8f0 on the original layout (fields at -0xb70); each is run as a
segment on every case and must give the same line.

Each line: name, chain, previous (date.seconds.nanos), now, dex count, the
first dex's time, outcome (spot / skip / no-dex), the add_days calls
(date:days>result) and the spot call (chain:date.seconds.nanos or -).

  python3 -B research/work-items/RE-008-node115-begin-block-spot-period-gate/verify.py [--save|--check]
"""
import hashlib,struct,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("new_day_verify",HERE.parent/"RE-008-node115-begin-block-new-day"/"verify.py")
nd=importlib.util.module_from_spec(_s); _s.loader.exec_module(nd)
r,x,v,require=nd.r,nd.x,nd.v,nd.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_spot_period_gate_115.tsv"
SPOT_STEP=0x3bf6950          # through slot 0x64e78c8
ADD_DAYS=nd.ADD_DAYS         # 0x16290d0 through slot 0x64e0aa0
DROP_ERR=0x44e0810
UNWRAP_MSG,UNWRAP_LOC=0x7d3212,0x648b990
CHAIN=0x170a                 # copy layout; original +0xb9a
SPOT,SPOT_ARG=0x80,0x4648    # original +0x80, +0x3ad8
SHIFT=0xb70
HOSTS={
    # main run: stops
    "0x54a9c70":dict(dex_start=0x54ac702,skip=0x54ae021,no_dex=0x54b5950,no_dex_first=0x54b58ee,after_add=0x54ac7f8,
                     chain_jne=0x54ace1f,minute_jne=0x54ace8b,date_jge=0x54ace9c,dex_je=0x54ac70a),
    # segments: dex part start..end, gate start; frame offsets of the state, now, ctx and chain pointers
    "0x54b66b0":dict(dex_start=0x54b8e7a,dex_end=0x54b8f70,no_dex=0x54c1dd0,after_add=0x54b8f70,
                     gate_start=0x54b96cb,skip=0x54ba936,now=0x118,ctx=0x2e8,chain=0x388,
                     chain_jne=0x54b9701,minute_jne=0x54b976d,date_jge=0x54b977b,dex_je=0x54b8e82),
    "0x2bdf8f0":dict(dex_start=0x2be20ba,dex_end=0x2be215f,no_dex=0x2bea2ba,after_add=0x2be215f,
                     gate_start=0x2be28e6,skip=0x2be3b26,now=0x118,ctx=0x2f8,chain=0x388,
                     chain_jne=0x2be291c,minute_jne=0x2be2988,date_jge=0x2be2996,dex_je=0x2be20c2),
}
M32=(1<<32)-1


class Gate(nd.Day):
    def __init__(s,image,host,base,patches=None):
        super().__init__(image,patches)
        s.host=HOSTS[host]; s.base=base; s.adds=[]; s.spot=None; s.pending=None; s.end=None; s.nodex_at=None
    def step(s,row):
        h=s.host
        if row.va==ADD_DAYS and s.q(s.regs[x.RSP])==h["after_add"]:
            s.pending="%x:%d"%(s.regs[x.RDI]&M32,struct.unpack("<i",struct.pack("<I",s.regs[x.RSI]&M32))[0])
        elif row.va==h["after_add"] and s.pending is not None:
            s.adds.append("%s>%x"%(s.pending,s.regs[x.RAX]&M32)); s.pending=None
        if row.va==SPOT_STEP:
            st=s.base
            require(s.regs[x.RSI]==st+SPOT and s.regs[x.R8]==st+s.spot_arg,"spot step receiver and argument")
            d,sec,ns=struct.unpack("<3I",s.memory.bytes_at(s.regs[x.RDX],12))
            s.spot="%d:%x.%d.%d"%(s.regs[x.RCX]&0xff,d,sec,ns)
            s.stopped="spot"; raise nd.Stop
        if row.va==h["skip"]: s.stopped="skip"; raise nd.Stop
        if row.va in (h.get("no_dex"),h.get("no_dex_first")): s.nodex_at=row.va; s.stopped="no-dex"; raise nd.Stop
        if row.va==s.end: s.stopped="end"; raise nd.Stop
        return super().step(row)


def words(w,a,t):
    w.memory.write(a,4,t[0]); w.memory.write(a+4,4,t[1]); w.memory.write(a+8,4,t[2])


def run(image,spec,patches=None):
    w=Gate(image,"0x54a9c70",None,patches); w.build([r.USERS["A"]]); S=w.S
    w.base=S; w.spot_arg=SPOT_ARG
    now=spec["now"]
    w.memory.put_bytes(S+0x60,bytes(12)); words(w,S+0x60,now)
    w.memory.write(S+0x6c,4,now[0])
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    for a in nd.AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    w.memory.write(S+CHAIN,1,spec["chain"])
    ch=w.q(S+0x1338); words(w,ch+0x4fc,spec["dex"])
    if not spec["dexes"]: w.words(S+0x1340,0)
    t1=w.zero(16); words(w,t1,now)
    t2=w.zero(16); words(w,t2,spec["prev"])
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,t1,t2)
    try: w.call(nd.BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned")
    require(w.stopped in ("spot","skip","no-dex"),"stopped at %r"%w.stopped)
    require(not w.timed,"no timed phase ran")
    require(not w.events,"no new-day work")
    return w.stopped,w.adds,w.spot,w


def run_twin(image,spec,name,patches=None):
    """Two segments on the original layout: the dex lookup, then the gate."""
    h=HOSTS[name]
    adds=[]; outcome=None
    # dex part
    w=Gate(image,name,None,patches); w.build([r.USERS["A"]])
    st=w.zero(0x5000); w.base=st
    dexes=w.zero(0x510); words(w,dexes+0x4fc,spec["dex"])
    w.words(st+0x7c8,dexes,1 if spec["dexes"] else 0)
    w.end=h["dex_end"]
    frame=[0]*0x100; frame[(0x18-8)//8]=st
    try: w.run(h["dex_start"],{x.RBX:st},stack=frame)
    except nd.Stop: pass
    else: raise AssertionError("segment returned")
    adds=w.adds
    if w.stopped=="no-dex": return "no-dex",adds,None,w
    require(w.stopped=="end","dex segment end")
    # gate part
    g=Gate(image,name,None,patches); g.build([r.USERS["A"]])
    st=g.zero(0x5000); g.base=st; g.spot_arg=SPOT_ARG-SHIFT
    words(g,st+0x60,spec["now"]); g.memory.write(st+CHAIN-SHIFT,1,spec["chain"])
    t2=g.zero(16); words(g,t2,spec["prev"])
    ctx=g.new(0x40,bytes([0xa5])*0x40); g.words(ctx,st,t2,t2)
    frame=[0]*0x100
    frame[(0x18-8)//8]=st; frame[(h["now"]-8)//8]=st+0x60
    frame[(h["ctx"]-8)//8]=ctx; frame[(h["chain"]-8)//8]=st+CHAIN-SHIFT
    try: g.run(h["gate_start"],{},stack=frame)
    except nd.Stop: pass
    else: raise AssertionError("segment returned")
    require(g.stopped in ("spot","skip"),"gate segment stop %r"%g.stopped)
    return g.stopped,adds,g.spot,g


def je_target(image,at):
    o=image.offset(at); b=image.blob[o:o+6]
    require(b[:2]==b"\x0f\x84","je rel32 at %#x"%at)
    return at+6+struct.unpack("<i",b[2:])[0]


def line(case,res):
    name,spec=case
    outcome,adds,spot,_=res
    f=lambda t: "%x.%d.%d"%t
    return "\t".join([name,str(spec["chain"]),f(spec["prev"]),f(spec["now"]),str(int(spec["dexes"])),f(spec["dex"]),
                      outcome,",".join(adds) or "-",spot or "-"])


def cases(image):
    T=nd.TODAY0
    D=lambda n: nd.add_days(image,T,n)
    out=[]
    def C(name,chain,prev,now=(T,25,0),dex=(T,25,0),dexes=True):
        out.append((name,dict(chain=chain,prev=prev,now=now,dex=dex,dexes=dexes)))
    for c in (0,1,2,3,4,0xff):
        C(f"c{c}-equal",c,(T,25,0))
        C(f"c{c}-prev-day",c,(D(-1),25,0))
        C(f"c{c}-next-day",c,(D(1),25,0))
        C(f"c{c}-same-minute",c,(T,59,0),now=(T,0,0))
        C(f"c{c}-next-minute",c,(T,59,0),now=(T,60,0))
        C(f"c{c}-hour",c,(T,3599,0),now=(T,3600,0))
        C(f"c{c}-midnight",c,(D(-1),86340,0),now=(T,0,0))
        C(f"c{c}-back",c,(T,120,0),now=(T,60,0))
        C(f"c{c}-prev-day-minute",c,(D(-1),25,0),now=(T,85,0))
    for c in (0,2):
        C(f"c{c}-nanos",c,(T,25,999_999_999))
        C(f"c{c}-leap",c,(T,59,1_500_000_000),now=(T,60,0))
        C(f"c{c}-negative-date",c,(0xfffe0015,25,0))
        C(f"c{c}-raw-90000",c,(T,90000,0),now=(T,90000-86400,0))
        C(f"c{c}-raw-86400",c,(T,86400,0),now=(T,0,0))
        C(f"c{c}-year-ago-same-minute",c,(D(-365),3600*5+61,0),now=(T,3600*5+119,0))
    # the first dex lookup (chain 0, equal times: the gate skips)
    C("no-dex",0,(T,25,0),dexes=False)
    C("no-dex-c2-due",2,(T,25,0),now=(T,85,0),dexes=False)
    C("dex-eod-30",0,(T,25,0),dex=(T,86370,0))
    C("dex-eod-31",0,(T,25,0),dex=(T,86369,999_999_999))
    C("dex-leap",0,(T,25,0),dex=(T,86399,1_500_000_000))
    C("dex-yesterday",0,(T,25,0),dex=(D(-1),100,0))
    last=nd.add_days(image,T,0)
    hi=max_date(image)
    C("dex-max-date",0,(T,25,0),dex=(hi,86390,0))
    C("dex-max-date-early",0,(T,25,0),dex=(hi,100,0))
    C("dex-spot-due",0,(D(-1),25,0),dex=(T,86380,0))
    return out


def max_date(image):
    lo,hi=0,1<<27
    while hi-lo>1:
        mid=(lo+hi)//2
        if nd.add_days(image,nd.TODAY0,mid): lo=mid
        else: hi=mid
    return nd.add_days(image,nd.TODAY0,lo)


def due(chain,prev,now):
    """Independent of the target: the rule stated in the README."""
    if chain==2:
        m=lambda s: (s//3600)*60+(s//60)%60
        return m(prev[1])!=m(now[1])
    sd=lambda d: d-(1<<32) if d>=1<<31 else d
    return sd(prev[0])<sd(now[0])


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    o=image.offset(UNWRAP_MSG); require(image.blob[o:o+0x2b]==b"called `Result::unwrap()` on an `Err` value","unwrap message")
    o=image.offset(0x458cd8); require(struct.unpack("<d",image.blob[o:o+8])[0]==30.0,"30.0 s at 0x458cd8")
    rel=image.relative(); loc=image.location(UNWRAP_LOC,rel)
    for name,h in HOSTS.items():
        require(je_target(image,h["dex_je"])==h["no_dex"],"%s: je to the unwrap block"%name)
        o=image.offset(h["no_dex"]); require(image.blob[o:o+7]==b"\x66\xc7\x44\x24\x60\x56\x01","%s: Err tag 0x156"%name)
    require(rel[0x64e78c8]==SPOT_STEP and rel[0x64e0aa0]==ADD_DAYS,"slots")
    all_cases=cases(image)
    lines=[]; hit=set(); counts={}; nodex=set()
    for case in all_cases:
        res=run(image,case[1])
        spec=case[1]
        if spec["dexes"]:
            require((res[0]=="spot")==due(spec["chain"],spec["prev"],spec["now"]),"rule on %s"%case[0])
        lines.append(line(case,res)); hit|=res[3].real.hit
        counts[res[0]]=counts.get(res[0],0)+1
        if res[0]=="no-dex": nodex.add(res[3].nodex_at)
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text, encoding="utf-8")
    elif "--check" in sys.argv: require(VECTORS.read_text(encoding="utf-8")==text,"vectors drift")
    named=dict(all_cases); index={c[0]:i for i,c in enumerate(all_cases)}
    def changed(case,patches,runner=run,*extra):
        try: res=runner(image,named[case],*extra,patches=patches)
        except Exception as e: return "stops "+type(e).__name__
        return "same" if line((case,named[case]),res)==lines[index[case]] else "differs"
    twin_equal={}
    for name in ("0x54b66b0","0x2bdf8f0"):
        n=0
        for i,case in enumerate(all_cases):
            res=run_twin(image,case[1],name)
            require(line(case,res)==lines[i],"%s differs on %s: %s"%(name,case[0],line(case,res)))
            n+=1
        twin_equal[name]=n
    controls=[]
    for name,h in HOSTS.items():
        runner=run if name=="0x54a9c70" else run_twin
        extra=() if name=="0x54a9c70" else (name,)
        tc=[("%s: jne %#x inverted (chain 2), c2-next-minute"%(name,h["chain_jne"]),changed("c2-next-minute",v.inverted(image,h["chain_jne"]),runner,*extra)),
            ("%s: jne %#x inverted (minute), c2-next-minute"%(name,h["minute_jne"]),changed("c2-next-minute",v.inverted(image,h["minute_jne"]),runner,*extra)),
            ("%s: jge %#x inverted (date), c0-prev-day"%(name,h["date_jge"]),changed("c0-prev-day",v.inverted(image,h["date_jge"]),runner,*extra))]
        if h["dex_je"]:
            tc.append(("%s: je %#x inverted (dex count), c0-equal"%(name,h["dex_je"]),changed("c0-equal",v.inverted(image,h["dex_je"]),runner,*extra)))
        tc.append(("%s: unchanged, c2-midnight"%name,changed("c2-midnight",{},runner,*extra)))
        require([c[1]!="same" for c in tc]==[True]*(len(tc)-1)+[False],"controls %r"%tc)
        controls+=tc
    print("cases %d, outcomes %s"%(len(lines),", ".join("%s %d"%kv for kv in sorted(counts.items()))))
    print("add_days calls %d"%sum(0 if l.split("\t")[7]=="-" else l.split("\t")[7].count(":") for l in lines))
    print("unwrap Location %s:%d:%d"%loc)
    require(nodex=={0x54b58ee},"from the entry, zero dexes stop at the earlier test 0x54ab477")
    print("0x54a9c70 from its entry with no dex: unwrap block %s (test 0x54ab477, before 0x54ac70a)"%",".join(map(hex,sorted(nodex))))
    for name,n in twin_equal.items(): print("copy %s: %d of %d lines equal"%(name,n,len(lines)))
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
