"""RE-008 #3919 begin_block step gas_auction_restart.

Calls node #115's begin_block copy 0x54a9c70 from its entry in
tools/x86_115.py (the world of RE-008-node115-begin-block-new-day, same day,
every other timed phase skipped) and stops at the first rayon fan-out
0x54aeeef. Between them the target runs its gas-auction step
0x54ac215..0x54ac48d:

  ms = argument time (context word 1) in Unix milliseconds, floored at 0
  for slot in (+0x45b0, +0x4570, +0x45f0)       jump table 0x9269fc
      if slot tag (dword +0) == 2: skip           (absent)
      q = ms / slot +0x10 (32-bit div when both fit, 0x54ac3ba)
      if q > slot +0x18: slot +0x18 = q
      0x422cff0({"gas_auction_restart", 0.01, 0.05, q > old}, closure)
  the wrapper, when its flag is set, runs 0x422d025..0x422d04e:
      if tag == 1: value(+0x28) = amount(+8) * multiplier(+0x20) unless it
                   overflows (jno 0x422d03b), else value = fallback(+0x38)
      qword +0 = 0

The wrapper runs from its entry on real bytes. At 0x422d055, after the work
and before its second clock read, the run returns from it through its own
epilogue (eax = r14d, rsp += 0x98, six pops, ret): the elapsed-time
observer is out of scope. A false flag returns through 0x422d38c without reading the clock.

The same step is inlined in begin_block copy 0x54b66b0 and the driver
0x2bdf8f0 on the original layout (slots +0x3a00/+0x3a40/+0x3a80); each is run
as a segment and must give the same line on every case.

Each line: name, argument time (date, seconds, nanos), the three slots in
address order (tag.amount.period.last.multiplier.value.fallback or -), then
the wrapper calls (slot:flag) and the three slots after.

  python3 -B research/work-items/RE-008-node115-begin-block-gas-auction-restart/verify.py [--save|--check]
"""
import hashlib,struct,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("new_day_verify",HERE.parent/"RE-008-node115-begin-block-new-day"/"verify.py")
nd=importlib.util.module_from_spec(_s); _s.loader.exec_module(nd)
r,x,v,require=nd.r,nd.x,nd.v,nd.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_gas_auction_115.tsv"
BEGIN,FANOUT=nd.BEGIN,nd.FANOUT
SLOTS=(0x4570,0x45b0,0x45f0)        # address order, copy layout (original +0x3a00/+0x3a40/+0x3a80)
SLOT_SIZE=0x40
WRAPPER=0x422cff0
WORK_DONE=0x422d055                  # mov edi, 1 before the second clock read
NAME=0x7bac52                        # "gas_auction_restart", 0x13 bytes
LIMITS=0x453530                      # (0.01, 0.05)
TABLE=0x9269fc
GUARD_JBE=0x54ac3f4                  # 64-bit divide: skip the store
GUARD_JA=0x54ac3c7                   # 32-bit divide: store
TAG_JE=0x54ac3d3                     # tag 2: next slot
WRAP_JNE=0x422d00a                   # flag != 1: return
SOME_JNE=0x422d02d                   # tag != 1: fallback
MUL_JNO=0x422d03b                    # product fits: store
DAY2=0xf6402a                        # packed 1970-01-02
M64=(1<<64)-1


class Gas(nd.Day):
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        s.log=[]; s.slot_base=None; s.work=0
    def slot_of(s,a):
        i,rest=divmod(a-s.slot_base,SLOT_SIZE)
        require(rest==0 and 0<=i<3,"a gas-auction slot")
        return i
    def step(s,row):
        if row.va==WRAPPER:
            rec,clo=s.regs[x.RDI],s.regs[x.RSI]
            name=s.memory.bytes_at(s.q(rec),s.q(rec+8))
            require(name==b"gas_auction_restart","wrapper name")
            require(s.memory.bytes_at(rec+0x10,16)==s.image.blob[s.image.offset(LIMITS):s.image.offset(LIMITS)+16],"limits 0.01 0.05")
            slot=s.q(clo+8); i=s.slot_of(slot)
            require([s.q(clo),s.q(clo+0x10),s.q(clo+0x18)]==[slot+0x28,slot+0x20,slot+0x38],"closure fields")
            flag=s.memory.read(rec+0x20,1)
            s.log.append("%d:%d"%(i,flag))
        elif row.va==WORK_DONE:
            # Leave the wrapper through its epilogue at 0x422d38c: eax = r14d,
            # the flag byte loaded at 0x422d001 (callers such as 0x4230896 test al).
            s.work+=1
            s.regs[x.RAX]=s.regs[x.R14]&0xffffffff
            s.regs[x.RSP]+=0x98
            for reg in (x.RBX,x.R12,x.R13,x.R14,x.R15,x.RBP): s.regs[reg]=s.pop()
            return s.pop()
        return super().step(row)


def put_slots(w,base,slots):
    for i,sl in enumerate(slots):
        a=base+SLOT_SIZE*i
        w.memory.put_bytes(a,bytes([0x5a])*SLOT_SIZE)
        if sl is None: w.memory.write(a,4,2); continue
        tag,amount,period,last,mult,value,fallback=sl
        w.words(a,tag,amount,period,last,mult,value,0x5a5a5a5a5a5a5a5a,fallback)


def get_slots(w,base,before):
    out=[]
    for i,sl in enumerate(before):
        a=base+SLOT_SIZE*i
        raw=w.memory.bytes_at(a,SLOT_SIZE)
        if sl is None:
            require(raw==(2).to_bytes(4,"little")+bytes([0x5a])*(SLOT_SIZE-4),"absent slot untouched")
            out.append(None); continue
        words=struct.unpack("<8Q",raw)
        require(words[2]==sl[2] and words[4]==sl[4] and words[6]==0x5a5a5a5a5a5a5a5a and words[7]==sl[6],"only +0, +8, +0x18, +0x28 move")
        out.append((words[0],words[1],words[2],words[3],words[4],words[5],words[7]))
    return out


def run(image,spec,patches=None):
    w=Gas(image,patches); w.build([r.USERS["A"]]); S=w.S
    today=nd.TODAY0
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(nd.SECONDS<<32))
    w.memory.write(S+0x6c,4,today)
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(nd.SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    w.slot_base=S+SLOTS[0]; put_slots(w,w.slot_base,spec["slots"])
    t0=w.zero(16); w.words(t0,today|(nd.SECONDS<<32),0)
    d,sec,ns=spec["time"]
    t1=w.zero(16); w.memory.write(t1,4,d); w.memory.write(t1+4,4,sec); w.memory.write(t1+8,4,ns)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,t1,t0)
    try: w.call(BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    require(w.stopped==FANOUT,"reached the fan-out")
    require(not w.timed,"no step-timer phase ran")
    require(w.work==sum(c.endswith(":1") for c in w.log),"work iff the flag is set")
    return "done",w.log,get_slots(w,w.slot_base,spec["slots"]),w


# The other two hosts: original layout (fields from 0x7c0 up at -0xb70), slots
# at +0x3a00/+0x3a40/+0x3a80. Each segment starts where the inlined prune step
# ends, with rdx = [rsp+0x18] = the state block and the context at
# [rsp+ctx], and stops at the label after the jump table's exit arm.
COPIES={
    "0x54b66b0":dict(start=0x54b8b72,end=0x54b8dbd,ctx=0x2e8,jbe=0x54b8d24,ja=0x54b8cf7,tag=0x54b8d03),
    "0x2bdf8f0":dict(start=0x2be1dbc,end=0x2be1ffd,ctx=0x2f8,jbe=0x2be1f64,ja=0x2be1f37,tag=0x2be1f43),
}
ORIG_SLOTS=0x3a00


class Twin(Gas):
    def __init__(s,image,copy,patches=None):
        super().__init__(image,patches)
        s.copy=copy
    def step(s,row):
        if row.va==s.copy["end"]: s.stopped="done"; raise nd.Stop
        return super().step(row)


def run_twin(image,spec,name,patches=None):
    copy=COPIES[name]
    w=Twin(image,copy,patches); w.build([r.USERS["A"]])
    st=w.zero(0x5000)
    w.slot_base=st+ORIG_SLOTS; put_slots(w,w.slot_base,spec["slots"])
    d,sec,ns=spec["time"]
    t1=w.zero(16); w.memory.write(t1,4,d); w.memory.write(t1+4,4,sec); w.memory.write(t1+8,4,ns)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,st,t1,t1)
    frame=[0]*0x100; frame[(0x18-8)//8]=st; frame[(copy["ctx"]-8)//8]=ctx
    try: w.run(copy["start"],{},stack=frame)
    except nd.Stop: pass
    else: raise AssertionError("segment returned")
    require(w.work==sum(c.endswith(":1") for c in w.log),"work iff the flag is set")
    return "done",w.log,get_slots(w,w.slot_base,spec["slots"]),w


def fmt_slot(sl):
    return "-" if sl is None else ".".join("%x"%q for q in sl)


def line(case,res):
    name,spec=case
    outcome,log,after,_=res
    return "\t".join([name,"%x"%spec["time"][0],str(spec["time"][1]),str(spec["time"][2]),
                      *map(fmt_slot,spec["slots"]),outcome,",".join(log) or "-",*map(fmt_slot,after)])


def unix_ms(date,sec,ns):
    """Independent of the target: Python's calendar, floored at 0."""
    import datetime
    y,o=date>>13,(date>>4)&511
    day=datetime.date(y,1,1)+datetime.timedelta(days=o-1)
    ms=(day-datetime.date(1970,1,1)).days*86_400_000+sec*1000+ns//1_000_000
    return max(ms,0)


def cases(image):
    T=nd.TODAY0
    D=lambda *slots,time=(T,25,0): dict(time=time,slots=list(slots))
    ms=unix_ms(T,25,0); q=ms//1000
    S=lambda tag=1,amount=7,period=1000,last=0,mult=3,value=0x55,fallback=0x99: (tag,amount,period,last,mult,value,fallback)
    out=[]
    # the guard, on the slot read first (+0x3a40) and the other two
    for name,(p,l) in (("fire",(1000,q-1)),("equal",(1000,q)),("above",(1000,q+1)),("zero-last",(60_000,0)),
                       ("never",(nd.NEVER,0)),("big-last",(1,M64)),("period1",(1,ms-1)),("period1-equal",(1,ms)),
                       ("period-max",(M64,0)),("period-2^32",(1<<32,0))):
        out.append(("guard-"+name,D(S(period=p,last=l),S(period=p,last=l),S(period=p,last=l))))
    # 1970-01-02 00:00:25: milliseconds and period fit in 32 bits (div esi at 0x54ac3be)
    small=unix_ms(DAY2,25,0); sq=small//1000
    for name,(p,l) in (("fire",(1000,sq-1)),("equal",(1000,sq)),("above",(1000,sq+1)),
                       ("p32max",((1<<32)-1,0)),("p2^32",(1<<32,0)),("ms-period",(small,0)),("ms+1",(small+1,0))):
        out.append(("guard32-"+name,D(None,S(period=p,last=l),None,time=(DAY2,25,0))))
    # before 1970 the milliseconds floor at 0
    first=nd.add_days(image,DAY2,-2)
    out.append(("pre1970",D(S(last=0),S(period=1,last=0),None,time=(first,86_399,999_999_999))))
    out.append(("epoch",D(S(period=1,last=0),None,None,time=(nd.add_days(image,DAY2,-1),0,0))))
    # nanoseconds: truncated milliseconds, and a leap second
    for name,t in (("ns999",(T,25,999_999_999)),("ns1ms",(T,25,1_000_000)),("leap",(T,59,1_500_000_000)),
                   ("eod",(T,86_399,999_999_999))):
        out.append(("time-"+name,D(S(period=1,last=0),S(period=1,last=unix_ms(*t)-1),S(period=1,last=unix_ms(*t)),time=t)))
    # the restart itself
    big=1<<63
    for name,sl in (("some",S()),("none",S(tag=0,amount=0x1234)),("zero-mult",S(mult=0)),("zero-amount",S(amount=0)),
                    ("max-product",S(amount=M64,mult=1)),("overflow",S(amount=big,mult=2)),("overflow-max",S(amount=M64,mult=M64)),
                    ("edge",S(amount=(1<<32)+1,mult=(1<<32)-1)),("edge-over",S(amount=1<<32,mult=1<<32)),
                    ("fallback-max",S(tag=0,fallback=M64)),("value-kept",S(amount=3,mult=1<<63))):
        out.append(("restart-"+name,D(sl,sl,sl)))
    # the flag is clear: nothing but the comparison
    out.append(("skip-some",D(S(last=q),S(tag=0,last=q+5),S(amount=big,mult=2,last=M64))))
    # presence and order
    out.append(("all-absent",D(None,None,None)))
    out.append(("only-first",D(S(),None,None)))
    out.append(("only-last",D(None,None,S(tag=0))))
    out.append(("mixed",D(S(amount=5,mult=7),S(tag=0,fallback=0x777,last=q),S(amount=big,mult=4,value=0x31))))
    out.append(("mixed-periods",D(S(period=60_000,last=ms//60_000-1),S(period=3_600_000,last=ms//3_600_000),
                                  S(tag=0,period=86_400_000,last=0))))
    return out


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    o=image.offset(NAME); require(image.blob[o:o+0x13]==b"gas_auction_restart","step name")
    require(struct.unpack("<2d",image.blob[image.offset(LIMITS):image.offset(LIMITS)+16])==(0.01,0.05),"limits")
    o=image.offset(WORK_DONE); require(image.blob[o:o+5]==b"\xbf\x01\x00\x00\x00","mov edi, 1 at the work end")
    all_cases=cases(image)
    lines=[]; hit=set()
    for case in all_cases:
        res=run(image,case[1])
        lines.append(line(case,res)); hit|=res[3].real.hit
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    named=dict(all_cases); index={c[0]:i for i,c in enumerate(all_cases)}
    def changed(case,patches,runner=run,*extra):
        try: res=runner(image,named[case],*extra,patches=patches)
        except Exception as e: return "stops "+type(e).__name__
        return "same" if line((case,named[case]),res)==lines[index[case]] else "differs"
    controls=[("jbe 0x54ac3f4 inverted (64-bit divide), guard-fire",changed("guard-fire",v.inverted(image,GUARD_JBE))),
              ("ja 0x54ac3c7 inverted (32-bit divide), guard32-fire",changed("guard32-fire",v.inverted(image,GUARD_JA))),
              ("je 0x54ac3d3 inverted (absent tag), only-first",changed("only-first",v.inverted(image,TAG_JE))),
              ("jne 0x422d02d inverted (tag 1), mixed",changed("mixed",v.inverted(image,SOME_JNE))),
              ("jno 0x422d03b inverted (product fits), restart-some",changed("restart-some",v.inverted(image,MUL_JNO))),
              ("unchanged, mixed",changed("mixed",{}))]
    require([c[1] for c in controls]==["differs"]*5+["same"],"controls %r"%controls)
    for name,copy in COPIES.items():
        hits=set()
        for i,case in enumerate(all_cases):
            res=run_twin(image,case[1],name)
            require(line(case,res)==lines[i],"%s differs on %s: %s"%(name,case[0],line(case,res)))
            hits|=res[3].real.hit
        require(WRAPPER in hits,"%s calls the wrapper"%name)
        tc=[("%s: jbe %#x inverted, guard-fire"%(name,copy["jbe"]),changed("guard-fire",v.inverted(image,copy["jbe"]),run_twin,name)),
            ("%s: ja %#x inverted, guard32-fire"%(name,copy["ja"]),changed("guard32-fire",v.inverted(image,copy["ja"]),run_twin,name)),
            ("%s: je %#x inverted (absent tag), only-first"%(name,copy["tag"]),changed("only-first",v.inverted(image,copy["tag"]),run_twin,name)),
            ("%s: unchanged, mixed"%name,changed("mixed",{},run_twin,name))]
        require([c[1] for c in tc]==["differs"]*3+["same"],"twin controls %r"%tc)
        controls+=tc
    ms=unix_ms(nd.TODAY0,25,0)
    print("cases %d, wrapper calls %d, flag set %d"%(len(lines),sum(l.split("\t")[8].count(":") for l in lines),
                                                   sum(l.split("\t")[8].count(":1") for l in lines)))
    print("argument ms at 2024-01-01 00:00:25: %d"%ms)
    for name,copy in COPIES.items():
        print("copy %s segment %#x..%#x: %d of %d lines equal"%(name,copy["start"],copy["end"],len(lines),len(lines)))
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
