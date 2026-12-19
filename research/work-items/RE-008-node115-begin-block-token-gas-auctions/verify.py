"""RE-008 #3919 begin_block token gas auctions and their ledger rows.

Calls node #115's begin_block copy 0x54a9c70 from its entry in
tools/x86_115.py (the world of RE-008-node115-begin-block-gas-auction-restart:
new-day world, same day, every other timed phase skipped, the three fixed
gas-auction slots absent) and stops at the first rayon fan-out 0x54aeeef.
Between them the target runs 0x54ac48d..0x54ac702:

  if the Vec at +0x4450 {cap, ptr, len} (original +0x38e0) is Some
  (cap != i64::MIN):
      items = 0x3d72dd0(rows 0x50 B, index from 0, &(exchange+0x90), &time)
          for each row i: restart through 0x42306f0 (first hit) or the same
          code inlined at 0x3d72fd0, which calls the timed wrapper 0x422cff0;
          keep (i, previous 5 bytes, Option<f64>) when the wrapper's flag is set
      for each item: if the word +0xf58 != i64::MIN:
          Utc::now (slot 0x64e0990) into the time buffer, then
          0x51ca4e0(+0xf58, byte +0x1328, &now, &row, copy of +0x1310 (24 B))
      free the item buffer

The wrapper runs on real bytes up to the end of its work, as in the
gas-auction packet. 0x51ca4e0 (the vaults recorder) is recorded with its
arguments instead of run; Utc::now is answered with fixed words.

Each line: name, argument time (date, seconds, nanos), the option (- for
None), the rows (tag.amount.period.last.multiplier.value.index.fallback.
pending.previous), the precisions, the sink word, then the outcome, the
wrapper calls, the recorded rows (index:previous:amount-bits or -) and the
rows after.

  python3 -B research/work-items/RE-008-node115-begin-block-token-gas-auctions/verify.py [--save|--check]
"""
import hashlib,struct,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("gas_verify",HERE.parent/"RE-008-node115-begin-block-gas-auction-restart"/"verify.py")
ga=importlib.util.module_from_spec(_s); _s.loader.exec_module(ga)
nd,r,x,v,require=ga.nd,ga.r,ga.x,ga.v,ga.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_token_gas_auctions_115.tsv"
BEGIN,FANOUT=nd.BEGIN,nd.FANOUT
ROWS=0x4450                 # Option<Vec<0x50-byte row>>, copy layout (original +0x38e0)
ROW=0x50
TOKENS=0x90                 # [+0x20] ptr, [+0x28] len of 0x158-byte records; precision at +0x49
TOKEN_SIZE=0x158
SINK,SINK_BYTE,SINK_COPY=0xf58,0x1328,0x1310
COLLECT,RESTART,RECORDER=0x3d72dd0,0x42306f0,0x51ca4e0
NOW_SLOT,UTC_NOW=0x64e0990,0x1629690    # Utc::now through its GOT slot
NOW=(0xfd0016,3600,123456789)       # Utc::now answer
PANICS={0x4230915:"precision-index",0x3d732cd:"precision-index"}  # both cite l1/spot_meta.rs
SOME_JNE_FIRST=0x4230711    # tag != 1: no precision lookup (0x42306f0)
SOME_JNE_LOOP=0x3d72fd7     # the same in the inlined loop
FLAG_JE_FIRST=0x423089d     # wrapper returned 0: tag 2
FLAG_JNE_LOOP=0x3d73169     # wrapper returned nonzero: keep
SINK_JE=0x54ac5de           # +0xf58 == i64::MIN: skip the record
OPTION_JE=0x54ac4a3         # +0x4450 == i64::MIN: skip the step
NICHE=1<<63
M64=(1<<64)-1


class Tok(ga.Gas):
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        s.rec=[]; s.nows=0
        s.calls[RECORDER]=s.slots[RECORDER]=s.recorder
        s.calls[UTC_NOW]=s.slots[UTC_NOW]=s.now
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def slot_of(s,a):
        i,rest=divmod(a-s.slot_base,ROW)
        require(rest==0 and 0<=i<s.nrows,"a token gas-auction row")
        return i
    def step(s,row):
        if row.va in PANICS: s.stopped=row.va; raise nd.Stop
        return super().step(row)
    def now(s,c):
        d,sec,ns=NOW; a=c.regs[x.RDI]
        c.memory.write(a,4,d); c.memory.write(a+4,4,sec); c.memory.write(a+8,4,ns); s.nows+=1
    def recorder(s,c):
        sink,flag,now,row,cp=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8))
        require(sink==s.S+SINK,"receiver +0xf58")
        require(flag&0xff==s.memory.read(s.S+SINK_BYTE,1),"byte +0x1328")
        require(s.memory.bytes_at(now,12)==struct.pack("<3I",*NOW),"the Utc::now reading")
        require(s.memory.bytes_at(cp,24)==s.memory.bytes_at(s.S+SINK_COPY,24),"copy of +0x1310")
        w=[s.q(row+8*i) for i in range(5)]
        require(w[0]==NICHE+6,"row variant word 2^63 + 6")
        require(w[1] in (0,1),"presence word")
        require(s.memory.bytes_at(row+0xc8,0x20)==bytes(0x20),"32 zero bytes at +0xc8")
        require(s.memory.bytes_at(row+0xe8,12)==s.arg_words,"argument time at +0xe8")
        prev=s.memory.bytes_at(row+0x20,5)
        s.rec.append("%d:%s:%s"%(w[3],prev.hex(),"%x"%w[2] if w[1] else "-"))


def put_rows(w,rows,precisions,sink,option,S=None,rows_at=ROWS,declare=None):
    S=w.S if S is None else S
    declare=declare or w.declare
    if option:
        buf=w.zero(ROW*max(1,len(rows)))
        for i,rw in enumerate(rows):
            tag,amount,period,last,mult,value,index,fallback,pending,previous=rw
            a=buf+ROW*i
            w.memory.put_bytes(a,bytes([0x5a])*ROW)
            w.words(a,tag,amount,period,last,mult,value,index,fallback)
            w.memory.put_bytes(a+0x40,pending+previous)
        declare(rows_at,struct.pack("<3Q",len(rows),buf,len(rows)))
        w.live[buf]=ROW*max(1,len(rows))
    else:
        buf=None
        declare(rows_at,struct.pack("<3Q",NICHE,0x5a5a,0x5a5a))
    tb=w.zero(TOKEN_SIZE*max(1,len(precisions)))
    for i,p in enumerate(precisions):
        w.memory.put_bytes(tb+TOKEN_SIZE*i,bytes([0xc3])*TOKEN_SIZE); w.memory.write(tb+TOKEN_SIZE*i+0x49,1,p)
    declare(TOKENS+0x20,struct.pack("<2Q",tb,len(precisions)))
    declare(SINK,struct.pack("<Q",NICHE if sink is None else sink))
    declare(SINK_BYTE,bytes([0x01]))
    declare(SINK_COPY,bytes(range(0x40,0x58)))
    return buf


def get_rows(w,buf,rows):
    out=[]
    for i,rw in enumerate(rows):
        a=buf+ROW*i
        q=struct.unpack("<8Q",w.memory.bytes_at(a,0x40))
        require(q[2]==rw[2] and q[4]==rw[4] and q[6]==rw[6] and q[7]==rw[7],"read-only words kept")
        require(w.memory.bytes_at(a+0x4a,6)==bytes([0x5a])*6,"tail kept")
        out.append((q[0],q[1],q[2],q[3],q[4],q[5],q[6],q[7],w.memory.bytes_at(a+0x40,5),w.memory.bytes_at(a+0x45,5)))
    return out


def run(image,spec,patches=None):
    w=Tok(image,patches); w.build([r.USERS["A"]]); S=w.S
    today=nd.TODAY0
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(nd.SECONDS<<32))
    w.memory.write(S+0x6c,4,today)
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(nd.SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    w.slot_base=S+ga.SLOTS[0]; ga.put_slots(w,w.slot_base,[None]*3)
    rows=spec["rows"]; w.nrows=len(rows)
    buf=put_rows(w,rows,spec["precisions"],spec["sink"],spec["option"])
    w.slot_base=buf
    t0=w.zero(16); w.words(t0,today|(nd.SECONDS<<32),0)
    d,sec,ns=spec["time"]
    t1=w.zero(16); w.memory.write(t1,4,d); w.memory.write(t1+4,4,sec); w.memory.write(t1+8,4,ns)
    w.arg_words=struct.pack("<3I",d,sec,ns)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,t1,t0)
    try: w.call(BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    outcome="done" if w.stopped==FANOUT else PANICS[w.stopped]
    require(not w.timed,"no step-timer phase ran")
    require(w.work==sum(c.endswith(":1") for c in w.log),"work iff the flag is set")
    if outcome=="done":
        require(w.nows==len(w.rec),"one clock read per recorded row")
    after=get_rows(w,buf,rows) if buf else []
    return outcome,w.log,w.rec,after,w


def fmt_row(rw):
    return ".".join(["%x"%q for q in rw[:8]]+[rw[8].hex(),rw[9].hex()])


def line(case,res):
    name,spec=case
    outcome,log,rec,after,_=res
    t=spec["time"]
    return "\t".join([name,"%x"%t[0],str(t[1]),str(t[2]),"some" if spec["option"] else "-",
                      ",".join(map(fmt_row,spec["rows"])) or "-",
                      ".".join("%d"%p for p in spec["precisions"]) or "-",
                      "-" if spec["sink"] is None else "%x"%spec["sink"],
                      outcome,",".join(log) or "-",",".join(rec) or "-",",".join(map(fmt_row,after)) or "-"])


def cases(image):
    T=nd.TODAY0
    ms=ga.unix_ms(T,25,0); q=ms//1000
    P=bytes.fromhex("0102030405"); V=bytes.fromhex("0a0b0c0d0e")
    R=lambda tag=1,amount=12345,period=1000,last=0,mult=3,value=0x55,index=0,fallback=0x99,pending=P,previous=V: \
        (tag,amount,period,last,mult,value,index,fallback,pending,previous)
    D=lambda *rows,precisions=(6,),sink=0,option=True,time=(T,25,0): \
        dict(time=time,rows=list(rows),precisions=list(precisions),sink=sink,option=option)
    out=[]
    out.append(("none",D(R(),option=False)))
    out.append(("empty",D()))
    out.append(("one",D(R())))
    out.append(("one-skip",D(R(last=q))))
    out.append(("one-absent-amount",D(R(tag=0,amount=0x777))))
    out.append(("one-no-sink",D(R(),sink=None)))
    out.append(("sink-rows",D(R(),R(tag=0),sink=5)))
    # the guard (32-bit divide on 1970-01-02)
    small=ga.unix_ms(ga.DAY2,25,0)
    out.append(("guard32",D(R(last=small//1000-1),R(last=small//1000),time=(ga.DAY2,25,0))))
    out.append(("pre1970",D(R(period=1,last=0),time=(nd.add_days(image,ga.DAY2,-2),0,0))))
    # several rows: the first hit goes through 0x42306f0, the rest through the inlined loop
    out.append(("three",D(R(amount=1),R(amount=2,index=1),R(amount=3,index=2),precisions=(0,2,18))))
    out.append(("skip-first",D(R(last=q),R(amount=2),R(tag=0,last=q+1),R(amount=4,index=1),precisions=(6,8))))
    out.append(("skip-all",D(R(last=q),R(last=M64),R(tag=0,last=q))))
    out.append(("five",D(*[R(amount=10**i,index=i%3,pending=bytes([i]*5),previous=bytes([0x10+i]*5)) for i in range(5)],
                         precisions=(0,1,25))))
    # restart arithmetic inside the rows
    out.append(("overflow",D(R(amount=1<<63,mult=2),R(amount=M64,mult=1),precisions=(0,))))
    out.append(("pending-zero",D(R(pending=bytes(5)),R(pending=bytes([0xff]*5),previous=bytes(5)))))
    # precisions: the table at 0x7cab68 (10^p), including large exponents
    for p in (0,1,22,23,25,255):
        out.append(("precision-%d"%p,D(R(amount=M64),R(amount=10**18,index=0),precisions=(p,))))
    out.append(("amount-2^53+1",D(R(amount=(1<<53)+1),precisions=(0,))))
    # the precision lookup comes before the guard: an out-of-range index stops even a skipped row
    out.append(("index-oob",D(R(index=1),precisions=(6,))))
    out.append(("index-oob-skipped",D(R(index=3,last=M64),precisions=(6,))))
    out.append(("index-oob-absent",D(R(tag=0,index=9),precisions=())))
    out.append(("index-oob-later",D(R(),R(index=2),precisions=(6,7))))
    return out


# The other two hosts collect the same rows on the original layout (list at
# +0x38e0) and free the items without recording anything. Each is run from
# the start of its gas-auction segment (fixed slots absent) to the label
# after the item buffer is freed.
COPIES={
    "0x54b66b0":dict(start=0x54b8b72,end=0x54b8e7a,ctx=0x2e8,option=0x54b8dd3),
    "0x2bdf8f0":dict(start=0x2be1dbc,end=0x2be20ba,ctx=0x2f8,option=0x2be2013),
}
ORIG_ROWS=0x38e0


class Twin(Tok):
    def __init__(s,image,copy,patches=None):
        super().__init__(image,patches)
        s.copy=copy
    def step(s,row):
        if row.va==s.copy["end"]: s.stopped="done"; raise nd.Stop
        return super().step(row)
    def recorder(s,c): raise x.Halt("the copy records a row")


def run_twin(image,spec,name,patches=None):
    copy=COPIES[name]
    w=Twin(image,copy,patches); w.build([r.USERS["A"]])
    st=w.zero(0x5000); w.S=st
    ga.put_slots(w,st+ga.ORIG_SLOTS,[None]*3)
    rows=spec["rows"]; w.nrows=len(rows)
    put=lambda off,data: w.memory.put_bytes(st+off,data)
    buf=put_rows(w,rows,spec["precisions"],spec["sink"],spec["option"],S=st,rows_at=ORIG_ROWS,declare=put)
    w.slot_base=buf
    d,sec,ns=spec["time"]
    t1=w.zero(16); w.memory.write(t1,4,d); w.memory.write(t1+4,4,sec); w.memory.write(t1+8,4,ns)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,st,t1,t1)
    frame=[0]*0x100; frame[(0x18-8)//8]=st; frame[(copy["ctx"]-8)//8]=ctx
    try: w.run(copy["start"],{},stack=frame)
    except nd.Stop: pass
    else: raise AssertionError("segment returned")
    outcome="done" if w.stopped=="done" else PANICS[w.stopped]
    require(w.work==sum(c.endswith(":1") for c in w.log),"work iff the flag is set")
    after=get_rows(w,buf,rows) if buf else []
    return outcome,w.log,w.rec,after,w


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    w=Tok(image)
    require(w.q(NOW_SLOT)==UTC_NOW,"slot 0x64e0990 -> 0x1629690")
    for va,loc in ((0x423090e,0x64768d8),(0x3d732c6,0x64768d8)):
        o=image.offset(va); disp=int.from_bytes(image.blob[o+3:o+7],"little",signed=True)
        require(image.blob[o:o+3]==b"\x48\x8d\x3d" and va+7+disp==loc,"lea rdi, Location at %#x"%va)
    f,n,ln,col=w.q(0x64768d8),w.q(0x64768e0),w.memory.read(0x64768e8,4),w.memory.read(0x64768ec,4)
    spot_meta="%s:%d:%d"%(w.memory.bytes_at(f,n).decode(),ln,col)
    tbl=[struct.unpack("<d",image.blob[image.offset(0x7cab68)+8*i:image.offset(0x7cab68)+8*i+8])[0] for i in range(256)]
    acc=1.0; diffs=[]
    for i,t in enumerate(tbl):
        if t!=acc: diffs.append(i)
        acc*=10.0
    require(not diffs,"the precision table is repeated multiplication by ten: %r"%diffs[:5])
    all_cases=cases(image)
    lines=[]; hit=set(); counts={}
    for case in all_cases:
        res=run(image,case[1])
        lines.append(line(case,res)); hit|=res[4].real.hit
        counts[res[0]]=counts.get(res[0],0)+1
    for f in (COLLECT,RESTART,ga.WRAPPER):
        require(f in hit,"%#x executed"%f)
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    named=dict(all_cases); index={c[0]:i for i,c in enumerate(all_cases)}
    def changed(case,patches):
        try: res=run(image,named[case],patches=patches)
        except Exception as e: return "stops "+type(e).__name__
        return "same" if line((case,named[case]),res)==lines[index[case]] else "differs"
    controls=[("je 0x54ac4a3 inverted (option None), one",changed("one",v.inverted(image,OPTION_JE))),
              ("je 0x54ac5de inverted (sink None), one",changed("one",v.inverted(image,SINK_JE))),
              ("jne 0x4230711 inverted (first row tag 1), one-absent-amount",changed("one-absent-amount",v.inverted(image,SOME_JNE_FIRST))),
              ("jne 0x3d72fd7 inverted (loop row tag 1), skip-first",changed("skip-first",v.inverted(image,SOME_JNE_LOOP))),
              ("je 0x423089d inverted (first flag), one",changed("one",v.inverted(image,FLAG_JE_FIRST))),
              ("jne 0x3d73169 inverted (loop flag), three",changed("three",v.inverted(image,FLAG_JNE_LOOP))),
              ("unchanged, five",changed("five",{}))]
    require([c[1] for c in controls][-1]=="same" and all(c[1]!="same" for c in controls[:-1]),"controls %r"%controls)
    twin_counts={}
    for name,copy in COPIES.items():
        n=0
        for i,case in enumerate(all_cases):
            res=run_twin(image,case[1],name)
            want=lines[i].split("\t"); want[10]="-"
            require(line(case,res).split("\t")==want,"%s differs on %s: %s"%(name,case[0],line(case,res)))
            n+=1
        twin_counts[name]=n
        def twin_changed(case,patches,name=name):
            try: res=run_twin(image,named[case],name,patches=patches)
            except Exception as e: return "stops "+type(e).__name__
            want=lines[index[case]].split("\t"); want[10]="-"
            return "same" if line((case,named[case]),res).split("\t")==want else "differs"
        tc=[("%s: je %#x inverted (option None), three"%(name,copy["option"]),twin_changed("three",v.inverted(image,copy["option"]))),
            ("%s: unchanged, five"%name,twin_changed("five",{}))]
        require([c[1] for c in tc]==["differs","same"],"twin controls %r"%tc)
        controls+=tc
    print("bounds panic Location %s (both 0x4230915 and 0x3d732cd)"%spot_meta)
    print("cases %d outcomes %s"%(len(lines)," ".join("%s=%d"%kv for kv in sorted(counts.items()))))
    print("wrapper calls %d, flag set %d, rows recorded %d"%(sum(l.split("\t")[9].count(":") for l in lines),
          sum(l.split("\t")[9].count(":1") for l in lines),sum(0 if l.split("\t")[10]=="-" else l.split("\t")[10].count(",")+1 for l in lines)))
    for name,n in twin_counts.items():
        print("copy %s segment %#x..%#x: %d of %d lines equal, no row recorded"%(name,COPIES[name]["start"],COPIES[name]["end"],n,len(lines)))
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
