"""RE-008 #3919 begin_block scheduled-cancel expiry scan.

node #115's begin_block copy 0x54a9c70 scans the scheduled-cancel map at
exchange +0x4b18 (`user_to_scheduled_cancel`, +0x3fa8 moved by +0xb70) before
the new-day reset 0x4de2e00 at 0x54acb43. The scan is inlined at
0x54ac7f8..0x54acb25:

  now = dwords +0x60 (packed date), +0x64 (seconds), +0x68 (nanoseconds)
  for (key, value) in map (iterator next 0x4e19550, small or B-tree form):
      skip if value date == 0; due if date < now date (signed, jle 0x54ac950)
      or same date and (seconds, nanoseconds) <= now (unsigned seta pair)
      due: push the 20-byte key to a Vec, count += 1 saturating at u64::MAX
           (cmove 0x54aca1c), date dword = 0 (0x54aca24)
  for each key: 0x54dd4f0(exchange, &key, 2, _, 0xf, 0)   call 0x54acaa1
  if any were due and the build-mode LazyLock Once (0x64f01d8) is not
  complete: Once::call 0x5c87d50 through slot 0x64df9f0 (0x54b54b8), value
  discarded

This script runs begin_block from its entry to the fan-out 0x54aeeef in the
reset packet's world with the map filled, records each handoff call instead
of running it, and reads the map back. The Once is forced for real (its
initializer 0x1568de0 completes in this world, as on the new-day path); the
script records which of the two force sites ran: 0x54b54b8 after the scan,
0x54b5558 on the new-day path (0x54acd6c).

The same scan is inlined in the other begin_block copy 0x54b66b0 (original
layout, map at +0x3fa8, per-key call 0x54dcfe0). run_twin runs it as a
segment from 0x54b8f70 on a bare state block and requires the same keys,
Once force and map as 0x54a9c70 for every case.

Each line: name, today, stored day, now (seconds.nanoseconds), the map in,
then the handed-off keys in call order, the Once force sites reached, whether
the reset ran, and the map after. Rows are key=count.date.seconds.nanos.

  python3 -B research/work-items/RE-008-node115-begin-block-schedule-cancel-expiry/verify.py [--save|--check]
"""
import hashlib,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("reset_verify",HERE.parent/"RE-008-node115-begin-block-schedule-cancel-reset"/"verify.py")
rs=importlib.util.module_from_spec(_s); _s.loader.exec_module(rs)
nd=rs.nd
r,x,require,v=nd.r,nd.x,nd.require,nd.v

VECTORS=ROOT/"src/node115-schedule-cancel/tests/data/begin_block_expiry_115.tsv"
HANDOFF=0x54dd4f0       # per due key, call at 0x54acaa1
HANDOFF_CALL=0x54acaa1
ONCE_CALL=0x5c87d50     # std Once::call, slot 0x64df9f0 (R_X86_64_RELATIVE)
ONCE_SLOT=0x64df9f0
ONCE_STATE=0x64f01d8    # build-mode LazyLock: cell 0x64f01c0, Once state +0x18
SCAN_FORCE,NEW_DAY_FORCE=0x54b54b8,0x54b5558
SCAN_NEXT=0x4e19550
MAX=(1<<64)-1


class Expiry(rs.Reset):
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        s.handoffs=[]; s.forces=[]
        s.calls[HANDOFF]=s.handoff
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def handoff(s,c):
        s.handoffs.append((c.regs[x.RDI]-s.S,c.memory.bytes_at(c.regs[x.RSI],20),
                           c.regs[x.RDX],c.regs[x.R8]&0xffffffff,c.regs[x.R9]&0xffffffff))
    def step(s,row):
        if row.va in (SCAN_FORCE,NEW_DAY_FORCE):
            require(s.regs[x.RDI]==ONCE_STATE,"Once state 0x64f01d8")
            s.forces.append(row.va)
        return super().step(row)


def run(image,today,last,now,spec,patches=None):
    sec,ns=now
    w=Expiry(image,patches); w.build([r.USERS["A"]]); S=w.S
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(sec<<32)); w.memory.write(S+0x68,4,ns)
    w.memory.write(S+0x6c,4,last)
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    for a in nd.AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    w.declare(rs.MAP,bytes(32))
    ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(nd.SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    w.words(ch+nd.ROWS,0,16,0)
    nodes=set(); rs.put_map(w,S+rs.MAP,spec,nodes)
    times=[]
    for _ in range(2):
        t=w.zero(16); w.words(t,today|(sec<<32),ns); times.append(t)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,*times)
    try: w.call(nd.BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    require(w.stopped==nd.FANOUT,"reached the fan-out")
    require(w.resets in ([],[S+rs.MAP]),"reset called once on +0x4b18")
    reachable=set(); out=rs.get_map(w,S+rs.MAP,reachable); rs.check_nodes(w,nodes,reachable)
    for h in w.handoffs: require(h[0]==0 and h[2:]==(2,0xf,0),"handoff arguments %r"%(h,))
    require(w.memory.read(ONCE_STATE,4)==(0 if w.forces else 3),"Once complete after a force")
    return [h[1] for h in w.handoffs],w.forces,bool(w.resets),out,w


TWIN_SCAN=0x54b8f70     # the same scan in begin_block copy 0x54b66b0
# its two new-day tests: direct (0x54b92a6) and after the Once force 0x54b96b4
TWIN_STOP,TWIN_FORCED_STOP=0x54b92a6,0x54b96ba
TWIN_HANDOFF,TWIN_MAP=0x54dcfe0,0x3fa8      # original layout: map at +0x3fa8


class Twin(Expiry):
    """Runs only the scan segment of 0x54b66b0 on a bare state block."""
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        s.calls[TWIN_HANDOFF]=s.twin_handoff
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def twin_handoff(s,c):
        s.handoffs.append((c.regs[x.RDI],c.memory.bytes_at(c.regs[x.RSI],20),
                           c.regs[x.RDX],c.regs[x.R8]&0xffffffff,c.regs[x.R9]&0xffffffff))
    def step(s,row):
        if row.va in (TWIN_STOP,TWIN_FORCED_STOP):
            s.stopped=row.va; raise nd.Stop
        return super().step(row)


def run_twin(image,today,now,spec,patches=None):
    """Start at 0x54b8f70 with [rsp+0x18] = a zeroed state holding only the
    time triple at +0x60 and the map at +0x3fa8; stop at either new-day test."""
    sec,ns=now
    w=Twin(image,patches); w.build([r.USERS["A"]])
    st=w.zero(0x4000); w.words(st+0x60,today|(sec<<32)); w.memory.write(st+0x68,4,ns)
    nodes=set(); rs.put_map(w,st+TWIN_MAP,spec,nodes)
    frame=[0,0,st]+[0]*0x90
    try: w.run(TWIN_SCAN,{},stack=frame)
    except nd.Stop: pass
    else: raise AssertionError("twin scan did not reach a new-day test")
    reachable=set(); out=rs.get_map(w,st+TWIN_MAP,reachable); rs.check_nodes(w,nodes,reachable)
    for h in w.handoffs: require(h[0]==st and h[2:]==(2,0xf,0),"twin handoff arguments %r"%(h,))
    forced=w.memory.read(ONCE_STATE,4)==0
    require(forced==(w.stopped==TWIN_FORCED_STOP),"twin force path")
    return [h[1] for h in w.handoffs],forced,out


def in_order(spec):
    """Rows as the scan iterates them: deque order, or key order for a tree."""
    return list(spec[3]) if spec[0]=="r" else sorted(spec[1])


def signed(d): return d-(1<<32) if d>>31 else d


def due(val,today,now):
    c,d,s,n=val
    return d!=0 and (signed(d)<signed(today) or (d==today and (s,n)<=now))


def expect_same_day(spec,today,now):
    """Python statement of the scan for a same-day run: form unchanged."""
    rows=[(k,((c+1 if c<MAX else MAX),0,s,n) if due((c,d,s,n),today,now) else (c,d,s,n)) for k,(c,d,s,n) in in_order(spec)]
    form=("r %d %d"%(spec[1],spec[2])) if spec[0]=="r" else "t"
    return form,rows


def cases(image):
    D=lambda base,n: nd.add_days(image,base,n)
    key=rs.key
    out=[]
    def edge(today,now):
        s,n=now
        vals=[(3,0,s,n),(0,D(today,-1),s,n),(1,today,s-1,999999999),(2,today,s,n-1),
              (4,today,s,n),(5,today,s,n+1),(6,today,s+1,0),(7,D(today,1),0,0),
              (MAX,D(today,-400),0,0),(MAX-1,D(today,-760000),0,0),(9,today,0,0),
              (10,today,86399,999999999),(11,D(today,-1),86399,999999999)]
        return [(key(i),val) for i,val in enumerate(vals)]
    for label,off,now in (("jan",0,(3600,500000000)),("leap",59,(1,1)),("dec",365,(86398,999999998))):
        today=D(nd.TODAY0,off); rows=edge(today,now)
        for form,spec in (("small",("r",0,16,rows)),("wrap",("r",9,13,rows)),("tree",("t",rows))):
            out.append((f"{label}-{form}",today,D(today,-1),now,spec))
            out.append((f"{label}-{form}-same",today,today,now,spec))
    today=nd.TODAY0; now=(3600,500000000)
    yest,tom=D(today,-1),D(today,1)
    def mix(i):
        return (i%7, 0 if i%5==0 else (yest if i%3==0 else tom), i*977%86400, i*123457%1000000000)
    extra={
        "empty":("r",0,0,[]),
        "tempty":("t",[]),
        "future5":("r",1,6,[(key(i),(i,tom,i,i)) for i in range(5)]),
        "tmix40":("t",[(key(i),mix(i)) for i in range(40)]),
        "tdue60":("t",[(key(i),(i,yest,i,i)) for i in range(60)]),
        "sdue40":("r",30,64,[(key(i),(MAX-i%2,yest,i,i)) for i in range(40)]),
        "tkeep31":("t",[(key(i),(i,tom if i<31 else yest,0,0)) for i in range(40)]),
        "tkeep32":("t",[(key(i),(i,tom if i<32 else yest,0,0)) for i in range(40)]),
    }
    for name,spec in extra.items():
        out.append((name,today,yest,now,spec))
        out.append((name+"-same",today,today,now,spec))
    return out


def line(case,res):
    name,today,last,now,spec=case
    keys,forces,ran,out,_=res
    form_in=("r %d %d"%(spec[1],spec[2])) if spec[0]=="r" else "t"
    rows=spec[3] if spec[0]=="r" else sorted(spec[1])
    ins=form_in+" "+rs.fmt("",rows).strip()
    return "\t".join([name,"%x"%today,"%x"%last,"%x.%x"%now,ins,",".join(k.hex() for k in keys) or "-",
                      ",".join("%x"%f for f in forces) or "-","reset" if ran else "-",rs.fmt(*out)])


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    o=image.offset(HANDOFF_CALL)
    require(image.blob[o:o+5]==b"\xe8"+((HANDOFF-HANDOFF_CALL-5)&0xffffffff).to_bytes(4,"little"),"call 0x54dd4f0 at 0x54acaa1")
    o=image.offset(ONCE_STATE); require(image.blob[o:o+4]==(3).to_bytes(4,"little"),"Once state 3 (incomplete) in .data")
    require(image.relative().get(ONCE_SLOT)==ONCE_CALL,"slot 0x64df9f0 -> 0x5c87d50")
    all_cases=cases(image)
    lines=[]; hit=set(); counts={"handoffs":0,"forced":0,"resets":0,"same-day checked":0,"twin scans":0}
    for case in all_cases:
        name,today,last,now,spec=case
        res=run(image,today,last,now,spec)
        lines.append(line(case,res)); hit|=res[4].real.hit
        keys=res[0]
        want=[k for k,val in in_order(spec) if due(val,today,now)]
        require(keys==want,"handoff order is the scan order on %s"%name)
        want_forces=[SCAN_FORCE] if keys else [NEW_DAY_FORCE] if last<today else []
        require(res[1]==want_forces,"Once force sites on %s: %r"%(name,res[1]))
        if last==today:
            require(not res[2] and res[3]==expect_same_day(spec,today,now),"same-day scan on %s"%name)
            counts["same-day checked"]+=1
        tk,tforced,tout=run_twin(image,today,now,spec)
        require(tk==keys and tforced==bool(keys) and tout==expect_same_day(spec,today,now),"0x54b66b0 scan equals 0x54a9c70 on %s"%name)
        counts["twin scans"]+=1
        counts["handoffs"]+=len(keys); counts["forced"]+=len(res[1]); counts["resets"]+=res[2]
    for f in (SCAN_NEXT,rs.RESET,ONCE_CALL):
        require(f in hit,"%#x executed"%f)
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    named={c[0]:c for c in all_cases}
    def changed(case,patches):
        try: res=run(image,*named[case][1:],patches=patches)
        except Exception as e: return "stops "+str(e)
        return "same" if line(named[case],res)==lines[all_cases.index(named[case])] else "differs"
    nop=lambda at,n: {at+i:0x90 for i in range(n)}
    def twin_changed(case,patches):
        _,today,_,now,spec=named[case]
        want=lines[all_cases.index(named[case])].split("\t")
        try: keys,forced,out=run_twin(image,today,now,spec,patches)
        except Exception as e: return "stops "+str(e)
        return "same" if [",".join(k.hex() for k in keys) or "-",rs.fmt(*out)]==[want[5],want[8]] else "differs"
    controls=[("jle 0x54ac950 inverted (earlier date), case jan-small-same",changed("jan-small-same",v.inverted(image,0x54ac950))),
              ("je 0x54ac982 removed (date 0 skip), case jan-small-same",changed("jan-small-same",nop(0x54ac982,2))),
              ("seta -> setae at 0x54ac990 (nanoseconds), case jan-small-same",changed("jan-small-same",{0x54ac991:0x93})),
              ("cmove 0x54aca1c removed (saturation), case jan-tree-same",changed("jan-tree-same",nop(0x54aca1c,4))),
              ("selector 2 -> 1 at 0x54aca8b, case tmix40",changed("tmix40",{0x54aca8c:1})),
              ("selector 2 unchanged, case tmix40",changed("tmix40",{0x54aca8c:2})),
              ("0x54b66b0 segment: jle 0x54b90d0 inverted, case jan-small-same",twin_changed("jan-small-same",v.inverted(image,0x54b90d0))),
              ("0x54b66b0 segment: cmove 0x54b919c removed, case jan-tree-same",twin_changed("jan-tree-same",nop(0x54b919c,4))),
              ("0x54b66b0 segment unchanged, case jan-small-same",twin_changed("jan-small-same",None))]
    got=[c[1] for c in controls]
    require(got[:4]==["differs"]*4 and got[4].startswith("stops handoff arguments") and got[5:]==["same","differs","differs","same"],"controls %r"%controls)
    print(f"cases {len(lines)} "+" ".join(f"{k} {n}" for k,n in counts.items()))
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
