"""RE-008 #3919 begin_block new-day step. Calls node #115's begin_block
0x54a9c70 from its entry in tools/x86_115.py with every timed phase skipped
and stops at the first parallel fan-out call 0x54aeeef (0x5b95470), or at
the chrono overflow panic block 0x54b5b2e.

Between them the target runs its new-day step (0x54acb72..0x54acdf4):

  if date(+0x6c) < date(+0x60) (signed dwords, jge 0x54acd51 skips):
      cutoff = date(+0x60) - 20 days          0x64e0aa0 -> 0x16290d0, panic
                                              `NaiveDate - TimeDelta` overflowed
      for each perp dex (+0x1338, 0x510 B): 0x44732a0(dex, cutoff)
      0x3bfa110(exchange + 0x80, cutoff)
      if still date(+0x6c) < date(+0x60) (jge 0x54acbb4 skips), for each perp
      dex: rows +0x150/+0x158 (0x60 B): +8 = +0, +0x28 = +0x20,
      +0x48 = +0x40

0x44732a0 and 0x3bfa110 run for real: both rebuild a dated window
(dex +0x2f8, spot clearinghouse +0x4d0, small form VecDeque<(i32, [u64; 2])>
{cap, ptr, head, len}) through 0x3ceb880. Only their rayon visits of the user
states (bridge 0x3ec18c0 and callback 0x3ddbb40) and the worker-thread lookup
0x5bbd780 are recorded instead of run.

Each line: today, last day, the dex window (head, capacity, entries), the
spot window, the number of dex rows, then the outcome, the cutoff, the calls
in order, both windows after (head, capacity, entries) and the rows after.

  python3 -B research/work-items/RE-008-node115-begin-block-new-day/verify.py [--save|--check]
"""
import hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-008-node115-begin-block-funding-guards"))
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import importlib.util
import guards as g
from guards import r,x
_spec=importlib.util.spec_from_file_location("whole_call_verify",HERE.parent/"RE-006-node115-whole-match-call"/"verify.py")
v=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(v)
from replay import require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_new_day_115.tsv"

BEGIN=0x54a9c70
FANOUT=0x54aeeef        # call 0x5b95470, the first rayon bridge in begin_block
PANIC=0x54b5b2e         # chrono overflow panic after the cutoff call
NEW_DAY_JUMP=0x54acd51  # jge: skip unless +0x6c < +0x60 (no phase tracker)
ROWS_JUMP=0x54acbb4     # jge: the same test again before the row rotation
CUTOFF_DAYS=0x54acd57   # mov esi, -20
ADD_DAYS=0x16290d0      # through slot 0x64e0aa0: (packed date, days) -> packed date or 0
DEX_PRUNE,SPOT_PRUNE=0x44732a0,0x3bfa110
WINDOW_REBUILD=0x3ceb880
DEX_BRIDGE,SPOT_BRIDGE,WORKER=0x3ec18c0,0x3ddbb40,0x5bbd780
TRACKER=0x5b298d0       # phase tracker; never reached, +0x12d8 is None
STAT,OBSERVER=0x51eaff0,0x1547530   # step-timer registry entry and observer
# (period, last bucket) of every timed phase before the fan-out, copy layout
BUCKETS=(0x4cc8,0x4cd8,0x4ce8,0x4cf8)
AUCTIONS=(0x4570,0x45b0,0x45f0)     # gas auction slots, tag 2 = absent
DEX_WINDOW,SPOT_WINDOW=0x2f8,0x80+0x4d0
ROWS=0x148              # dex Vec {cap, ptr, len} of 0x60-byte rows
NEVER=1<<62
TODAY0=0xfd0016         # 2024-01-01, the world's date
SECONDS=25


class Stop(Exception):
    pass


class Day(g.Begin):
    def __init__(s,image,patches=None):
        r.World.__init__(s,image,patches)
        s.stops={}
        s.slots[g.CLOCK_SLOT]=s.clock_gettime
        s.events=[]; s.timed=[]; s.declared=set(); s.fake=None; s.stopped=None
        for a,f in ((STAT,s.stat),(OBSERVER,lambda c: None),(WORKER,s.worker),
                    (DEX_BRIDGE,s.bridge("dex_users")),(SPOT_BRIDGE,s.bridge("spot_users")),(TRACKER,s.tracker)):
            s.calls[a]=s.slots[a]=f
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def stat(s,c):
        e=c.regs[x.RDI]; s.timed.append(c.memory.bytes_at(s.q(e+8),s.q(e+16)).decode()); c.regs[x.RAX]=s.zero(0x300)
    def worker(s,c):
        # rayon WorkerThread::current: a registry with one thread
        if s.fake is None:
            reg=s.zero(0x210); s.words(reg+0x208,1)
            cell=s.zero(0x120); s.words(cell+0x110,reg)
            s.fake=s.zero(8); s.words(s.fake,cell)
        c.regs[x.RAX]=s.fake
    def bridge(s,name):
        def f(c): s.events.append(name)
        return f
    def tracker(s,c): raise x.Halt("phase tracker reached")
    def declare(s,off,data):
        a=s.S+off; s.declared.update(range(a,a+len(data)))
        type(s.memory).put_bytes(s.memory,a,data)
    def build(s,*a,**k):
        super().build(*a,**k)
        lo,hi=s.gap; m=s.memory; T=type(m)
        def ok(a,n): return a>=hi or a+n<=lo or all(i in s.declared for i in range(a,a+n))
        def rd(a,n):
            if not ok(a,n): raise x.Halt("read of skipped exchange bytes +%#x"%(a-s.S))
            return T.read(m,a,n)
        def ba(a,n):
            if not ok(a,n): raise x.Halt("read of skipped exchange bytes +%#x"%(a-s.S))
            return T.bytes_at(m,a,n)
        m.read=rd; m.bytes_at=ba
    def step(s,row):
        if row.va==DEX_PRUNE:
            s.events.append("dex%d %#x"%((s.regs[x.RDI]-s.q(s.S+0x1338))//0x510,s.regs[x.RSI]&0xffffffff))
        elif row.va==SPOT_PRUNE:
            require(s.regs[x.RDI]==s.S+0x80,"spot clearinghouse at +0x80")
            s.events.append("spot %#x"%(s.regs[x.RSI]&0xffffffff))
        elif row.va in (FANOUT,PANIC):
            s.stopped=row.va; raise Stop
        return super(g.Begin,s).step(row)


CALENDAR={}
def add_days(image,date,days):
    if image not in CALENDAR:
        w=Day(image); w.build([r.USERS["A"]]); CALENDAR[image]=w
    return CALENDAR[image].call(ADD_DAYS,(date,days&0xffffffff))&0xffffffff


def put_window(w,at,head,cap,entries):
    buf=w.zero(24*cap) if cap else 4
    for i,(k,val) in enumerate(entries):
        j=(head+i)%cap
        w.memory.write(buf+24*j,4,k); w.words(buf+24*j+8,val,val^0xffff)
    w.words(at,cap,buf,head,len(entries))
    if cap: w.live[buf]=24*cap


def get_window(w,at):
    cap,ptr,head,n=(w.q(at+8*i) for i in range(4))
    require(cap!=1<<63,"small form")
    out=[]
    for i in range(n):
        j=(head+i)%cap
        k,a,b=w.memory.read(ptr+24*j,4),w.q(ptr+24*j+8),w.q(ptr+24*j+16)
        require(b==a^0xffff,"value words travel together")
        out.append((k,a))
    return head,cap,out


def row_words(i):
    return [0x1000*(i+1)+j for j in range(12)]


def run(image,today,last,dex,spot,rows,patches=None):
    w=Day(image,patches); w.build([r.USERS["A"]]); S=w.S
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(SECONDS<<32))
    w.memory.write(S+0x6c,4,last)
    for f in BUCKETS: w.words(S+f,NEVER,0)
    for a in AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    require(w.q(S+0x1340)==1,"one perp dex"); ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    put_window(w,ch+DEX_WINDOW,*dex); put_window(w,S+SPOT_WINDOW,*spot)
    buf=w.zero(0x60*rows) if rows else 16
    for i in range(rows): w.words(buf+0x60*i,*row_words(i))
    w.words(ch+ROWS,rows,buf,rows)
    times=[]
    for _ in range(2):
        t=w.zero(16); w.words(t,today|(SECONDS<<32),0); times.append(t)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,*times)
    try: w.call(BEGIN,(ctx,))
    except Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    require(not w.timed,"no timed phase ran")
    outcome={FANOUT:"done",PANIC:"panic"}[w.stopped]
    rows_out=[[w.q(buf+0x60*i+8*j) for j in range(12)] for i in range(rows)]
    return outcome,w.events,get_window(w,ch+DEX_WINDOW),get_window(w,S+SPOT_WINDOW),rows_out,w


def fmt_window(head,cap,entries):
    return "%d %d %s"%(head,cap,",".join("%x=%x"%e for e in entries) or "-")


def cases(image):
    """(name, today, last, dex window, spot window, rows); keys relative to the cutoff."""
    day=lambda d: add_days(image,TODAY0,d)
    D=lambda base,n: add_days(image,base,n)
    out=[]
    # today as day offsets from 2024-01-01: year boundary, leap day, 20-day edges, next year
    for off in (0,19,20,21,59,60,80,365,366+59,-1):
        today=day(off); cut=D(today,-20)
        keys=[D(cut,k) for k in (-3,-1,0,1,2)]
        for name,last in (("prev",D(today,-1)),("far",D(today,-400)),("zero",0),("same",today),("ahead",D(today,1))):
            out.append((f"{off}-{name}",today,last,(0,5,[(k,i+1) for i,k in enumerate(keys)]),
                        (2,7,[(k,0x10+i) for i,k in enumerate(keys[1:])]),3))
    today=day(0); cut=D(today,-20); k=lambda n: D(cut,n)
    windows={
        "empty":(0,0,[]),
        "allbelow":(0,2,[(k(-2),1),(k(-1),2)]),
        "allabove":(1,3,[(k(0),1),(k(5),2),(k(9),3)]),
        "dup":(0,4,[(k(-1),1),(k(0),2),(k(0),3),(k(1),4)]),
        "wrap":(3,5,[(k(-2),1),(k(-1),2),(k(0),3),(k(1),4)]),
        "unsorted":(0,5,[(k(1),1),(k(-2),2),(k(2),3),(k(-1),4),(k(3),5)]),
        "unsorted7":(2,9,[(k(-1),1),(k(1),2),(k(-2),3),(k(-3),4),(k(-1),5),(k(4),6),(k(-4),7)]),
        "unsortedwrap":(5,6,[(k(-1),1),(k(-2),2),(k(1),3),(k(-3),4),(k(2),5)]),
        "wrapback":(4,6,[(k(-2),1),(k(-1),2),(k(3),3),(k(1),4),(k(-5),5)]),
        "negyear":(0,3,[(0xfffe0015,1),(k(-1),2),(k(0),3)]),
    }
    for name,win in windows.items():
        out.append((name,today,D(today,-1),win,win,0))
        out.append((name+"-same",today,today,win,win,0))
    for n in (0,1,2,3,4,5,8,9):
        out.append((f"rows{n}",today,D(today,-1),(0,0,[]),(0,0,[]),n))
        out.append((f"rows{n}-same",today,today,(0,0,[]),(0,0,[]),n))
    # the smallest date: 20 days back overflows
    first=min_date(image)
    out.append(("min+5",D(first,5),first,(0,0,[]),(0,0,[]),1))
    out.append(("min+20",D(first,20),first,(0,1,[(first,1)]),(0,0,[]),1))
    out.append(("min+19",D(first,19),D(first,18),(0,0,[]),(0,0,[]),1))
    return out


def min_date(image):
    """The earliest date 0x16290d0 represents: the last nonzero step back from 2024-01-01."""
    lo,hi=0,1<<27
    while hi-lo>1:
        mid=(lo+hi)//2
        if add_days(image,TODAY0,-mid): lo=mid
        else: hi=mid
    return add_days(image,TODAY0,-lo)


def line(case,result):
    name,today,last,dex,spot,rows=case
    outcome,calls,dex_out,spot_out,rows_out,_=result
    cut=calls[0].split()[1] if calls and calls[0].startswith("dex") else "-"
    return "\t".join([name,"%x"%today,"%x"%last,fmt_window(*dex),fmt_window(*spot),str(rows),
                      outcome,cut,",".join(c.replace(" ",":") for c in calls) or "-",
                      fmt_window(*dex_out),fmt_window(*spot_out),
                      ",".join(".".join("%x"%v for v in row) for row in rows_out) or "-"])


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    o=image.offset(0x465a95); require(image.blob[o:o+0x22]==b"`NaiveDate - TimeDelta` overflowed","panic text")
    require(image.blob[image.offset(CUTOFF_DAYS):image.offset(CUTOFF_DAYS)+5]==b"\xbe\xec\xff\xff\xff","mov esi, -20")
    for at in (NEW_DAY_JUMP,ROWS_JUMP):
        require(image.blob[image.offset(at):image.offset(at)+2]==b"\x0f\x8d","jge at %#x"%at)
    all_cases=cases(image)
    lines=[]; hit=set(); counts={"done":0,"panic":0,"new":0}
    for case in all_cases:
        res=run(image,*case[1:])
        lines.append(line(case,res)); hit|=res[5].real.hit
        counts[res[0]]+=1; counts["new"]+=bool(res[1])
    for f in (DEX_PRUNE,SPOT_PRUNE,WINDOW_REBUILD,ADD_DAYS):
        require(f in hit,"%#x executed"%f)
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    # Controls: each patch must change the committed answers of a known case.
    named={c[0]:c for c in all_cases}
    def changed(case,patches):
        try: res=run(image,*named[case][1:],patches=patches)
        except Exception as e: return "stops "+type(e).__name__
        return "same" if line(named[case],res)==lines[all_cases.index(named[case])] else "differs"
    controls=[("jge 0x54acd51 inverted, case 0-prev",changed("0-prev",v.inverted(image,NEW_DAY_JUMP))),
              ("jge 0x54acd51 inverted, case 0-same",changed("0-same",v.inverted(image,NEW_DAY_JUMP))),
              ("jge 0x54acbb4 inverted, case rows3-same",changed("rows3-same",v.inverted(image,ROWS_JUMP))),
              ("-21 days at 0x54acd57, case 0-prev",changed("0-prev",{CUTOFF_DAYS+1:0xeb})),
              ("-20 days unchanged control, case 0-prev",changed("0-prev",{CUTOFF_DAYS+1:0xec}))]
    require([c[1] for c in controls]==["differs","differs","differs","differs","same"],"controls %r"%controls)
    print(f"cases {len(lines)} new-day {counts['new']} panics {counts['panic']} fan-outs {counts['done']}")
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
