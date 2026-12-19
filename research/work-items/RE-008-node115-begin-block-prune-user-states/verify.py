"""RE-008 #3919 begin_block step prune_book_empty_user_states.

Calls node #115's begin_block copy 0x54a9c70 from its entry in
tools/x86_115.py (the world of RE-008-node115-begin-block-new-day, same day,
every other timed phase skipped) and stops at the first rayon fan-out
0x54aeeef. Between them the target runs its step 0x54abc85..0x54ac215:

  q = exchange ms / +0x4cf8; enter only when q > +0x4d00, then store q
  0x5b3d500: every perp book row (+0x4638/+0x4640, 0x200 B; books at row
             +0x8/+0x10, 0x120 B) -> per book 0x5942dc0(scratch, book)
  0x5b34420: every spot book (+0x4650/+0x4658, 0x120 B)
             -> per book 0x5943f40(scratch, book)
  step timer `prune_book_empty_user_states` (0x929e38, 0x1c bytes)

The same step inlined in begin_block copy 0x54b66b0 (0x54b8627..0x54b8b72;
drivers 0x5b35340 / 0x5b34420, same visits) and in the driver 0x2bdf8f0
(0x2be1831..0x2be1dbc; drivers 0x29f89a0 / 0x29fb4b0, the closures
0x2425d20 / 0x2425870 of RE-006-user-states-prune-115) is run as a segment
on the original layout and must give the same line on every case.

Nothing is stubbed in between except the allocator, memcmp/memcpy, the step
timer and rayon's WorkerThread::current 0x5bbd780, which reports a registry
with zero threads, so both drivers and every nested parallel collect take
their sequential arms. The rayon join entries are halted if reached.

A book is the 0x120-byte layout of RE-006-user-states-prune-115: slab
pointer/length +0x88/+0x90 (0x110-byte slots, state dword +0, user +0xf8),
user_states at +0xe8, either a B-tree (+0xe8 = i64::MIN, root, height,
length; node values 11 x 0x58 at +8, keys 11 x 20 at +0x3d0, parent index
+0x4ac, length +0x4ae, edges +0x4b0) or a sorted ring (cap, ptr, head, len;
0x70-byte entries, key at +0, value at +0x18). A value is r Vec<u64>
(cap, ptr, len) at +0, b at +0x20 (ring of 0xe0-byte rows or B-tree), u
B-tree root/height/length at +0x40.

Each line: name, guard (period last), perp book rows, spot books, then the
outcome, the bucket after, whether the timer ran, and per book the form and
the users left (`.`-joined key tags).

  python3 -B research/work-items/RE-008-node115-begin-block-prune-user-states/verify.py [--save|--check]
"""
import hashlib,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("new_day_verify",HERE.parent/"RE-008-node115-begin-block-new-day"/"verify.py")
nd=importlib.util.module_from_spec(_s); _s.loader.exec_module(nd)
r,x,v,require=nd.r,nd.x,nd.v,nd.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_prune_user_states_115.tsv"
BUCKET=0x4cf8
NAME=0x929e38                    # "prune_book_empty_user_states", 0x1c bytes
ROWS,SPOT=0x4630,0x4648          # Vec {cap, ptr, len}
PERP_DRIVER,SPOT_DRIVER=0x5b3d500,0x5b34420
PERP_VISIT,SPOT_VISIT=0x5942dc0,0x5943f40
JOINS=(0x59eeab0,0x59ef100,0x59eef80)   # split arms of the two drivers
# per-book code of the three hosts: the visits here, the RE-006 closures
KNOWN_VISITS=(0x5942dc0,0x5943f40,0x2425d20,0x2425870)
GUARD_JBE=0x54abd88              # cmp rax, rcx; jbe: bucket not stored
VACANT=(0x5942fa3,0x5944123)     # cmp dword [rax], 2 in the perp / spot visit
TREE_MIN=(0x4de14e8,0x4de35e8)   # cmp rax, 0x20; setb: tree arm of the two filters
ENTER_JBE=0x54abdcd              # jbe 0x54ac215: step skipped
BOOK,SLOT,ENTRY=0x120,0x110,0x70
DEQUE=64                         # job slots of the fake worker's deque
VALUE=0x58
LEAF,INTERNAL=0x4b0,0x510
NICHE=1<<63


class Prune(nd.Day):
    THREADS=0
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        for a in JOINS: s.calls[a]=s.slots[a]=s.join
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
        s.visits=[]
    def join(s,c): raise x.Halt("rayon join reached")
    def worker(s,c):
        s.setup_worker(); c.regs[x.RAX]=s.fake
    def setup_worker(s):
        """The current thread is a rayon worker: TLS slot fs:-0x488 (read by
        in_worker 0x5aac120 at 0x5aac15d) holds a WorkerThread whose registry
        (+0x110) reports THREADS threads and whose job deque (inner +0x118:
        front +0x100, back +0x108; buffer +0x120, capacity +0x128, LIFO) is empty."""
        if s.fake is not None: return
        reg=s.zero(0x210); s.words(reg+0x208,s.THREADS)
        inner=s.zero(0x200)
        buf=s.zero(16*DEQUE); s.live[buf]=16*DEQUE
        wt=s.zero(0x200); s.words(wt+0x100,0); s.words(wt+0x110,reg,inner,buf,DEQUE)
        s.memory.write(wt+0x130,1,1)     # crossbeam flavor byte (+0x18 of the deque): LIFO, cmp at 0x4e2ccb0
        s.fake=r.THREAD-0x488; s.words(s.fake,wt)
        s.deque=(inner,buf)
    def step(s,row):
        if row.va in (PERP_VISIT,SPOT_VISIT):
            s.visits.append(("p" if row.va==PERP_VISIT else "s",s.regs[x.RSI]))
        return super().step(row)


def user(tag):
    """A 20-byte user; tags sort like the users (big-endian prefix)."""
    return tag.to_bytes(2,"big")+bytes([0xa0+(tag&7)])*17+bytes([tag&0xff])


def put_value(w,at,ent,owned):
    """ent = (tag, r_len, r_cap, b_len, u_len)."""
    tag,rl,rc,bl,ul=ent
    w.memory.put_bytes(at,bytes(VALUE))
    if rc:
        buf=w.zero(8*rc); w.live[buf]=8*rc; owned.setdefault(tag,[]).append(buf)
        w.words(at,rc,buf,rl)
    else: w.words(at,0,8,0)
    w.words(at+0x18,0x5151)
    if bl:
        # a nonempty ring is never dropped here (only empty b and u are)
        w.words(at+0x20,0x10,0x7777,0,bl)
    else: w.words(at+0x20,0,8,0,0)
    if ul: w.words(at+0x40,0x10,0,ul)
    else: w.words(at+0x40,0,0x55,0)


def put_ring(w,at,head,cap,ents,owned):
    buf=w.zero(ENTRY*cap) if cap else 8
    if cap: w.live[buf]=ENTRY*cap; owned.setdefault("ring",[]).append(buf)
    for i,e in enumerate(ents):
        j=(head+i)%cap
        w.memory.put_bytes(buf+ENTRY*j,user(e[0])); put_value(w,buf+ENTRY*j+0x18,e,owned)
    w.words(at,cap,buf,head,len(ents))


def put_tree(w,at,ents,owned,nodes):
    def node(es,kids=()):
        size=INTERNAL if kids else LEAF
        p=w.zero(size); w.live[p]=size; nodes.add(p)
        for i,e in enumerate(es):
            w.memory.put_bytes(p+0x3d0+20*i,user(e[0])); put_value(w,p+8+VALUE*i,e,owned)
        w.memory.write(p+0x4ae,2,len(es))
        for i,c in enumerate(kids):
            w.words(p+0x4b0+8*i,c); w.words(c,p); w.memory.write(c+0x4ac,2,i)
        return p
    n=len(ents)
    if n==0: w.words(at,NICHE,0,0,0); return
    if n<=11: w.words(at,NICHE,node(ents),0,n); return
    m=max(2,-(-(n+1)//12)); rest=n-(m-1)
    require(rest//m>=5 and m<=12,"height 1 suffices")
    leaves=[]; seps=[]; p=0
    for i in range(m):
        size=rest//m+(i<rest%m)
        leaves.append(node(ents[p:p+size])); p+=size
        if i<m-1: seps.append(ents[p]); p+=1
    w.words(at,NICHE,node(seps,leaves),1,n)


def put_book(w,at,book,owned,nodes):
    """book = (form, entries, slab, slab_len); form 't' or ('r', head, cap)."""
    form,ents,slab,slab_len=book
    w.memory.put_bytes(at,bytes([0x2f])*BOOK)
    sb=w.zero(SLOT*max(1,len(slab)))
    for i,(state,tag) in enumerate(slab):
        w.memory.put_bytes(sb+SLOT*i,bytes([0x3c])*SLOT)
        w.memory.write(sb+SLOT*i,8,state); w.memory.put_bytes(sb+SLOT*i+0xf8,user(tag))
    w.words(at+0x80,len(slab),sb,slab_len)
    ents=sorted(ents)
    if form=="t": put_tree(w,at+0xe8,ents,owned,nodes)
    else: put_ring(w,at+0xe8,form[1],form[2],ents,owned)


def tag_of(b):
    require(b[2:19]==bytes([b[2]])*17,"a user of the case"); return int.from_bytes(b[:2],"big")


def get_book(w,at,reach):
    """Form letter and kept tags in order; reachable allocations go to reach."""
    m=at+0xe8
    out=[]
    if w.q(m)==NICHE:
        root,h,n=w.q(m+8),w.q(m+16),w.q(m+24)
        def walk(p,h):
            reach.add(p); cnt=w.memory.read(p+0x4ae,2)
            for i in range(cnt+1):
                if h: walk(w.q(p+0x4b0+8*i),h-1)
                if i<cnt: out.append((tag_of(w.memory.bytes_at(p+0x3d0+20*i,20)),p+8+VALUE*i))
        if root: walk(root,h)
        require(len(out)==n,"tree length")
        form="t"
    else:
        cap,ptr,head,n=(w.q(m+8*i) for i in range(4))
        if cap: reach.add(ptr)
        for i in range(n):
            j=(head+i)%cap
            out.append((tag_of(w.memory.bytes_at(ptr+ENTRY*j,20)),ptr+ENTRY*j+0x18))
        form="r"
    for _,val in out:
        if w.q(val): reach.add(w.q(val+8))
    return form+":"+(".".join("%x"%t for t,_ in out) or "-")


def run(image,spec,patches=None,threads=0,strict=True):
    w=Prune(image,patches); w.THREADS=threads; w.build([r.USERS["A"]]); S=w.S
    w.setup_worker()
    today=nd.TODAY0
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(nd.SECONDS<<32))
    w.memory.write(S+0x6c,4,today)          # same day: no new-day step
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    period,last=spec["guard"]; w.words(S+BUCKET,period,last)
    for a in nd.AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(nd.SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    books,state=place_books(w,S,ROWS,SPOT,spec)
    times=[]
    for _ in range(2):
        t=w.zero(16); w.words(t,today|(nd.SECONDS<<32),0); times.append(t)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,*times)
    try: w.call(nd.BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    require(w.stopped==nd.FANOUT,"reached the fan-out")
    require(set(w.timed)<={"prune_book_empty_user_states"},"no other timed phase")
    entered=w.timed.count("prune_book_empty_user_states")
    if strict:
        require(entered==(w.q(S+BUCKET+8)!=last),"timer iff the bucket moved")
        require(w.visits==(books if entered else []),"every book visited once, rows then spot")
    out=read_books(w,books,state)
    return "done",w.q(S+BUCKET+8),entered,out,w


def place_books(w,base,rows_at,spot_at,spec):
    """Perp book rows (Vec {cap, ptr, len} of 0x200-byte rows) at base+rows_at,
    spot books at base+spot_at; returns the books in visit order and the
    allocations to account for."""
    owned={}; nodes=set(); books=[]
    rows=spec["rows"]; rb=w.zero(0x200*max(1,len(rows)))
    for i,row in enumerate(rows):
        bb=w.zero(BOOK*max(1,len(row)))
        for k,book in enumerate(row):
            put_book(w,bb+BOOK*k,book,owned,nodes); books.append(("p",bb+BOOK*k))
        w.words(rb+0x200*i,len(row),bb,len(row))
    w.words(base+rows_at,len(rows),rb,len(rows))
    sp=spec["spot"]; sb=w.zero(BOOK*max(1,len(sp)))
    for k,book in enumerate(sp):
        put_book(w,sb+BOOK*k,book,owned,nodes); books.append(("s",sb+BOOK*k))
    w.words(base+spot_at,len(sp),sb,len(sp))
    before={a:w.memory.bytes_at(a,BOOK) for _,a in books}
    return books,(owned,nodes,before)


def read_books(w,books,state):
    owned,nodes,before=state
    reach=set(); out=[]
    for _,a in books:
        out.append(get_book(w,a,reach))
        after=w.memory.bytes_at(a,BOOK)
        require(after[:0xe8]==before[a][:0xe8] and after[0x108:]==before[a][0x108:],"only user_states changes")
    # every buffer of a kept user or kept structure is live; every other one was freed
    for tag,bufs in owned.items():
        for b in bufs:
            if tag=="ring": continue
            require((b in w.live)==(b in reach),"value buffer %#x of %r freed iff dropped"%(b,tag))
    for p in nodes: require((p in w.live)==(p in reach),"tree node %#x freed iff unreachable"%p)
    for p in owned.get("ring",()): require((p in w.live)==(p in reach),"ring buffer %#x freed iff replaced"%p)
    for p in reach: require(p in w.live,"reachable %#x is live"%p)
    return out


# The same step inlined in the other two hosts, original layout (fields from
# 0x7c0 up at -0xb70): bucket +0x4188/+0x4190, perp book rows +0x3ac0, spot
# books +0x3ad8. Each is run as a segment from the instruction after the oi-cap
# step (the label that step's guard skips to, where rbx = [rsp+0x18] = the
# state block and [rbx+0x60] the time words) to the label this step's guard
# skips to.
COPIES={
    "0x54b66b0":dict(start=0x54b8627,end=0x54b8b72,enter=0x54b8744,stat=nd.STAT,
                     drivers=(0x5b35340,0x5b34420,0x5942dc0,0x5943f40)),
    "0x2bdf8f0":dict(start=0x2be1831,end=0x2be1dbc,enter=0x2be194e,stat=0x26d4660,
                     drivers=(0x29f89a0,0x29fb4b0,0x2425d20,0x2425870,
                              0x2e41e50,0x2e41cf0)),   # ring-form joins of RE-006's closures
}
ORIG_BUCKET,ORIG_ROWS,ORIG_SPOT=0x4188,0x3ac0,0x3ad8


class Twin(Prune):
    def __init__(s,image,copy,patches=None):
        super().__init__(image,patches)
        s.copy=copy
        s.calls[copy["stat"]]=s.slots[copy["stat"]]=s.stat
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def step(s,row):
        if row.va==s.copy["end"]: s.stopped="done"; raise nd.Stop
        return super().step(row)


def run_twin(image,spec,name,patches=None,threads=0):
    copy=COPIES[name]
    w=Twin(image,copy,patches); w.THREADS=threads; w.build([r.USERS["A"]])
    w.setup_worker()
    st=w.zero(0x5000); w.words(st+0x60,nd.TODAY0|(nd.SECONDS<<32))
    period,last=spec["guard"]; w.words(st+ORIG_BUCKET,period,last)
    books,state=place_books(w,st,ORIG_ROWS,ORIG_SPOT,spec)
    frame=[0]*0x100; frame[(0x18-8)//8]=st
    try: w.run(copy["start"],{x.RBX:st},stack=frame)
    except nd.Stop: pass
    else: raise AssertionError("segment returned")
    require(set(w.timed)<={"prune_book_empty_user_states"},"no other timed phase")
    entered=w.timed.count("prune_book_empty_user_states")
    return w.stopped,w.q(st+ORIG_BUCKET+8),entered,read_books(w,books,state),w


E=lambda tag,rl=0,rc=None,bl=0,ul=0: (tag,rl,rl if rc is None else rc,bl,ul)


def cases(image):
    ms=nd_ms(image)
    out=[]
    def C(name,rows=(),spot=(),guard=(1,0)):
        out.append((name,dict(guard=guard,rows=[list(rw) for rw in rows],spot=list(spot))))
    mixed=[E(1),E(2,rl=3),E(3,bl=2),E(4,ul=1),E(5,rl=0,rc=4),E(6,bl=1,ul=1),E(7)]
    slab=[(0,7),(2,1),(3,0x10)]
    for name,g in (("fire",(1000,ms//1000-1)),("equal",(1000,ms//1000)),("above",(1000,ms//1000+1)),
                   ("never",(nd.NEVER,0)),("big-last",(1,(1<<64)-1))):
        C("guard-"+name,rows=[[("t",mixed,slab,3)]],spot=[(("r",0,8),mixed,slab,3)],guard=g)
    # one book of each form, perp and spot
    for fname,form in (("tree","t"),("ring",("r",0,8)),("ringwrap",("r",5,9))):
        C("perp-"+fname,rows=[[(form,mixed,slab,3)]])
        C("spot-"+fname,spot=[(form,mixed,slab,3)])
    # the slab: vacant slots, slab length shorter than the slab, held by state words
    C("slab-short",rows=[[("t",mixed,[(0,1),(0,2),(0,5)],1)]])
    C("slab-vacant",rows=[[("t",mixed,[(2,1),(0x500000002,5),(0x102,7)],3)]])
    C("slab-empty",rows=[[("t",[E(1),E(2)],[],0)]],spot=[(("r",0,2),[E(1),E(2)],[],0)])
    C("all-gone",rows=[[("t",[E(i) for i in range(1,12)],[],0)]],spot=[(("r",3,11),[E(i) for i in range(1,12)],[],0)])
    C("none-gone",rows=[[("t",[E(i,ul=1) for i in range(1,6)],[],0)]],spot=[(("r",0,5),[E(i,bl=2,rl=1) for i in range(1,6)],[],0)])
    C("r-only",rows=[[("t",[E(i,rl=i,rc=i+1) for i in range(1,6)],[],0)]],spot=[(("r",2,6),[E(i,rl=0,rc=i) for i in range(1,6)],[],0)])
    C("empty-maps",rows=[[("t",[],[],0),(("r",0,0),[],[],0)]],spot=[("t",[],[],0)])
    C("spot-slab",spot=[("t",mixed,[(2,1),(0x200000000,2),(0,0x99),(0,5)],3),(("r",1,9),mixed,[(2,1),(0x102,2),(2,5)],3)])
    # height 1 trees: kept counts around the 32-entry demotion (kept = b or u nonempty, or held)
    for n,drop in ((40,0),(40,7),(40,8),(40,9),(40,40),(33,1),(33,2),(64,31),(64,32),(64,33),(32,0),(32,1)):
        ents=[E(i,ul=int(i>drop),rl=i&1) for i in range(1,n+1)]
        C("tree%d-drop%d"%(n,drop),rows=[[("t",ents,[],0)]],spot=[("t",ents,[],0)])
    ents=[E(i,rl=1) for i in range(1,41)]
    C("tree40-held32",rows=[[("t",ents,[(0,i) for i in range(1,33)],32)]],spot=[("t",ents,[(0,i) for i in range(1,34)],32)])
    C("tree40-held31",rows=[[("t",ents,[(0,i) for i in range(1,33)],31)]],spot=[("t",ents,[(2,1)]+[(0,i) for i in range(2,34)],33)])
    # rings of 32 and more stay rings
    ents=[E(i,bl=int(i>3)) for i in range(1,41)]
    C("ring40-drop3",rows=[[(("r",30,40),ents,[],0)]],spot=[(("r",0,64),ents,[],0)])
    # big ring
    ents=[E(i,rl=i%3) for i in range(1,50)]
    C("ring49",rows=[[(("r",20,60),ents,[(0,3),(0,6)],2)]],spot=[(("r",0,49),ents,[],0)])
    # several rows and books, empty rows; visit order
    C("rows",rows=[[("t",mixed,slab,3),(("r",1,7),mixed[:4],[],0)],[],[("t",[E(9),E(10,rl=1)],[(0,9)],1)]],
      spot=[("t",mixed[2:],[],0),(("r",0,3),[E(1),E(2),E(3)],[(0,2)],1)])
    C("no-books")
    return out


MS=None
def nd_ms(image):
    global MS
    if MS is None:
        MS=run(image,dict(guard=(1,0),rows=[],spot=[]))[1]
    return MS


def fmt_book(b):
    form,ents,slab,n=b
    f="t" if form=="t" else "r%d/%d"%form[1:]
    e=".".join("%x%s"%(t,"" if not(rl or rc or bl or ul) else "[%x,%x,%x,%x]"%(rl,rc,bl,ul)) for t,rl,rc,bl,ul in sorted(ents)) or "-"
    s=".".join("%x:%x"%st for st in slab) or "-"
    return "%s %s %s %d"%(f,e,s,n)


def line(case,res):
    name,spec=case
    outcome,last,entered,books,_=res
    rows="|".join(";".join(fmt_book(b) for b in row) or "-" for row in spec["rows"]) or "-"
    spot=";".join(fmt_book(b) for b in spec["spot"]) or "-"
    return "\t".join([name,"%x"%spec["guard"][0],"%x"%spec["guard"][1],rows,spot,outcome,"%x"%last,str(entered),",".join(books) or "-"])


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    o=image.offset(NAME); require(image.blob[o:o+0x1c]==b"prune_book_empty_user_states","step name")
    all_cases=cases(image)
    lines=[]; hit=set(); n_books=0
    for case in all_cases:
        res=run(image,case[1])
        lines.append(line(case,res)); hit|=res[4].real.hit; n_books+=len(res[3])
    for f in (PERP_DRIVER,SPOT_DRIVER,PERP_VISIT,SPOT_VISIT):
        require(f in hit,"%#x executed"%f)
    require(not hit&set(JOINS),"no join")
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    named=dict(all_cases); index={c[0]:i for i,c in enumerate(all_cases)}
    def changed(case,patches=None,threads=0):
        try: res=run(image,named[case],patches=patches,threads=threads,strict=False)
        except Exception as e: return "stops "+str(e).split(" at ")[0]
        return "same" if line((case,named[case]),res)==lines[index[case]] else "differs"
    for at in VACANT: require(image.blob[image.offset(at):image.offset(at)+3]==b"\x83\x38\x02","cmp dword [rax], 2 at %#x"%at)
    for at in TREE_MIN: require(image.blob[image.offset(at):image.offset(at)+4]==b"\x48\x83\xf8\x20","cmp rax, 0x20 at %#x"%at)
    controls=[("jbe 0x54abdcd inverted (step entry), guard-fire",changed("guard-fire",v.inverted(image,ENTER_JBE))),
              ("jbe 0x54abdcd inverted (step entry), guard-equal",changed("guard-equal",v.inverted(image,ENTER_JBE))),
              ("jbe 0x54abd88 inverted (bucket store), guard-fire",changed("guard-fire",v.inverted(image,GUARD_JBE))),
              ("perp vacant state 2 -> 3 at 0x5942fa3, slab-vacant",changed("slab-vacant",{VACANT[0]+2:3})),
              ("spot vacant state 2 -> 3 at 0x5944123, spot-slab",changed("spot-slab",{VACANT[1]+2:3})),
              ("perp tree minimum 32 -> 31 at 0x4de14e8, tree32-drop1",changed("tree32-drop1",{TREE_MIN[0]+3:0x1f})),
              ("spot tree minimum 32 -> 31 at 0x4de35e8, tree32-drop1",changed("tree32-drop1",{TREE_MIN[1]+3:0x1f})),
              ("one-thread registry, rows",changed("rows",threads=1)),
              # the ring collect's own bridge then splits and runs the real join
              # (0x59ee850, 0x59eed20, 0x5446b60, ...) through the fake deque
              ("one-thread registry, ring49",changed("ring49",threads=1)),
              ("unchanged, rows",changed("rows"))]
    want=["differs"]*7+["stops rayon join reached","same","same"]
    require([c[1] for c in controls]==want,"controls %r"%controls)
    # The other two hosts: every case gives the same line as 0x54a9c70.
    twin={}
    for name,copy in COPIES.items():
        hits=set()
        for i,case in enumerate(all_cases):
            res=run_twin(image,case[1],name)
            require(line(case,res)==lines[i],"%s differs on %s: %s"%(name,case[0],line(case,res)))
            hits|=res[4].real.hit
        for d in copy["drivers"]: require(d in hits,"%s: %#x executed"%(name,d))
        def twin_changed(case,patches=None,threads=0,name=name):
            try: res=run_twin(image,named[case],name,patches=patches,threads=threads)
            except Exception as e: return "stops "+str(e).split(" at ")[0]
            return "same" if line((case,named[case]),res)==lines[index[case]] else "differs"
        tc=[("%s: jbe %#x inverted (step entry), guard-equal"%(name,copy["enter"]),twin_changed("guard-equal",v.inverted(image,copy["enter"]))),
            ("%s: unchanged, rows"%name,twin_changed("rows"))]
        require([c[1] for c in tc]==["differs","same"],"twin controls %r"%tc)
        controls+=tc
        twin[name]=(len(all_cases),sorted(hex(f) for f in hits&set(KNOWN_VISITS)))
    forms=sorted({b.split(":")[0] for l in lines for b in l.split("\t")[-1].split(",") if b!="-"})
    print("cases %d books %d forms after %s"%(len(lines),n_books,"/".join(forms)))
    print("exchange ms %d"%nd_ms(image))
    for name,(n,visits) in twin.items():
        print("copy %s segment %#x..%#x: %d of %d lines equal; per-book code run: %s"%(name,COPIES[name]["start"],COPIES[name]["end"],n,len(lines)," ".join(visits) or "-"))
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
