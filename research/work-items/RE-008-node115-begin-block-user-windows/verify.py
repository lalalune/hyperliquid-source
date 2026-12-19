"""RE-008 #3919 begin_block new-day step with the per-user visits run.

Calls node #115's begin_block 0x54a9c70 from its entry in tools/x86_115.py,
as RE-008-node115-begin-block-new-day does, and stops at the first fan-out
0x54aeeef. Unlike that packet, the rayon visits of the user states are run:
the dex bridge 0x3ec18c0 (users at clearinghouse +0x68/+0x70, stride 0x98,
window at +0x28) and the spot callback 0x3ddbb40 (users at spot +0x378/+0x380,
stride 0x70, window at +0x20). Both call 0x3674a40(window, cutoff), which
rebuilds the window through 0x3cebeb0.

The registry returned by WorkerThread::current (0x5bbd780) reports zero
threads, so both visits take their own sequential loop (0x3ec18f9,
0x3ddbc33) for every length. The join entries 0x3b91cb0 and 0x3b91230 halt
the run if reached.

Windows are given in either form: the small form `r head cap entries`
({cap, ptr, head, len} of 24-byte (i32, u64, u64) entries) or the B-tree form
`t height entries` (first word i64::MIN, root, height, length; leaf node
0xe8 bytes: values 11 x 16 at +0, parent +0xb0, keys 11 x 4 at +0xb8,
parent_idx +0xe4, len +0xe6; internal node 0x148 bytes with edges at +0xe8).
A rebuilt window is printed `r 0 cap entries` or `t entries` (the tree's
shape is not compared).

  python3 -B research/work-items/RE-008-node115-begin-block-user-windows/verify.py [--save|--check]
"""
import hashlib,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("new_day_verify",HERE.parent/"RE-008-node115-begin-block-new-day"/"verify.py")
nd=importlib.util.module_from_spec(_s); _s.loader.exec_module(nd)
r,x,require,v=nd.r,nd.x,nd.require,nd.v

VECTORS=ROOT/"src/exchange/tests/data/begin_block_user_windows_115.tsv"
USER_TRIM=0x3674a40     # (window, cutoff): rebuild one user's window
USER_REBUILD=0x3cebeb0  # its window rebuild; 0x3ceb880 is the dex/spot one
JOINS=(0x3b91cb0,0x3b91230)   # rayon join of the dex bridge and the spot callback
DEX_STRIDE,DEX_AT=0x98,0x28
SPOT_USERS,SPOT_STRIDE,SPOT_AT=0x80+0x378,0x70,0x20
USER_SMALL_MAX=0x3cec1d2      # cmp r13, 0x1f; ja (kept part stays a tree)
TOP_SMALL_MAX=0x3cebba2       # the same test in 0x3ceb880
USER_RESIDUAL_MAX=0x3cec00e   # cmp rax, 0x1f; ja (the dropped part)
TREE=1<<63
LEAF,INTERNAL=0xe8,0x148


class Users(nd.Day):
    THREADS=0
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        for a in (nd.DEX_BRIDGE,nd.SPOT_BRIDGE):
            s.calls.pop(a); s.slots.pop(a)
        for a in JOINS: s.calls[a]=s.slots[a]=s.join
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
        s.names={}
    def join(s,c): raise x.Halt("rayon join reached")
    def worker(s,c):
        if s.fake is None:
            reg=s.zero(0x210); s.words(reg+0x208,s.THREADS)
            cell=s.zero(0x120); s.words(cell+0x110,reg)
            s.fake=s.zero(8); s.words(s.fake,cell)
        c.regs[x.RAX]=s.fake
    def step(s,row):
        if row.va==USER_TRIM:
            s.events.append("%s:%#x"%(s.names[s.regs[x.RDI]],s.regs[x.RSI]&0xffffffff))
        return super().step(row)


def put_tree(w,at,entries,nodes):
    """Sorted (key, a) entries as a std BTreeMap of height 0 or 1."""
    def node(ents,children=()):
        size=INTERNAL if children else LEAF
        p=w.zero(size); w.live[p]=size; nodes.add(p)
        for i,(k,a) in enumerate(ents):
            w.words(p+16*i,a,a^0xffff); w.memory.write(p+0xb8+4*i,4,k)
        w.memory.write(p+0xe6,2,len(ents))
        for i,c in enumerate(children):
            w.words(p+0xe8+8*i,c); w.words(c+0xb0,p); w.memory.write(c+0xe4,2,i)
        return p
    keys=[k for k,_ in entries]
    require(all((a-(a>>31<<32))<(b-(b>>31<<32)) for a,b in zip(keys,keys[1:])),"tree keys increase")
    n=len(entries)
    if n==0: w.words(at,TREE,0,0,0); return 0
    if n<=11: w.words(at,TREE,node(entries),0,n); return 0
    m=max(2,-(-(n+1)//12)); rest=n-(m-1)
    require(rest//m>=5 and m<=12,"height 1 suffices")
    leaves=[]; seps=[]; p=0
    for i in range(m):
        size=rest//m+(i<rest%m)
        leaves.append(node(entries[p:p+size])); p+=size
        if i<m-1: seps.append(entries[p]); p+=1
    w.words(at,TREE,node(seps,leaves),1,n); return 1


def tree_nodes(w,p,h,out):
    out.add(p)
    if h:
        for i in range(w.memory.read(p+0xe6,2)+1): tree_nodes(w,w.q(p+0xe8+8*i),h-1,out)


def get_map(w,at,reachable):
    if w.q(at)!=TREE:
        head,cap,ents=nd.get_window(w,at)
        return "r %d %d %s"%(head,cap,",".join("%x=%x"%e for e in ents) or "-")
    root,h,n=w.q(at+8),w.q(at+16),w.q(at+24)
    out=[]
    def walk(p,h):
        cnt=w.memory.read(p+0xe6,2)
        for i in range(cnt+1):
            if h: walk(w.q(p+0xe8+8*i),h-1)
            if i<cnt:
                a,b=w.q(p+16*i),w.q(p+16*i+8)
                require(b==a^0xffff,"value words travel together")
                out.append((w.memory.read(p+0xb8+4*i,4),a))
    if root: walk(root,h); tree_nodes(w,root,h,reachable)
    require(len(out)==n,"tree length")
    w.heights.append(h)
    return "t %s"%(",".join("%x=%x"%e for e in out) or "-")


def put_map(w,at,spec,nodes):
    kind,*rest=spec
    if kind=="r": nd.put_window(w,at,*rest)
    else: put_tree(w,at,rest[0],nodes)


def fmt_in(spec):
    if spec[0]=="r":
        _,head,cap,ents=spec; return "r %d %d %s"%(head,cap,",".join("%x=%x"%e for e in ents) or "-")
    return "t %s"%(",".join("%x=%x"%e for e in spec[1]) or "-")


def run(image,today,last,dex,dex_users,spot,spot_users,patches=None,threads=0):
    w=Users(image,patches); w.THREADS=threads; w.heights=[]
    w.build([r.USERS[c] for c in "ABCDEF"[:max(1,len(dex_users))]]); S=w.S
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(nd.SECONDS<<32))
    w.memory.write(S+0x6c,4,last)
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    for a in nd.AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    require(w.q(S+0x1340)==1,"one perp dex"); ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(nd.SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    w.words(ch+nd.ROWS,0,16,0)
    nodes=set()
    put_map(w,ch+nd.DEX_WINDOW,dex,nodes); put_map(w,S+nd.SPOT_WINDOW,spot,nodes)
    require(w.q(ch+0x68)==w.AC,"dex users at +0x68")
    w.words(ch+0x70,len(dex_users))
    dex_at=[w.AC+DEX_STRIDE*i+DEX_AT for i in range(len(dex_users))]
    SP=w.zero(SPOT_STRIDE*len(spot_users)) if spot_users else 8
    spot_at=[SP+SPOT_STRIDE*j+SPOT_AT for j in range(len(spot_users))]
    w.words(S+SPOT_USERS,SP,len(spot_users))
    for i,(at,spec) in enumerate(zip(dex_at,dex_users)): put_map(w,at,spec,nodes); w.names[at]="du%d"%i
    for j,(at,spec) in enumerate(zip(spot_at,spot_users)): put_map(w,at,spec,nodes); w.names[at]="su%d"%j
    times=[]
    for _ in range(2):
        t=w.zero(16); w.words(t,today|(nd.SECONDS<<32),0); times.append(t)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,*times)
    try: w.call(nd.BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    require(w.stopped==nd.FANOUT,"reached the fan-out")
    require(not w.timed,"no timed phase ran")
    reachable=set()
    out=[get_map(w,ch+nd.DEX_WINDOW,reachable)]+[get_map(w,a,reachable) for a in dex_at]
    out+=[get_map(w,S+nd.SPOT_WINDOW,reachable)]+[get_map(w,a,reachable) for a in spot_at]
    # every input node that is not part of a kept tree was freed, the kept ones were not
    for p in nodes: require((p in w.live)==(p in reachable),"tree node %#x freed iff dropped"%p)
    for p in reachable-nodes: require(w.live.get(p) in (LEAF,INTERNAL),"new tree node live")
    return w.events,out,w


def line(case,res):
    name,today,last,dex,dex_users,spot,spot_users=case
    events,out,_=res
    cut=events[0].split()[1] if events else "-"
    ins=[fmt_in(dex),"|".join(map(fmt_in,dex_users)) or "-",fmt_in(spot),"|".join(map(fmt_in,spot_users)) or "-"]
    n=len(dex_users)
    outs=[out[0],"|".join(out[1:1+n]) or "-",out[1+n],"|".join(out[2+n:]) or "-"]
    return "\t".join([name,"%x"%today,"%x"%last]+ins+[cut,",".join(e.replace(" ",":") for e in events) or "-"]+outs)


def cases(image):
    day=lambda d: nd.add_days(image,nd.TODAY0,d)
    today=day(0); cut=day(-20); prev=day(-1)
    k=lambda n: nd.add_days(image,cut,n)
    def ring(head,cap,days,base=1): return ("r",head,cap,[(k(d),base+i) for i,d in enumerate(days)])
    def tree(lo,hi,base=0x100): return ("t",[(k(d),base+d-lo) for d in range(lo,hi)])
    empty=("r",0,0,[])
    shapes={
        "empty":empty,
        "allbelow":ring(0,2,(-2,-1)),
        "allabove":ring(1,3,(0,5,9)),
        "dup":ring(0,4,(-1,0,0,1)),
        "wrap":ring(3,5,(-2,-1,0,1)),
        "unsorted":ring(0,5,(1,-2,2,-1,3)),
        "unsortedwrap":ring(5,6,(-1,-2,1,-3,2)),
        "wrapback":ring(4,6,(-2,-1,3,1,-5)),
        "big":ring(7,48,range(-6,40)),
    }
    out=[]
    # one dex user and one spot user of each small shape
    for name,s in shapes.items():
        for tag,last in (("",prev),("-same",today)):
            out.append(("user-"+name+tag,today,last,empty,[s],empty,[s]))
    # several users; the user order is the registry order
    many=[shapes[n] for n in ("wrap","empty","unsorted","allbelow","big")]
    for nd_,ns in ((0,0),(0,3),(5,0),(2,1),(5,4)):
        out.append(("users%d-%d"%(nd_,ns),today,prev,shapes["dup"],many[:nd_],shapes["wrapback"],many[::-1][:ns]))
    out.append(("users5-4-same",today,today,shapes["dup"],many,shapes["wrapback"],many[:4]))
    # B-tree windows: kept counts around 31/32, heights 0 and 1, all kept, none kept
    trees={
        "t6":tree(-3,3), "tbelow":tree(-11,0), "tabove":tree(0,11), "tone":tree(0,1),
        "t31":tree(-5,31), "t32":tree(-5,32), "t33":tree(-5,33), "t40":tree(-40,40),
        "t130":tree(-100,30), "t60":tree(0,60), "tdrop60":tree(-60,0), "tempty":("t",[]),
        "t31of31":tree(0,31), "t32of32":tree(0,32), "tres31":tree(-31,40),
    }
    for name,t in trees.items():
        out.append(("tree-"+name,today,prev,t,[t],t,[t]))
    out.append(("tree-t40-same",today,today,trees["t40"],[trees["t40"]],trees["t6"],[trees["t6"]]))
    mixed=[trees["t32"],shapes["wrap"],trees["t31"],trees["tbelow"]]
    out.append(("mixed",today,prev,trees["t130"],mixed,shapes["big"],mixed[::-1]))
    # another today: a cutoff across a year boundary
    t2=day(366+59); c2=nd.add_days(image,t2,-20)
    k2=lambda n: nd.add_days(image,c2,n)
    yr=("t",[(k2(d),0x200+i) for i,d in enumerate(range(-40,3))])
    out.append(("leap-tree",t2,nd.add_days(image,t2,-1),yr,[yr,("r",1,3,[(k2(-1),1),(k2(0),2)])],yr,[yr]))
    return out


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    for at in (USER_SMALL_MAX,TOP_SMALL_MAX,USER_RESIDUAL_MAX):
        o=image.offset(at); require(image.blob[o+3]==0x1f and image.blob[o+4:o+6]==b"\x0f\x87","cmp 0x1f; ja at %#x"%at)
    all_cases=cases(image)
    lines=[]; hit=set(); heights=[]; visits=0
    for case in all_cases:
        res=run(image,*case[1:])
        lines.append(line(case,res)); hit|=res[2].real.hit; heights+=res[2].heights
        visits+=sum(e.startswith(("du","su")) for e in res[0])
    for f in (USER_TRIM,USER_REBUILD,nd.WINDOW_REBUILD,nd.DEX_PRUNE,nd.SPOT_PRUNE):
        require(f in hit,"%#x executed"%f)
    require(not hit&set(JOINS),"no join")
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    named={c[0]:c for c in all_cases}
    def changed(case,patches=None,threads=0):
        try: res=run(image,*named[case][1:],patches=patches,threads=threads)
        except Exception as e: return "stops "+str(e)
        return "same" if line(named[case],res)==lines[all_cases.index(named[case])] else "differs"
    imm=lambda at,val: {at+3:val}
    controls=[("one-thread registry, case users2-1",changed("users2-1",threads=1)),
              ("one-thread registry, case user-wrap",changed("user-wrap",threads=1)),
              ("user kept limit 30 at 0x3cec1d2, case tree-t31",changed("tree-t31",imm(USER_SMALL_MAX,0x1e))),
              ("user kept limit 32 at 0x3cec1d2, case tree-t32",changed("tree-t32",imm(USER_SMALL_MAX,0x20))),
              ("top kept limit 30 at 0x3cebba2, case tree-t31",changed("tree-t31",imm(TOP_SMALL_MAX,0x1e))),
              ("user residual limit 30 at 0x3cec00e, case tree-tres31",changed("tree-tres31",imm(USER_RESIDUAL_MAX,0x1e))),
              ("-21 days at 0x54acd57, case users2-1",changed("users2-1",{nd.CUTOFF_DAYS+1:0xeb}))]
    want=["stops rayon join reached","same","differs","differs","differs","same","differs"]
    require([c[1] for c in controls]==want,"controls %r"%controls)
    print(f"cases {len(lines)} user visits {visits} tree heights out {sorted(set(heights))}")
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
