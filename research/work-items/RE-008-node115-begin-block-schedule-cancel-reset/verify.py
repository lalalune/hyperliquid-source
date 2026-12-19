"""RE-008 #3919 begin_block new-day reset of the scheduled-cancel map.

On a new day (dword +0x6c < dword +0x60) node #115's begin_block copy
0x54a9c70 calls 0x4de2e00 at 0x54acb43 on the map at exchange +0x4b18 (the
copy layout of +0x3fa8, `user_to_scheduled_cancel`), before the window
rebuilds. This packet runs begin_block from its entry to the fan-out 0x54aeeef
in the new-day packet's world with that map filled, in its small or B-tree
form, and reads it back. It also calls the two other compiled copies
directly on the same maps: 0x2dceaf0 (called by the driver 0x2bdf8f0) and
0x4de0910 (called by 0x54b66b0 at 0x54b92b7).

Small form {cap, ptr, head, len} of 48-byte rows: key 20 bytes at +0, count
u64 +0x18, date i32 +0x20, seconds +0x24, nanoseconds +0x28. B-tree form:
first word i64::MIN, root, height, length; leaf node 0x1f0 bytes: parent +0,
values 11 x 24 at +8 (count, date, seconds, nanoseconds), keys 11 x 20 at
+0x110, parent index +0x1ec, length +0x1ee; internal node 0x250 bytes with
12 edges at +0x1f0.

Each line: name, today, stored day, form and rows in, then whether 0x4de2e00
ran, and the form and rows after (`r head cap` or `t`). Rows are
key=count.date.seconds.nanos.

  python3 -B research/work-items/RE-008-node115-begin-block-schedule-cancel-reset/verify.py [--save|--check]
"""
import hashlib,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("new_day_verify",HERE.parent/"RE-008-node115-begin-block-new-day"/"verify.py")
nd=importlib.util.module_from_spec(_s); _s.loader.exec_module(nd)
r,x,require,v=nd.r,nd.x,nd.require,nd.v

VECTORS=ROOT/"src/node115-schedule-cancel/tests/data/begin_block_reset_115.tsv"
MAP=0x4b18              # exchange +0x3fa8 moved by +0xb70
RESET=0x4de2e00         # called at 0x54acb43 with rdi = exchange + 0x4b18
RESET_CALL=0x54acb43
TWINS=(0x2dceaf0,0x4de0910)
SMALL_RETAIN=0x57f0120
TREE=1<<63
LEAF,INTERNAL=0x1f0,0x250
ROW=0x30


class Reset(nd.Day):
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        s.resets=[]
    def step(s,row):
        if row.va==RESET: s.resets.append(s.regs[x.RDI])
        return super().step(row)


def key(i): return bytes([(0x11*i+7)&0xff])+bytes([(i*0x35)&0xff]*19)


def put_small(w,at,head,cap,rows):
    buf=w.zero(ROW*cap) if cap else 8
    for i,(k,val) in enumerate(rows):
        p=buf+ROW*((head+i)%cap)
        w.memory.put_bytes(p,k); w.words(p+0x18,val[0]); w.memory.put_bytes(p+0x20,b"".join(c.to_bytes(4,"little") for c in val[1:]))
    w.words(at,cap,buf,head,len(rows))
    if cap: w.live[buf]=ROW*cap


def put_value(w,p,val):
    w.words(p,val[0]); w.memory.put_bytes(p+8,b"".join(c.to_bytes(4,"little") for c in val[1:])+bytes(4))


def put_tree(w,at,rows,nodes):
    rows=sorted(rows)
    def node(ents,children=()):
        size=INTERNAL if children else LEAF
        p=w.zero(size); w.live[p]=size; nodes.add(p)
        for i,(k,val) in enumerate(ents):
            put_value(w,p+8+24*i,val); w.memory.put_bytes(p+0x110+20*i,k)
        w.memory.write(p+0x1ee,2,len(ents))
        for i,c in enumerate(children):
            w.words(p+0x1f0+8*i,c); w.words(c,p); w.memory.write(c+0x1ec,2,i)
        return p
    n=len(rows)
    if n==0: w.words(at,TREE,0,0,0); return
    if n<=11: w.words(at,TREE,node(rows),0,n); return
    m=max(2,-(-(n+1)//12)); rest=n-(m-1)
    require(rest//m>=5 and m<=12,"height 1 suffices")
    leaves=[]; seps=[]; p=0
    for i in range(m):
        size=rest//m+(i<rest%m)
        leaves.append(node(rows[p:p+size])); p+=size
        if i<m-1: seps.append(rows[p]); p+=1
    w.words(at,TREE,node(seps,leaves),1,n)


def value(w,p):
    return (w.q(p),)+tuple(w.memory.read(p+8+4*j,4) for j in range(3))


def get_map(w,at,reachable):
    if w.q(at)!=TREE:
        cap,ptr,head,n=(w.q(at+8*i) for i in range(4))
        rows=[]
        for i in range(n):
            p=ptr+ROW*((head+i)%cap)
            rows.append((w.memory.bytes_at(p,20),(w.q(p+0x18),)+tuple(w.memory.read(p+0x20+4*j,4) for j in range(3))))
        return "r %d %d"%(head,cap),rows
    root,h,n=w.q(at+8),w.q(at+16),w.q(at+24)
    rows=[]
    def walk(p,h):
        reachable.add(p)
        cnt=w.memory.read(p+0x1ee,2)
        for i in range(cnt+1):
            if h: walk(w.q(p+0x1f0+8*i),h-1)
            if i<cnt: rows.append((w.memory.bytes_at(p+0x110+20*i,20),value(w,p+8+24*i)))
    if root: walk(root,h)
    require(len(rows)==n,"tree length")
    return "t",rows


def fmt(form,rows):
    return form+" "+(",".join("%s=%x.%x.%x.%x"%((k.hex(),)+val) for k,val in rows) or "-")


def put_map(w,at,spec,nodes):
    if spec[0]=="r": put_small(w,at,*spec[1:])
    else: put_tree(w,at,spec[1],nodes)


def check_nodes(w,nodes,reachable):
    for p in nodes: require((p in w.live)==(p in reachable),"tree node %#x freed iff dropped"%p)


def run(image,today,last,spec,patches=None):
    w=Reset(image,patches); w.build([r.USERS["A"]]); S=w.S
    w.memory.put_bytes(S+0x60,bytes(12)); w.words(S+0x60,today|(nd.SECONDS<<32))
    w.memory.write(S+0x6c,4,last)
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    for a in nd.AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    w.declare(MAP,bytes(32))
    ch=w.q(S+0x1338)
    w.words(ch+0x4fc,today|(nd.SECONDS<<32)); w.memory.write(ch+0x504,4,0)
    w.words(ch+nd.ROWS,0,16,0)
    nodes=set(); put_map(w,S+MAP,spec,nodes)
    times=[]
    for _ in range(2):
        t=w.zero(16); w.words(t,today|(nd.SECONDS<<32),0); times.append(t)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,*times)
    try: w.call(nd.BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned before the fan-out")
    require(w.stopped==nd.FANOUT,"reached the fan-out")
    require(w.resets in ([],[S+MAP]),"reset called once on +0x4b18")
    reachable=set(); out=get_map(w,S+MAP,reachable); check_nodes(w,nodes,reachable)
    return bool(w.resets),out,w


def run_direct(image,fn,spec):
    w=nd.Day(image); w.build([r.USERS["A"]])
    at=w.zero(32); nodes=set(); put_map(w,at,spec,nodes)
    w.call(fn,(at,))
    reachable=set(); out=get_map(w,at,reachable); check_nodes(w,nodes,reachable)
    return out


def cases(image):
    day=lambda d: nd.add_days(image,nd.TODAY0,d)
    today=day(0)
    def val(i,live):
        return (i*3+1 if i%4 else 0, day(1+i%3) if live else 0, (i*977)%86400, (i*123457)%1000000000)
    def rows(n,pattern):
        return [(key(i),val(i,pattern(i))) for i in range(n)]
    every=lambda i: True
    none=lambda i: False
    odd=lambda i: i%2==1
    third=lambda i: i%3!=0
    out=[]
    smalls={
        "empty":("r",0,0,[]),
        "one-live":("r",0,1,rows(1,every)),
        "one-dead":("r",0,1,rows(1,none)),
        "alive5":("r",0,5,rows(5,every)),
        "dead5":("r",2,6,rows(5,none)),
        "odd8wrap":("r",5,9,rows(8,odd)),
        "third12":("r",0,16,rows(12,third)),
        "maxcount":("r",3,4,[(key(1),((1<<64)-1,day(2),5,6)),(key(2),((1<<64)-1,0,7,8)),(key(3),(0,day(3),0,0))]),
        "odd40":("r",30,64,rows(40,odd)),
    }
    trees={
        "tempty":("t",[]),
        "tone":("t",rows(1,every)),
        "tdead6":("t",rows(6,none)),
        "todd11":("t",rows(11,odd)),
        "talive40":("t",rows(40,every)),
        "todd40":("t",rows(40,odd)),
        "tthird48":("t",rows(48,third)),
        "tdrop31":("t",[(key(i),val(i,i<31)) for i in range(60)]),
        "tdrop32":("t",[(key(i),val(i,i<32)) for i in range(60)]),
        "tdead60":("t",rows(60,none)),
    }
    for name,spec in list(smalls.items())+list(trees.items()):
        out.append((name,today,day(-1),spec))
        out.append((name+"-same",today,today,spec))
    out.append(("odd8wrap-far",today,day(-400),smalls["odd8wrap"]))
    out.append(("todd40-ahead",today,day(1),trees["todd40"]))
    return out


def line(case,res):
    name,today,last,spec=case
    ran,out,_=res
    spec_rows=spec[3] if spec[0]=="r" else spec[1]
    form_in=("r %d %d"%(spec[1],spec[2])) if spec[0]=="r" else "t"
    ins=form_in+" "+fmt("",sorted(spec_rows) if spec[0]=="t" else spec_rows).strip()
    return "\t".join([name,"%x"%today,"%x"%last,ins,"reset" if ran else "-",fmt(*out)])


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    o=image.offset(RESET_CALL); require(image.blob[o:o+5]==b"\xe8"+((RESET-RESET_CALL-5)&0xffffffff).to_bytes(4,"little"),"call 0x4de2e00 at 0x54acb43")
    all_cases=cases(image)
    lines=[]; hit=set(); twins=0; forms={}
    for case in all_cases:
        res=run(image,*case[1:])
        lines.append(line(case,res)); hit|=res[2].real.hit
        forms[case[0]]=res[1][0].replace(" ",".")
        if res[0]:
            for fn in TWINS:
                require(run_direct(image,fn,case[3])==res[1],"%#x equals 0x4de2e00 on %s"%(fn,case[0])); twins+=1
    o=image.offset(0x4de31c9); require(image.blob[o:o+4]==bytes.fromhex("4883f820"),"cmp rax, 0x20 at 0x4de31c9")
    for f in (RESET,SMALL_RETAIN):
        require(f in hit,"%#x executed"%f)
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    named={c[0]:c for c in all_cases}
    def changed(case,patches):
        try: res=run(image,*named[case][1:],patches=patches)
        except Exception as e: return "stops "+str(e)
        return "same" if line(named[case],res)==lines[all_cases.index(named[case])] else "differs"
    controls=[("jge 0x54acb38 inverted, case odd8wrap",changed("odd8wrap",v.inverted(image,0x54acb38))),
              ("jge 0x54acb38 inverted, case odd8wrap-same",changed("odd8wrap-same",v.inverted(image,0x54acb38))),
              ("small-form keep test je->jmp at 0x57f017b, case alive5",changed("alive5",{0x57f017b:0xeb})),
              ("tree keep test je inverted at 0x4de30b7, case todd40",changed("todd40",v.inverted(image,0x4de30b7))),
              ("tree small limit 0x20->0x21 at 0x4de31c9, case tdrop32",changed("tdrop32",{0x4de31cc:0x21})),
              ("tree small limit 0x20->0x1f at 0x4de31c9, case tdrop31",changed("tdrop31",{0x4de31cc:0x1f})),
              ("tree small limit 0x20 unchanged, case tdrop31",changed("tdrop31",{0x4de31cc:0x20}))]
    require([c[1] for c in controls]==["differs"]*6+["same"],"controls %r"%controls)
    print(f"cases {len(lines)} resets {sum(l.split(chr(9))[4]=='reset' for l in lines)} twin runs {twins}")
    print("forms after", " ".join(f"{k}:{forms[k]}" for k in named if not k.endswith(("-same","-far","-ahead"))))
    for k,o in controls: print(f"control {k}: {o}")
    print(f"functions executed {len(hit)}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
