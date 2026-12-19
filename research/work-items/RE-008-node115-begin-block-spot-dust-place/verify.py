"""RE-008 #3919 begin_block: the spot system order 0x54c9200 that the dust
conversion loop calls, and its two copies 0x54c8bf0 / 0x2bedf20.

begin_block 0x54a9c70 calls 0x54c9200(out, exchange, pair, px, size, &origin,
cause) for a dust group (RE-008-node115-begin-block-spot-dust-order; origin
is a zero byte, cause the stack word 7). This runs each of the three copies
from its entry in tools/x86_115.py on one exchange and compares their lines:

  copy       books    insert     settle     flush      drop
  0x54c9200  +0x4648  0x590da50  0x5b03040  0x593be40  0x5625690
  0x54c8bf0  +0x3ad8  0x5905cf0  0x5b03040  0x593cad0  0x5625690
  0x2bedf20  +0x3ad8  0x23f0a80  0x22f09c0  0x241a3c0  0x2c89630

Run as target code: the user lookup 0x4716cc0 (IndexMap of 0x70-byte user
rows at exchange +0x3f0; len 0, 1 or a hashed table built with the target's
hasher 0x4717440), the balance map search (ring 0x45584b0 or B-tree), the
clock conversion and the fill sum. Served by stubs (arguments recorded):
the insert, settle, flush and drop above, the slot 0x64e78e0 (= 0x3bfc100,
the spot clearinghouse call before the order), Once::call 0x5c87d50 (the
lazy default user row 0x64fd958 is filled with the bytes its init function
0x3d25c00 writes, run separately; the LazyLock 0x64f01c0 is marked done),
the overflow reporter 0x4524e40 and the unwrap panic 0x1680c10.

The order is built on a stack poisoned with 0xa5, so the descriptor fields
the target writes are separated from the bytes it leaves alone.

Each line: name, clock words, users (tag:form:token/total,...), books,
pair/px/size/origin/cause, insert result, then the observation: the lazy
inits, the sweep calls, the descriptor, the settle and flush arguments, the
overflow reports, the drop, the four output words (or the panic).

  python3 -B research/work-items/RE-008-node115-begin-block-spot-dust-place/verify.py [--save|--check]
"""
import hashlib,struct,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("new_day_verify",HERE.parent/"RE-008-node115-begin-block-new-day"/"verify.py")
nd=importlib.util.module_from_spec(_s); _s.loader.exec_module(nd)
r,x,require=nd.r,nd.x,nd.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_spot_dust_place_115.tsv"
COPIES=(
    (0x54c9200,0x4648,0x590da50,0x5b03040,0x593be40,0x5625690),
    (0x54c8bf0,0x3ad8,0x5905cf0,0x5b03040,0x593cad0,0x5625690),
    (0x2bedf20,0x3ad8,0x23f0a80,0x22f09c0,0x241a3c0,0x2c89630),
)
SWEEP=0x3bfc100        # slot 0x64e78e0
ONCE=0x5c87d50         # slot 0x64df9f0, std Once::call
UNWRAP=0x1680c10       # slot 0x64df830, Option::unwrap on None
LOG=r.LOG              # 0x4524e40 through GOT 0x64e4ea8: overflow report
HASH=0x4717440
DEFAULT_ROW,DEFAULT_STATE=0x64fd958,0x64fd9a8
LAZY2_STATE=0x64f01d8
USERS=0x3f0
EE=bytes([0xee])*20
FILL=0x288
LARGE=1<<63
M=(1<<64)-1
DESC=((0,8,"szt"),(8,8,"sz"),(0x10,8,"o10"),(0x20,8,"o20"),(0x30,8,"v0"),(0x38,8,"v1"),(0x40,8,"v2"),
      (0x48,8,"kind"),(0x58,8,"o58"),(0x90,8,"px"),(0x98,8,"ts"),(0xa0,1,"ro"),(0xa1,1,"cl"),
      (0xb2,1,"side"),(0xb8,8,"ob8"),(0xc8,20,"user"),(0xdc,1,"tif"))


class Stop(Exception):
    pass


DEFAULT={}
def default_row(image):
    if image not in DEFAULT:
        d=r.World(image); buf=d.new(0x50,bytes([0xa5])*0x50)
        d.call(d.q(DEFAULT_ROW),(buf,))          # LazyLock init function, relocated 0x3d25c00
        DEFAULT[image]=d.memory.bytes_at(buf,0x50)
    return DEFAULT[image]


class Place(r.World):
    def __init__(s,image,copy,case,patches=None):
        super().__init__(image,patches)
        s.entry,s.books_off,ins,settle,flush,drop=copy
        s.case=case; s.obs=[]; s.lazy=[]; s.sweeps=[]; s.poisoned=False; s.fills=None
        s.default=default_row(image)
        for t,f in ((ins,s.insert),(settle,s.settle),(flush,s.flush),(drop,s.drop),
                    (SWEEP,s.sweep),(ONCE,s.once),(UNWRAP,s.unwrap)):
            s.calls[t]=s.slots[t]=f
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def step(s,row):
        if row.va==s.entry and not s.poisoned:
            sp=s.regs[x.RSP]; s.memory.put_bytes(sp-0x400,bytes([0xa5])*0x400); s.poisoned=True
        return super().step(row)
    # stubs
    def once(s,c):
        st=c.regs[x.RDI]
        if st==DEFAULT_STATE:
            s.memory.put_bytes(DEFAULT_ROW,s.default); s.lazy.append("row")
        elif st==LAZY2_STATE: s.lazy.append("f01c0")
        else: raise x.Halt("unexpected Once %#x"%st)
        s.memory.write(st,4,0)
    def sweep(s,c):
        R=c.regs
        require(R[x.RDI]==s.S+0x80,"sweep on the spot clearinghouse")
        s.sweeps.append("%d/%d"%(R[x.RSI],R[x.RDX]))
    def insert(s,c):
        R=c.regs; sp=R[x.RSP]; d=R[x.RDX]
        i=(R[x.RSI]-s.book_base)//0x120
        require(R[x.RSI]==s.book_base+0x120*i,"book pointer")
        require(R[x.R9]==s.S,"exchange passed to the insert")
        ev=s.q(sp+8); s.ev_at=ev
        require([s.q(ev+8*k) for k in range(3)]==[0,8,0],"empty event vec")
        s.words(ev,*s.case["events"])
        fields=[]; seen=set()
        for off,n,name in DESC:
            b=s.memory.bytes_at(d+off,n); seen.update(range(off,off+n))
            fields.append("%s=%s"%(name,("%02x"%b[0]) if name=="user" and b==bytes([b[0]])*n else
                                        ("%d"%int.from_bytes(b,"little"))))
        rest=[o for o in range(0xe0) if o not in seen and s.memory.read(d+o,1)!=0xa5]
        s.obs.append("insert book=%d prio=%d %s rest=%s"%(i,R[x.RCX]&0xffffffff," ".join(fields),
                     "+".join("%x"%o for o in rest) or "a5"))
        out=R[x.RDI]; kind,payload=s.case["result"]
        if kind=="err":
            s.words(out,LARGE,*payload)
        else:
            notionals,word=payload; n=len(notionals)
            f=s.new(FILL*max(1,n),bytes([0x5a])*FILL*max(1,n))
            for k,v in enumerate(notionals): s.words(f+FILL*k+0x268,v)
            s.fills=f
            s.words(out,n,f,n,0,0,0,0,word)
        c.regs[x.RAX]=out
    def settle(s,c):
        R=c.regs; sp=R[x.RSP]
        require(R[x.RDI]==s.S+0x80 and R[x.RSI]==s.fills and s.q(sp+8)==s.ev_at,"settle arguments")
        o=R[x.RCX]
        s.obs.append("settle n=%d origin=%s r8=%d r9=%d"%(R[x.RDX],s.memory.bytes_at(o,s.case["olen"]).hex(),R[x.R8],R[x.R9]))
    def flush(s,c):
        R=c.regs
        require(R[x.RSI]==s.S,"exchange passed to the flush")
        s.obs.append("flush %s"%"/".join("%d"%s.q(R[x.RDI]+8*k) for k in range(3)))
    def drop(s,c):
        s.obs.append("drop"+(" fills" if s.q(c.regs[x.RDI]+8)==s.fills else " ?"))
    def unwrap(s,c):
        raise Stop("panic book")


def put_map(w,at,m):
    """Balance map at a user row: ('r', head, cap, [(token,total)]) ring or
    ('t', [(token,total)], ...) B-tree (one leaf, or a root over leaves)."""
    if m[0]=="r":
        _,head,cap,ents=m
        p=w.zero(32*max(1,cap)); w.live[p]=32*max(1,cap)
        for j,(tok,tot) in enumerate(ents): w.words(p+32*((head+j)%cap),tok,tot,7,0)
        w.words(at,cap,p if cap else 8,head,len(ents))
    else:
        _,levels=m
        def leaf(ents):
            n=w.zero(0x170)
            for j,(tok,tot) in enumerate(ents): w.words(n+8+8*j,tok); w.words(n+0x60+24*j,tot,7,0)
            w.memory.write(n+0x16a,2,len(ents)); return n
        if len(levels)==1:
            root=leaf(levels[0]); h=0; total=len(levels[0])
        else:
            keys,kids=levels
            root=w.zero(0x1d0)
            for j,(tok,tot) in enumerate(keys): w.words(root+8+8*j,tok); w.words(root+0x60+24*j,tot,7,0)
            w.memory.write(root+0x16a,2,len(keys))
            for j,k in enumerate(kids): w.words(root+0x170+8*j,leaf(k))
            h=1; total=len(keys)+sum(len(k) for k in kids)
        w.words(at,LARGE,root,h,total)


def build(w,case):
    S=w.zero(0x4700); w.S=S
    w.memory.put_bytes(S+0x60,struct.pack("<3I",*case["clock"]))
    users=case["users"]; n=len(users)
    rows=w.zero(0x70*max(1,n)); w.live[rows]=0x70*max(1,n)
    for k,(tag,m) in enumerate(users):
        w.memory.put_bytes(rows+0x70*k+0x58,bytes([tag])*20); put_map(w,rows+0x70*k,m)
    if n<2:
        w.words(S+USERS,n,rows if n else 8,n,0,0,0,0,*r.SEEDS)
    else:
        w.fill_index(S+USERS,rows,0x70,[rows+0x70*k+0x58 for k in range(n)],HASH)
    nb=case["books"]; BK=w.zero(0x120*max(1,nb)); w.book_base=BK
    w.words(S+w.books_off,nb,BK,nb)
    org=w.new(32,bytes([0xa5])*32); w.memory.put_bytes(org,case["origin"])
    out=w.new(32,bytes([0xa5])*32)
    return S,org,out


def run(image,copy,case,patches=None):
    w=Place(image,copy,case,patches)
    S,org,out=build(w,case)
    try:
        w.call(w.entry,(out,S,case["pair"],case["px"],case["size"],org,case["cause"]))
        tail="out %s"%" ".join("%d"%w.q(out+8*k) for k in range(4))
    except Stop as e:
        tail=str(e)
    parts=["lazy="+("+".join(w.lazy) or "-"),"sweep="+("+".join(w.sweeps) or "-")]+w.obs
    if w.logs: parts.append("overflow=%d"%len(w.logs))
    parts.append(tail)
    return " | ".join(parts)


# ---------------------------------------------------------------- cases
T0=nd.TODAY0          # 2024-01-01 (packed chrono date)

def clocks(image):
    d=lambda n: nd.add_days(image,T0,n)
    return dict(
        now=(T0,25,0), ms=(T0,86399,999_999_999), leap=(T0,86399,1_999_999_999),
        epoch=(d(-19723),0,0), epoch_ms=(d(-19723),0,1_000_000), before=(d(-19724),86399,999_999_999),
        y1900=(d(-45289),3600,0), far=(d(2_000_000),12,345_678_901), neg=(d(-740_000),7,0))

def base(image,**k):
    c=dict(clock=clocks(image)["now"],users=[],books=4,pair=1,px=50_501_000,size=3,
           origin=b"\x00",olen=1,cause=7,result=("ok",([150_000_000],42)),events=(0,8,0))
    c.update(k); return c

def cases(image):
    C=[]; K=clocks(image)
    def add(name,**k): C.append((name,base(image,**k)))
    add("plain")
    for nm,ck in K.items():
        if nm!="now": add("clock-"+nm,clock=ck)
    # the system user's token-0 total decides the sweep before the order
    R=lambda *e,head=0,cap=None: ("r",head,cap if cap is not None else len(e),list(e))
    add("ee-ring-usdc",users=[(0xee,R((0,5)))])
    add("ee-ring-usdc-zero",users=[(0xee,R((0,0)))])
    add("ee-ring-usdc-max",users=[(0xee,R((0,M),(3,9)))])
    add("ee-ring-other",users=[(0xee,R((1,5),(2,6)))])
    add("ee-ring-empty",users=[(0xee,R())])
    add("ee-ring-wrap",users=[(0xee,R((0,8),(4,1),head=3,cap=4))])
    add("ee-ring-wrap-zero",users=[(0xee,R((0,0),(4,1),head=3,cap=4))])
    add("ee-tree-usdc",users=[(0xee,("t",[[(0,11),(1,2),(5,3)]]))])
    add("ee-tree-usdc-zero",users=[(0xee,("t",[[(0,0),(1,2)]]))])
    add("ee-tree-other",users=[(0xee,("t",[[(1,2),(5,3)]]))])
    add("ee-tree2-usdc",users=[(0xee,("t",[[(3,1)],[[(0,4),(1,1)],[(7,2)]]]))])
    add("ee-tree2-none",users=[(0xee,("t",[[(3,1)],[[(1,4),(2,1)],[(7,2)]]]))])
    add("other-user",users=[(0x11,R((0,5)))])
    add("two-users-ee",users=[(0x11,R((0,5))),(0xee,R((0,9)))])
    add("two-users-ee-zero",users=[(0xee,R((0,0))),(0x22,R((0,9)))])
    add("three-users-no-ee",users=[(0x11,R((0,5))),(0x22,R((0,6))),(0x33,R((0,7)))])
    add("four-users-ee",users=[(0x11,R((0,5))),(0x22,R((0,6))),(0xee,("t",[[(0,1)]])),(0x33,R((0,7)))])
    # order fields
    add("pair-0",pair=0)
    add("pair-last",pair=3)
    add("px-max",px=M,size=M)
    add("size-one",px=1,size=1)
    add("cause-0",cause=0,origin=b"\x01"+bytes(range(16)),olen=17)
    add("cause-8",cause=8)
    add("cause-big",cause=0x1234_5678_9abc)
    add("origin-some",origin=b"\x01"+bytes(range(0x30,0x40)),olen=17)
    # the insert result
    add("fills-none",result=("ok",([],0)))
    add("fills-three",result=("ok",([10,20,30],7)))
    add("fills-max",result=("ok",([M-5,5],1)))
    add("fills-wrap",result=("ok",([M-5,6],1)))
    add("fills-wrap-twice",result=("ok",([M,M,M],3)))
    add("fills-wrap-then-small",result=("ok",([M,1,2],3)))
    add("word-max",result=("ok",([1],M)))
    add("events-ok",events=(4,0x1000,2),result=("ok",([9],1)))
    add("err-tag",result=("err",(LARGE+8,0,0,0)))
    add("err-string",result=("err",(4,0x2000,4,77)))
    add("err-other",result=("err",(LARGE+0x1a,11,12,13)))
    add("events-err",events=(3,0x3000,1),result=("err",(LARGE+19,0,0,0)))
    add("err-ee-usdc",users=[(0xee,R((0,5)))],result=("err",(LARGE+19,0,0,0)))
    # the book bound
    add("book-missing",pair=4)
    add("no-books",books=0,pair=0)
    add("book-missing-ee",pair=9,users=[(0xee,R((0,5)))])
    return C


def fmt_map(m):
    if m[0]=="r":
        _,head,cap,ents=m
        return "r%d/%d:%s"%(head,cap,",".join("%d/%d"%e for e in ents) or "-")
    levels=m[1]
    if len(levels)==1: return "t:"+",".join("%d/%d"%e for e in levels[0])
    keys,kids=levels
    return "t2:"+",".join("%d/%d"%e for e in keys)+"["+"][".join(",".join("%d/%d"%e for e in k) for k in kids)+"]"

def fmt(case):
    res=case["result"]
    if res[0]=="err": rs="err:"+",".join("%d"%v for v in res[1])
    else: rs="ok:"+(",".join("%d"%v for v in res[1][0]) or "-")+":%d"%res[1][1]
    return "\t".join([
        "/".join("%d"%v for v in case["clock"]),
        " ".join("%02x:%s"%(t,fmt_map(m)) for t,m in case["users"]) or "-",
        "%d"%case["books"],
        "%d/%d/%d/%s/%d"%(case["pair"],case["px"],case["size"],case["origin"].hex(),case["cause"]),
        rs,"/".join("%d"%v for v in case["events"])])


def flip(va,image):
    b=image.blob[image.offset(va):image.offset(va)+2]
    return {va+1:b[1]^1} if b[0]==0x0f else {va:b[0]^1}

# (Jcc in 0x54c9200, case, expected): inverting the branch changes that case's line
CONTROLS=(
    (0x54c929a,"ee-tree-usdc","differs"),    # jno: ring form (tag is not i64::MIN)
    (0x54c9325,"ee-ring-usdc","differs"),    # jne: token 0 not found in the ring
    (0x54c9355,"ee-ring-usdc","differs"),    # jne: total is not zero -> sweep
    (0x54c9355,"ee-ring-usdc-zero","differs"),
    (0x54c9370,"ee-tree-usdc","differs"),    # je: tree total is zero -> no sweep
    (0x54c93bb,"plain","differs"),           # jg: year > 0
    (0x54c93bb,"clock-neg","same"),          # year <= 0 is before 1970 either way: 0
    (0x54c952c,"book-missing","differs"),    # jae: pair past the books
    (0x54c95ac,"err-tag","differs"),         # jne: insert returned Ok
    (0x54c962e,"fills-wrap","differs"),      # jb: the fill sum carries
    (0x54c9355,"other-user","same"),
)


def main():
    image=x.load_image()
    C=cases(image); byname=dict(C)
    lines=[]
    for n,c in C:
        outs=[run(image,cp,c) for cp in COPIES]
        require(outs[0]==outs[1]==outs[2],"the three copies agree on %s: %s"%(n,outs))
        lines.append("%s\t%s\t%s"%(n,fmt(c),outs[0]))
    text="".join(l+"\n" for l in lines)
    print("cases %d, each identical on %s"%(len(lines)," ".join("%#x"%cp[0] for cp in COPIES)))
    for l in lines: print(l)
    print("vectors sha256 %s"%hashlib.sha256(text.encode()).hexdigest())
    base_lines=dict(zip([n for n,_ in C],lines))
    for va,name,want in CONTROLS:
        try: obs=run(image,COPIES[0],byname[name],flip(va,image))
        except Exception as e: obs="halt %s"%type(e).__name__
        got="%s\t%s\t%s"%(name,fmt(byname[name]),obs)
        res="same" if got==base_lines[name] else "differs"
        print("control %#x %s: %s"%(va,name,res))
        require(res==want,"control %#x on %s"%(va,name))
    if "--save" in sys.argv: VECTORS.write_text(text)
    if "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors match the saved file")


if __name__=="__main__":
    main()
