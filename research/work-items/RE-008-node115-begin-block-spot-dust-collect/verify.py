"""RE-008 #3919 begin_block spot step: 0x3bf6950 groups the dust selections.

begin_block 0x54a9c70 calls the spot period step 0x3bf6950 through slot
0x64e78c8 as 0x3bf6950(out, spot clearinghouse = exchange + 0x80, &now,
chain byte, books = exchange + 0x4648) when the gate of
RE-008-node115-begin-block-spot-period-gate is due.

This runs 0x3bf6950 from its entry in tools/x86_115.py, through the RE-006
whole-call World and the one-worker rayon registry of
RE-008-node115-begin-block-prune-user-states (WorkerThread::current 0x5bbd780
reports a registry with zero threads; every parallel collect takes its
sequential arm). The step clones the spot meta, collects the per-user dust
selection 0x38d9ee0 (RE-008-node115-begin-block-spot-dust-select) over the
user Vec at +0x370, then folds the selections into the returned map. Only the
best-price read 0x46dfb90 is served by a stub (the case's bid and ask of the
book it is given); allocator, memcpy and memcmp are served by the World;
every other function start runs.

The returned value at `out` is an L1Map<u64 token, L1Map<[u8;20] user,
u64 amount>>: small form VecDeque {cap, ptr, head, len} of 40-byte rows
(token, inner map) or B-tree form {i64::MIN, root, height, len}; the inner
small form is a VecDeque of 32-byte rows (user, pad, amount). Both B-tree
forms are walked in order.

Each line: name, chain, tokens (sz/wei), books, user rows in Vec order
(user tag:token/total/hold,...), then the outcome: the token groups
(token=user:amount,...;...) with the form of each map, or `empty`.

  python3 -B research/work-items/RE-008-node115-begin-block-spot-dust-collect/verify.py [--save|--check]
"""
import hashlib,struct,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("prune_verify",HERE.parent/"RE-008-node115-begin-block-prune-user-states"/"verify.py")
pr=importlib.util.module_from_spec(_s); _s.loader.exec_module(pr)
nd=pr.nd
r,x,require=nd.r,nd.x,nd.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_spot_dust_collect_115.tsv"
STEP=0x3bf6950
SELECT=0x38d9ee0
BEST=0x46dfb90
LARGE=1<<63
TOKEN_ROW,BOOK_ROW,USER_ROW=0x158,0x120,0x70
NOW=(0xfd0016,25,0)                   # 2024-01-01 00:00:25
M=(1<<64)-1


class Collect(pr.Prune):
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        s.calls[BEST]=s.slots[BEST]=s.best
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
        s.books=[]; s.selects=[]
    def best(s,c):
        side=c.regs[x.RSI]-0xa8; i=(side-s.book_base)//BOOK_ROW
        require(side==s.book_base+i*BOOK_ROW and 0<=i<len(s.books),"book side pointer")
        s.words(c.regs[x.RDI],*s.books[i]); c.regs[x.RAX]=c.regs[x.RDI]
    def step(s,row):
        if row.va==SELECT: s.selects.append(s.memory.bytes_at(s.regs[x.RDX],20))
        return super().step(row)


def user(tag):
    return bytes([tag])*20


def build(w,case):
    S=w.zero(0x600)
    if case.get("native") is not None: w.memory.write(S,4,1); w.words(S+8,case["native"])
    opted=sorted(case.get("opted",[]))
    if opted:
        node=w.zero(0x148)
        for i,u in enumerate(opted): w.memory.put_bytes(node+8+20*i,u)
        w.memory.write(node+0xe6,2,len(opted))
        w.words(S+0x5c8,node,0,len(opted))
    toks=case["tokens"]; n=len(toks)
    T=w.zero(TOKEN_ROW*n)
    U=w.zero(32*n)
    for i,(sz,wei) in enumerate(toks):
        a=T+TOKEN_ROW*i
        w.memory.write(a+0x48,1,sz); w.memory.write(a+0x49,1,wei)
        sp=w.zero(8); w.words(sp,i); w.words(a+0x50,1,sp,1)
        w.memory.put_bytes(a+0x120,struct.pack("<3I",*NOW))
        w.words(U+32*i,i,0)              # spot i: quote token 0
    w.live[T]=TOKEN_ROW*n; w.live[U]=32*n
    w.words(S+0x10,n,U,n,n,T,n)
    w.books=[case["book"]]*n
    BK=w.zero(BOOK_ROW*n); w.book_base=BK
    HOLD=w.zero(0x20); w.words(HOLD,n,BK,n)
    users=case["users"]
    rows=w.zero(USER_ROW*max(1,len(users)))
    for k,(tag,bals) in enumerate(users):
        cap=max(1,len(bals)); bal=w.zero(32*cap); w.live[bal]=32*cap
        for i,(t,tot,hold) in enumerate(bals): w.words(bal+32*i,t,tot,hold,0)
        w.words(rows+USER_ROW*k,cap,bal,0,len(bals)); w.memory.put_bytes(rows+USER_ROW*k+0x58,user(tag))
    w.live[rows]=USER_ROW*max(1,len(users))
    w.words(S+0x370,len(users),rows,len(users))
    now=w.zero(16); w.memory.put_bytes(now,struct.pack("<3I",*NOW))
    out=w.new(0x20,bytes([0xa5])*0x20)
    return out,S,now,HOLD


def walk(w,root,height,klen,kat,vat,vlen,lenat,edges):
    """In-order (key, value address) of a B-tree node."""
    res=[]
    def go(p,h):
        n=w.memory.read(p+lenat,2)
        for i in range(n+1):
            if h: go(w.q(p+edges+8*i),h-1)
            if i<n: res.append((w.memory.bytes_at(p+kat+klen*i,klen),p+vat+vlen*i))
    go(root,height)
    return res


def inner(w,at):
    cap,p,head,n=(w.q(at+8*i) for i in range(4))
    if cap==LARGE:
        rows=[(k,w.q(v)) for k,v in walk(w,p,head,20,0x60,0x8,8,0x13e,0x140)]
        require(len(rows)==n,"inner tree length"); form="t"
    else:
        rows=[(w.memory.bytes_at(p+32*((head+j)%cap),20),w.q(p+32*((head+j)%cap)+24)) for j in range(n)]
        form="r"
    require(rows==sorted(rows),"inner map sorted by user")
    return form,rows


def run(image,case,patches=None):
    w=Collect(image,patches); w.setup_worker()
    out,S,now,HOLD=build(w,case)
    w.call(STEP,(out,S,now,case["chain"],HOLD))
    cap,p,head,n=(w.q(out+8*i) for i in range(4))
    if cap==LARGE:
        groups=[(struct.unpack("<Q",k)[0],v) for k,v in walk(w,p,head,8,0x168,0x0,32,0x1c2,0x1c8)]
        require(len(groups)==n,"outer tree length"); form="t"
    else:
        groups=[(w.q(p+40*((head+i)%cap)),p+40*((head+i)%cap)+8) for i in range(n)]
        form="r"
    require([t for t,_ in groups]==sorted(t for t,_ in groups),"outer map sorted by token")
    parts=[]
    for t,v in groups:
        f,rows=inner(w,v)
        parts.append("%d%s=%s"%(t,f,",".join("%02x:%d"%(u[0],a) for u,a in rows)))
    visited="".join("%02x"%u[0] for u in w.selects)
    return ("%s %s"%(form,";".join(parts)) if parts else "empty"),visited


# ---------------------------------------------------------------- cases
TOK=[(0,8),(2,8),(2,8),(2,8)]           # token 0 is USDC; 1..3 size unit 10^6
BOOK=(100_000_000,102_000_000)
BIG=[(0,8),(0,19)]                       # token 1: size unit 10^19, so totals near 2^64 qualify
CHEAP=(1,1)

def base(**k):
    c=dict(chain=3,tokens=TOK,book=BOOK,users=[]); c.update(k); return c

def cases():
    C=[]
    def add(name,**k): C.append((name,base(**k)))
    add("no-users")
    add("one-user",users=[(0x91,[(1,5000,0)])])
    add("three-users",users=[(0x91,[(1,5000,0),(2,7000,0)]),(0x81,[(1,20,0),(2,10,0)]),(0x71,[(3,30,0)])])
    add("none-selected",users=[(0x91,[(1,1_000_000,0)]),(0x81,[(2,10,1)])])
    add("skipped-users",users=[(0x00,[(1,5,0)]),(0xee,[(1,6,0)]),(0xfe,[(1,7,0)]),(0x33,[(1,8,0)]),(0x44,[(1,9,0)])],opted=[user(0x33)])
    add("native-token",users=[(0x91,[(1,5,0),(2,6,0)]),(0x81,[(2,7,0)])],native=2)
    add("token-zero",users=[(0x91,[(0,5,0),(1,6,0)])],tokens=[(0,8),(2,8)])
    add("mixed-hold",users=[(0x91,[(1,5,0),(2,6,4)]),(0x81,[(2,7,0),(3,999_999,0)])])
    # the per-token running sum (0x3cd0da0 / 0x3f14f20, add at 0x3bf7eb6)
    nine=9_000_000_000_000_000_000
    add("sum-fits",tokens=BIG,book=CHEAP,users=[(0x91,[(1,nine,0)]),(0x81,[(1,nine,0)])])
    add("sum-max",tokens=BIG,book=CHEAP,users=[(0x91,[(1,M-nine,0)]),(0x81,[(1,nine,0)])])
    add("sum-wrap",tokens=BIG,book=CHEAP,users=[(0x91,[(1,M-nine+1,0)]),(0x81,[(1,nine,0)])])
    add("sum-wrap-rows",tokens=BIG,book=CHEAP,users=[(0x81,[(1,nine,0)]),(0x91,[(1,M-nine+1,0)])])
    add("sum-wrap-third",tokens=BIG,book=CHEAP,users=[(0x71,[(1,nine,0)]),(0x91,[(1,nine,0)]),(0x81,[(1,nine,0)])])
    add("sum-wrap-later-small",tokens=BIG,book=CHEAP,users=[(0x71,[(1,nine,0)]),(0x81,[(1,nine,0)]),(0x91,[(1,nine,0)]),(0xa1,[(1,5,0)])])
    add("sum-other-token",tokens=BIG+[(0,19)],book=CHEAP,users=[(0x71,[(1,nine,0),(2,nine,0)]),(0x81,[(1,nine,0),(2,5,0)]),(0x91,[(1,nine,0),(2,nine,0)])])
    add("testnet",chain=2,users=[(0x91,[(1,5000,0)]),(0x81,[(2,999_999,0)])],book=(1_000_000_000,1_000_000_000))
    # map forms: outer B-tree from 64 tokens, inner B-tree from 64 users
    for n in (63,64,65,80):
        add("tokens-%d"%n,tokens=[(0,8)]+[(2,8)]*n,users=[(0x91,[(t,t,0) for t in range(1,n+1)])])
    for n in (63,64,65,80):
        add("users-%d"%n,users=[(0x10+i,[(1,i+1,0)]) for i in range(n)][::-1])
    return C


def fmt(case):
    return "\t".join([
        "%d"%case["chain"],
        ";".join("%d/%d"%t for t in case["tokens"]),
        "%d/%d"%case["book"],
        "-" if case.get("native") is None else "%d"%case["native"],
        "+".join("%02x"%u[0] for u in case.get("opted",[])) or "-",
        " ".join("%02x:%s"%(tag,",".join("%d/%d/%d"%b for b in bals)) for tag,bals in case["users"]) or "-"])


def line(name,case,res):
    out,visited=res
    return "%s\t%s\t%s\t%s"%(name,fmt(case),out,visited or "-")


def flip(va,image):
    b=image.blob[image.offset(va):image.offset(va)+2]
    return {va+1:b[1]^1} if b[0]==0x0f else {va:b[0]^1}

# (Jcc, case, expected): inverting the branch must change that case's line
CONTROLS=(
    (0x3bf7ebb,"sum-wrap","differs"),       # jb: the per-token sum wrapped
    (0x3bf7ebb,"sum-fits","differs"),
    (0x3bf8168,"tokens-64","differs"),      # jbe: a ring of <= 63 tokens takes the insert
    (0x3bf8168,"tokens-65","same"),         # a tree either way
    (0x3bf8168,"one-user","differs"),
    (0x3bf7ebb,"no-users","same"),          # nothing selected: neither branch is reached
    (0x3bf8168,"no-users","same"),
)


def main():
    image=x.load_image()
    C=cases(); byname=dict(C)
    lines=[]
    for n,c in C:
        lines.append(line(n,c,run(image,c)))
        print(lines[-1][:400],flush=True)
    text="".join(l+"\n" for l in lines)
    print("cases %d vectors sha256 %s"%(len(lines),hashlib.sha256(text.encode()).hexdigest()))
    base_lines=dict(zip([n for n,_ in C],lines))
    for va,name,want in CONTROLS:
        try: got=line(name,byname[name],run(image,byname[name],flip(va,image)))
        except Exception as e: got="stops %s"%type(e).__name__
        res="same" if got==base_lines[name] else "differs"
        print("control %#x %s: %s (%s)"%(va,name,res,got.split("\t")[-2][:120]))
        require(res==want,"control %#x on %s"%(va,name))
    if "--save" in sys.argv: VECTORS.write_text(text)
    if "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors match the saved file")


if __name__=="__main__":
    main()
