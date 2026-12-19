"""RE-008 #3919 begin_block: per token group of the spot dust map, the
conversion price and size up to the order handoff 0x54c9200.

Calls node #115's begin_block copy 0x54a9c70 from its entry in
tools/x86_115.py, in the world of RE-008-node115-begin-block-spot-period-gate
(same exchange, day, chain and gate inputs), with the spot period gate due.
The spot period step 0x3bf6950 (slot 0x64e78c8) is served by a stub that
writes the case's token groups in the small L1Map form that
RE-008-node115-begin-block-spot-dust-collect observed it return; the best
prices 0x50eb1a0 of a spot book are served per book. Everything else in the
loop 0x54acf10..0x54ae021 runs as target code, including the group sum
0x4e36790, round 0x63efe40, the spot tick 0x5a01310, the lot split
0x434f580 and the spot clearinghouse calls 0x3bf61d0 / 0x3bfc7e0.

The run stops at the first of:
  0x54c9200 entry           order handoff (pair, px, size, the byte at r9,
                            the stack word)
  0x3bf61d0 from 0x54ad602  the zero-lot path (token, px in rbx)
  0x54ae021                 every group skipped
  0x54af604 / 0x54b58c9 / 0x54b58d8   the token / book / spot index panics

Each line: name, chain, tokens (sz/wei/spots), spot quote tokens, best
bid/ask per book, groups (token=amount+amount...), outcome, books read.

  python3 -B research/work-items/RE-008-node115-begin-block-spot-dust-order/verify.py [--save|--check]
"""
import hashlib,struct,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
_s=importlib.util.spec_from_file_location("gate_verify",HERE.parent/"RE-008-node115-begin-block-spot-period-gate"/"verify.py")
g=importlib.util.module_from_spec(_s); _s.loader.exec_module(g)
nd,r,x,require=g.nd,g.r,g.x,g.require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_spot_dust_order_115.tsv"
BEST=0x50eb1a0
ORDER=0x54c9200
RATE=0x3bf61d0                   # slot 0x64e78d0
ZERO_RET=0x54ad608               # return address of the zero-lot call at 0x54ad602
END=0x54ae021
PANICS={0x54af604:"token",0x54b58c9:"book",0x54b58d8:"spot"}
TOKEN_ROW,BOOK_ROW=0x158,0x120
META,BOOKS=0x90,0x4648           # spot meta (universe, tokens), spot books
M=(1<<64)-1


class Order(g.Gate):
    def __init__(s,image,case,patches=None):
        super().__init__(image,"0x54a9c70",None,patches)
        s.case=case; s.read=[]; s.outcome=None
        s.calls[g.SPOT_STEP]=s.slots[g.SPOT_STEP]=s.spot_step
        s.calls[BEST]=s.slots[BEST]=s.best
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
    def spot_step(s,c):
        groups=s.case["groups"]; n=len(groups)
        buf=s.zero(40*max(1,n)); s.live[buf]=40*max(1,n)
        for i,(tok,amounts) in enumerate(groups):
            k=max(1,len(amounts)); ib=s.zero(32*k); s.live[ib]=32*k
            for j,a in enumerate(amounts):
                s.memory.put_bytes(ib+32*j,bytes([0x10+j])*20); s.words(ib+32*j+24,a)
            s.words(buf+40*i,tok,k,ib,0,len(amounts))
        s.words(c.regs[x.RDI],max(1,n),buf,0,n); c.regs[x.RAX]=c.regs[x.RDI]
    def best(s,c):
        side=c.regs[x.RSI]-0xa8; i=(side-s.book_base)//BOOK_ROW
        require(side==s.book_base+i*BOOK_ROW and 0<=i<len(s.case["books"]),"book side pointer")
        s.read.append(i); s.words(c.regs[x.RDI],*s.case["books"][i]); c.regs[x.RAX]=c.regs[x.RDI]
    def step(s,row):
        R=s.regs
        if row.va==ORDER:
            sp=R[x.RSP]
            s.outcome="order pair=%d px=%d size=%d flag=%d arg=%d"%(
                R[x.RDX],R[x.RCX],R[x.R8],s.memory.read(R[x.R9],1),s.q(sp+8))
            require(R[x.RSI]==s.S,"exchange passed to the order")
            raise nd.Stop
        if row.va==RATE and s.q(R[x.RSP])==ZERO_RET:
            s.outcome="zero token=%d px=%d"%(R[x.RSI],R[x.RBX]); raise nd.Stop
        if row.va==END: s.outcome="skip"; raise nd.Stop
        if row.va in PANICS: s.outcome="panic "+PANICS[row.va]; raise nd.Stop
        return nd.Day.step(s,row)


def run(image,case,patches=None):
    w=Order(image,case,patches); w.build([r.USERS["A"]]); S=w.S
    w.base=S; w.spot_arg=g.SPOT_ARG
    T=nd.TODAY0; now=(T,25,0); prev=(nd.add_days(image,T,-1),85,0)   # due for every chain byte
    w.memory.put_bytes(S+0x60,bytes(12)); g.words(w,S+0x60,now); w.memory.write(S+0x6c,4,now[0])
    for f in nd.BUCKETS: w.words(S+f,nd.NEVER,0)
    for a in nd.AUCTIONS: w.memory.write(S+a,4,2)
    w.declare(0x12d8,(0x8000000000000001).to_bytes(8,"little"))
    w.memory.write(S+g.CHAIN,1,case["chain"])
    toks=case["tokens"]; nt=len(toks)
    TK=w.zero(TOKEN_ROW*nt); w.live[TK]=TOKEN_ROW*nt
    for i,(sz,wei,spots) in enumerate(toks):
        a=TK+TOKEN_ROW*i; w.memory.write(a+0x48,1,sz); w.memory.write(a+0x49,1,wei)
        sp=w.zero(8*max(1,len(spots))); w.words(sp,*spots); w.words(a+0x50,len(spots),sp,len(spots))
    q=case["quotes"]; nu=len(q)
    U=w.zero(32*max(1,nu)); w.live[U]=32*max(1,nu)
    for i,(base,quote) in enumerate(q): w.words(U+32*i,base,quote)
    w.words(S+META,nu,U,nu,nt,TK,nt)
    nb=len(case["books"]); BK=w.zero(BOOK_ROW*max(1,nb)); w.live[BK]=BOOK_ROW*max(1,nb); w.book_base=BK
    for i in range(nb): w.words(BK+BOOK_ROW*i+0x110,i)
    w.words(S+BOOKS,nb,BK,nb)
    ch=w.q(S+0x1338); g.words(w,ch+0x4fc,now)
    t1=w.zero(16); g.words(w,t1,now); t2=w.zero(16); g.words(w,t2,prev)
    ctx=w.new(0x40,bytes([0xa5])*0x40); w.words(ctx,S,t1,t2)
    try: w.call(nd.BEGIN,(ctx,))
    except nd.Stop: pass
    else: raise AssertionError("begin_block returned")
    require(w.outcome is not None,"stopped at a known point")
    return w.outcome,w.read


# ---------------------------------------------------------------- cases
TOKS=[(0,8,[]),(2,8,[1]),(2,8,[2]),(0,6,[3])]     # token 3: size unit 10^6 as well
QUOTES=[(0,0),(1,0),(2,0),(3,0)]                 # spot i: base token i, quote token 0
BOOK=(100_000_000,102_000_000)

def base(**k):
    c=dict(chain=0,tokens=TOKS,quotes=QUOTES,books=[BOOK]*4,groups=[(1,[400_000,500_000])]); c.update(k); return c

def cases():
    C=[]
    def add(name,**k): C.append((name,base(**k)))
    add("zero-lots")
    add("one-lot",groups=[(1,[400_000,600_000])])
    add("one-lot-rest",groups=[(1,[400_000,500_000,600_000])])
    add("two-lots",groups=[(1,[999_999,999_999,500_002])])
    add("one-user",groups=[(1,[999_999])])
    add("empty-group",groups=[(1,[])])
    add("sum-wraps",groups=[(1,[M,1])])
    add("sum-max",groups=[(1,[M-1,1])])
    add("no-bid",books=[BOOK,(0,102_000_000),BOOK,BOOK])
    add("no-ask",books=[BOOK,(100_000_000,0),BOOK,BOOK])
    add("mid-one",books=[BOOK,(1,2),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("mid-two",books=[BOOK,(2,2),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("mid-three",books=[BOOK,(3,3),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("mid-five",books=[BOOK,(5,5),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("mid-199999",books=[BOOK,(199_999,199_999),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("mid-200000",books=[BOOK,(200_000,200_000),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("mid-max",books=[BOOK,(M,M),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("mid-max-zero-lots",books=[BOOK,(M,M),BOOK,BOOK])
    add("mid-2^60",books=[BOOK,(1<<60,1<<60),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("value-fits",books=[BOOK,(1<<60,1<<60),BOOK,BOOK],groups=[(1,[31_000_000])])
    add("value-wraps",books=[BOOK,(1<<60,1<<60),BOOK,BOOK],groups=[(1,[32_000_000])])
    add("wei-6",groups=[(3,[300_000,800_000])])
    add("decimals-equal",tokens=TOKS[:3]+[(4,4,[3])],groups=[(3,[2,3])])
    # chain 3: a value limit, 10^12 for token 1 and 3*10^11 for the others.
    # The amounts here exceed one size unit each, which 0x3bf6950 never
    # selects; the loop only reads their sum.
    for tok in (1,2):
        for px,tag in ((200_000_000,"small"),(3_999_600_000,"1e12-below"),(3_999_800_000,"1e12-at"),(4_000_000_000,"1e12-above"),
                       (1_199_960_000,"3e11-below"),(1_199_980_000,"3e11-at"),(1_200_000_000,"3e11-above")):
            for chain in (3,0,2):
                add("c%d-t%d-%s"%(chain,tok,tag),chain=chain,books=[BOOK,(px,px),(px,px),BOOK],groups=[(tok,[499_999_999,500_001])])
    # the pair search: first spot with quote token 0
    add("second-pair",tokens=[(0,8,[]),(2,8,[0,2]),(2,8,[2]),(0,6,[3])],quotes=[(0,5),(1,0),(1,0),(3,0)],books=[(1,1),(7,7),BOOK,BOOK],groups=[(1,[1_000_000])])
    add("no-usdc-pair",quotes=[(0,0),(1,5),(2,0),(3,0)],groups=[(1,[1_000_000])])
    add("no-spots",tokens=[(0,8,[]),(2,8,[]),(2,8,[2]),(0,6,[3])],groups=[(1,[1_000_000])])
    # several groups in token order: skipped ones are passed over
    add("skip-then-order",books=[BOOK,(0,1),BOOK,BOOK],groups=[(1,[1_000_000]),(2,[2_000_000])])
    add("zero-first",groups=[(1,[5]),(2,[2_000_000])])
    add("order-first",groups=[(1,[2_000_000]),(2,[5])])
    add("no-groups",groups=[])
    # panics (bounds checks)
    add("token-missing",groups=[(9,[1_000_000])])
    add("spot-missing",tokens=[(0,8,[]),(2,8,[7]),(2,8,[2]),(0,6,[3])],groups=[(1,[1_000_000])])
    add("book-missing",books=[BOOK],groups=[(1,[1_000_000])])
    return C


def fmt(case):
    return "\t".join([
        "%d"%case["chain"],
        ";".join("%d/%d/%s"%(sz,wei,"+".join(map(str,sp)) or "-") for sz,wei,sp in case["tokens"]),
        ";".join("%d/%d"%q for q in case["quotes"]),
        ";".join("%d/%d"%b for b in case["books"]) or "-",
        ";".join("%d=%s"%(t,"+".join(map(str,a)) or "-") for t,a in case["groups"]) or "-"])


def line(name,case,res):
    out,read=res
    return "%s\t%s\t%s\t%s"%(name,fmt(case),out,"+".join(map(str,read)) or "-")


def flip(va,image):
    b=image.blob[image.offset(va):image.offset(va)+2]
    return {va+1:b[1]^1} if b[0]==0x0f else {va:b[0]^1}

# (Jcc, case, expected): inverting the branch must change that case's line
CONTROLS=(
    (0x54ad254,"one-lot","differs"),          # jne: the group sum is not Some
    (0x54ad32f,"no-bid","differs"),           # jne: a side or the mid is zero
    (0x54ad452,"value-wraps","differs"),      # jo: px * size wraps
    (0x54ad463,"c3-t2-3e11-above","differs"), # jne: chain byte 3
    (0x54ad463,"c3-t2-3e11-at","same"),
    (0x54ad486,"c3-t1-1e12-above","differs"), # ja: value above the limit
    (0x54ad486,"c3-t1-1e12-at","differs"),
    (0x54ad48f,"zero-lots","differs"),        # je: zero lots
    (0x54ad48f,"no-groups","same"),
)


def main():
    image=x.load_image()
    C=cases(); byname=dict(C)
    lines=[line(n,c,run(image,c)) for n,c in C]
    text="".join(l+"\n" for l in lines)
    counts={}
    for l in lines:
        k=l.split("\t")[-2].split(" ")[0]; counts[k]=counts.get(k,0)+1
    print("cases %d outcomes %s"%(len(lines),sorted(counts.items())))
    for l in lines: print(l[:300])
    print("vectors sha256 %s"%hashlib.sha256(text.encode()).hexdigest())
    base_lines=dict(zip([n for n,_ in C],lines))
    for va,name,want in CONTROLS:
        got=line(name,byname[name],run(image,byname[name],flip(va,image)))
        res="same" if got==base_lines[name] else "differs"
        print("control %#x %s: %s (%s)"%(va,name,res,got.split("\t")[-2]))
        require(res==want,"control %#x on %s"%(va,name))
    if "--save" in sys.argv: VECTORS.write_text(text)
    if "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors match the saved file")


if __name__=="__main__":
    main()
