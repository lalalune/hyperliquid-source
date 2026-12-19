"""RE-008 #3919 begin_block spot step: the per-user dust selection 0x38d9ee0.

begin_block 0x54a9c70 calls 0x3bf6950 (the spot period step) when the gate of
RE-008-node115-begin-block-spot-period-gate is due. 0x3bf6950 clones the spot
meta, then collects over the spot user states (0x3c6e0e0 -> 0x3d9d790 ->
0x3ec0620 -> 0x3915260) the Some results of 0x38d9ee0, called per 0x70-byte
user row as 0x38d9ee0(out, &env, &user, &balances) with env = (spot
clearinghouse, &meta clone, exchange + 0x4648, &chain byte, &now).

This runs 0x38d9ee0 itself in tools/x86_115.py (through the RE-006 whole-call
World: every function start is followed, the allocator, memcpy and memcmp are
served by the World) on constructed inputs. Served by stubs and logged:
  0x46dfb90  best prices of both sides of a book (RE-006-best-price-22f6370);
             returns the case's (bid, ask) for the book it is given
  0x1680c10, 0x1680cbf, 0x1680e80  the panic entries (Location logged)
Everything else, including the value conversion 0x434f660, chrono's
0x15ed960 / 0x162a9a0 / 0x16290d0 and the L1Map insert 0x3ce4890, runs.

Each line: name, case inputs, the outcome (none / dust token:amount,... /
panic file:line) and the books whose prices were read.

  python3 -B research/work-items/RE-008-node115-begin-block-spot-dust-select/verify.py [--save|--check]
"""
import hashlib,struct,sys,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import replay as r
from replay import x,require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_spot_dust_select_115.tsv"
SELECT=0x38d9ee0
BEST=0x46dfb90
PANICS={0x1680c10:"rdi",0x1680cbf:"rdx",0x1680e80:"rdx"}
NONE_TAG=0x8000000000000001
LARGE=0x8000000000000000
TOKEN_ROW,BOOK_ROW=0x158,0x120
M=(1<<64)-1


class Panic(Exception):
    pass


class Dust(r.World):
    def __init__(s,image,patches=None):
        super().__init__(image,patches)
        s.books=[]; s.read=[]; s.panic=None
        s.calls[BEST]=s.best
        for a in PANICS: s.slots[a]=s.calls[a]=s.panicked(a)
        s.real=r.Real(image,s.slots.keys()|s.calls.keys())
        s.top=r.THREAD+0x1000
        s.site=None
    def step(s,row):
        if row.op in ("call","calli"): s.site=row.va
        return super().step(row)
    def best(s,c):
        side=c.regs[x.RSI]-0xa8; i=(side-s.book_base)//BOOK_ROW
        require(side==s.book_base+i*BOOK_ROW and 0<=i<len(s.books),"book side pointer")
        s.read.append(i); bid,ask=s.books[i]
        s.words(c.regs[x.RDI],bid,ask); c.regs[x.RAX]=c.regs[x.RDI]
    def panicked(s,a):
        def f(c):
            loc=c.regs[x.RDI if PANICS[a]=="rdi" else x.RDX]
            n=c.memory.read(loc+8,8); p=c.memory.read(loc,8)
            line=c.memory.read(loc+16,4)
            s.panic="%s:%d@%x"%(c.memory.bytes_at(p,n).decode().rsplit("/",1)[-1],line,s.image.fde(s.site)[0])
            raise Panic
        return f


def build(w,case):
    S=w.zero(0x600)
    if case.get("native") is not None: w.memory.write(S,4,1); w.words(S+8,case["native"])
    opted=sorted(case.get("opted",[]))
    if opted:
        node=w.zero(0x148)
        for i,u in enumerate(opted): w.memory.put_bytes(node+8+20*i,u)
        w.memory.write(node+0xe6,2,len(opted))
        w.words(S+0x5c8,node,0,len(opted))
    toks=case["tokens"]
    T=w.zero(TOKEN_ROW*max(1,len(toks)))
    for i,(sz,wei,spots,dep) in enumerate(toks):
        a=T+TOKEN_ROW*i
        w.memory.write(a+0x48,1,sz); w.memory.write(a+0x49,1,wei)
        sp=w.zero(8*max(1,len(spots))); w.words(sp,*spots)
        w.words(a+0x50,len(spots),sp,len(spots))
        w.memory.put_bytes(a+0x120,struct.pack("<3I",*dep))
    U=w.zero(32*max(1,len(case["quotes"])))
    for i,q in enumerate(case["quotes"]): w.words(U+32*i,i+1,q)
    META=w.zero(0x40); w.words(META,len(case["quotes"]),U,len(case["quotes"]),len(toks),T,len(toks))
    w.books=case["books"]
    BK=w.zero(BOOK_ROW*max(1,len(w.books))); w.book_base=BK
    HOLD=w.zero(0x20); w.words(HOLD,len(w.books),BK,len(w.books))
    chain=w.zero(8); w.memory.write(chain,1,case["chain"])
    now=w.zero(16); w.memory.put_bytes(now,struct.pack("<3I",*case["now"]))
    env=w.zero(0x28); w.words(env,S,META,HOLD,chain,now)
    user=w.new(20,case["user"])
    row=w.zero(0x70)
    bal=case["balances"]; form=case.get("form","small")
    if form=="large":
        leaf=w.zero(0x170)
        for i,(t,tot,hold) in enumerate(bal):
            w.words(leaf+8+8*i,t); w.words(leaf+0x60+24*i,tot,hold,0)
        w.memory.write(leaf+0x16a,2,len(bal))
        w.words(row,LARGE,leaf,0,len(bal))
    else:
        cap,head=(len(bal)+1,len(bal)) if form=="wrap" else (max(len(bal),1),0)
        buf=w.zero(32*cap)
        for i,(t,tot,hold) in enumerate(bal):
            w.words(buf+32*((head+i)%cap),t,tot,hold,0)
        w.words(row,cap,buf,head,len(bal))
    w.memory.put_bytes(row+0x58,case["user"])
    out=w.new(0x38,bytes([0xa5])*0x38)
    return out,env,user,row


def run(image,case,patches=None):
    w=Dust(image,patches)
    out,env,user,row=build(w,case)
    try:
        w.call(SELECT,(out,env,user,row))
    except Panic:
        return "panic "+w.panic,w.read
    tag=w.q(out+0x18)
    if tag==NONE_TAG: return "none",w.read
    require(w.memory.bytes_at(out,20)==case["user"],"user copied to the result")
    require(tag!=LARGE,"small result map")
    cap,buf,head,n=(w.q(out+0x18+8*i) for i in range(4))
    rows=[]
    for i in range(n):
        a=buf+16*((head+i)%cap); rows.append("%d:%d"%(w.q(a),w.q(a+8)))
    return "dust "+",".join(rows),w.read


# ---------------------------------------------------------------- cases
A=bytes([0x91])*20
ZERO,EE,FE=bytes(20),b"\xee"*20,b"\xfe"*20
NOW=(0xfd0016,25,0)                   # 2024-01-01 00:00:25
DEP=(0xfd0016,25,0)                   # deployed at the same instant
OLD=(0xfce01d,25,0)                   # 2023-01-01 00:00:25

def base(**k):
    c=dict(user=A,chain=3,now=NOW,native=None,opted=[],
           tokens=[(0,8,[],DEP),(2,8,[0],DEP),(0,6,[1],DEP)],
           quotes=[0,0],books=[(100_000_000,102_000_000),(50,52)],
           balances=[(1,5000,0)])
    c.update(k); return c

def cases():
    C=[]
    def add(name,**k): C.append((name,base(**k)))
    add("dust-one")
    add("zero-user",user=ZERO)
    add("ee-user",user=EE)
    add("fe-user",user=FE)
    add("opted-out",opted=[A])
    add("opted-other",opted=[bytes([0x90])*20,bytes([0x92])*20])
    add("opted-near",opted=[A[:19]+b"\x92"])
    add("native-skip",native=1)
    add("native-other",native=2)
    add("total-zero",balances=[(1,0,0)])
    add("total-at-factor",balances=[(1,1_000_000,0)])
    add("total-at-factor-cheap",balances=[(1,1_000_000,0)],books=[(50,52),(50,52)])
    add("total-below-factor",balances=[(1,999_999,0)])
    add("held",balances=[(1,5000,1)])
    add("held-overflow",balances=[(1,5000,M)])
    add("no-usdc-pair",quotes=[7,0],tokens=[(0,8,[],DEP),(2,8,[0],DEP),(0,6,[1],DEP)])
    add("second-pair",quotes=[7,0],tokens=[(0,8,[],DEP),(2,8,[0,1],DEP),(0,6,[1],DEP)])
    add("no-spots",tokens=[(0,8,[],DEP),(2,8,[],DEP),(0,6,[1],DEP)])
    add("no-bid",books=[(0,102_000_000),(50,52)])
    add("no-ask",books=[(100_000_000,0),(50,52)])
    add("mid-odd",books=[(1,2),(50,52)])
    add("mid-max",books=[(M,M-1),(50,52)])
    add("value-at-1e8",balances=[(1,500_000,0)],books=[(200_000_000,200_000_000),(50,52)])
    add("value-above-1e8",balances=[(1,500_000,0)],books=[(200_000_002,200_000_002),(50,52)])
    add("value-overflow",balances=[(1,999_999,0)],books=[(M//10,M//10),(50,52)])
    add("token-missing",balances=[(5,1,0)])
    add("spot-missing",tokens=[(0,8,[],DEP),(2,8,[4],DEP),(0,6,[1],DEP)])
    add("book-missing",books=[])
    add("wei-below-sz",tokens=[(0,8,[],DEP),(9,8,[0],DEP),(0,6,[1],DEP)])
    add("token0-wei-below-sz",tokens=[(9,8,[0],DEP),(2,8,[0],DEP)],balances=[(0,5,0)])
    add("token0-dust",tokens=[(0,8,[0],DEP),(2,8,[0],DEP)],balances=[(0,5,0)])
    add("decimals-19",tokens=[(0,8,[],DEP),(0,19,[0],DEP),(0,6,[1],DEP)],balances=[(1,7,0)])
    add("decimals-20",tokens=[(0,8,[],DEP),(0,20,[0],DEP),(0,6,[1],DEP)],balances=[(1,7,0)])
    add("token0-decimals-20",tokens=[(0,20,[0],DEP)],balances=[(0,7,0)])
    add("decimals-equal",tokens=[(0,8,[],DEP),(4,4,[0],DEP),(0,6,[1],DEP)],balances=[(1,1,0)])
    add("two-dust",balances=[(1,5000,0),(2,10,0)])
    add("mixed",balances=[(1,5000,0),(2,10,3),(1+1,0,0)][:2]+[(0,0,0)],tokens=[(0,8,[1],DEP),(2,8,[0],DEP),(0,6,[1],DEP)])
    add("wrap",form="wrap",balances=[(1,5000,0),(2,10,0)])
    add("large",form="large",balances=[(1,5000,0),(2,10,0)])
    add("empty",balances=[])
    # testnet thresholds: 1e9 before deployed + 14 days, 1e11 from then on
    for name,dep,now in (("new-token",DEP,NOW),("old-token",OLD,NOW),
                         ("day14-after-1ns",(0xfd0016,24,999_999_999),(0xfd00f6,25,0)),
                         ("day14-exact",(0xfd0016,25,0),(0xfd00f6,25,0)),
                         ("day14-before-1ns",(0xfd0016,25,1),(0xfd00f6,25,0)),
                         ("day14-before-1s",(0xfd0016,26,0),(0xfd00f6,25,0)),
                         ("day13",(0xfd0016,25,0),(0xfd00e6,25,0)),
                         ("max-deploy",(0x7fffd6de,86399,0),NOW),
                         ("leap-deploy",(0xfd0016,59,1_500_000_000),(0xfd00f6,59,0))):
        for px,tag in ((100_000_000,"1e8"),(1_000_000_000,"1e9"),(100_000_000_000,"1e11"),(100_002_000_000,"1.00002e11")):
            for chain in (2,3,0):
                add("c%d-%s-%s"%(chain,name,tag),chain=chain,now=now,
                    tokens=[(0,8,[],DEP),(2,8,[0],DEP),(0,6,[0],dep)],quotes=[0,0],
                    books=[(px,px),(50,52)],balances=[(2,999_999,0)])
    return C


def fmt(case):
    t=";".join("%d/%d/%s/%x.%d.%d"%(sz,wei,"+".join(map(str,sp)),*dep) for sz,wei,sp,dep in case["tokens"])
    return "\t".join([
        case["user"].hex(),"%d"%case["chain"],"%x.%d.%d"%case["now"],
        "-" if case["native"] is None else "%d"%case["native"],
        "+".join(u.hex() for u in case["opted"]) or "-",
        t or "-","+".join(map(str,case["quotes"])) or "-",
        "+".join("%d/%d"%b for b in case["books"]) or "-",
        "+".join("%d/%d/%d"%b for b in case["balances"]) or "-",
        case.get("form","small")])


def line(name,case,res):
    out,read=res
    return "%s\t%s\t%s\t%s"%(name,fmt(case),out,"+".join(map(str,read)) or "-")


def flip(va,image):
    """Invert the Jcc at va (rel8 7x or rel32 0f 8x)."""
    b=image.blob[image.offset(va):image.offset(va)+2]
    return {va+1:b[1]^1} if b[0]==0x0f else {va:b[0]^1}

# (Jcc, case, expected): inverting the branch must change that case's line
CONTROLS=(
    (0x38d9f2b,"zero-user","differs"),          # je: user == 0
    (0x38da3fa,"native-skip","differs"),        # jne: native token tag
    (0x38da4de,"no-bid","differs"),             # jne: a side without a price
    (0x38da551,"c3-new-token-1e9","differs"),   # jne: chain byte 2
    (0x38da786,"c2-day14-before-1ns-1e11","differs"),  # jne: dates equal
    (0x38da7b5,"total-zero","differs"),         # je: total == 0
    (0x38da7c8,"total-at-factor-cheap","differs"),    # jae: total >= 10^(wei-sz)
    (0x38da7d1,"value-above-1e8","differs"),    # ja: value > threshold
    (0x38da7ed,"held-overflow","differs"),      # jb: hold + total wraps
    (0x38da551,"c3-new-token-1e8","same"),      # below both thresholds
)


def main():
    image=x.load_image()
    w=r.World(image)
    for days,date in ((-365,OLD[0]),(14,0xfd00f6),(13,0xfd00e6)):
        require(w.call(0x16290d0,(NOW[0],days&0xffffffff))&0xffffffff==date,"packed date %+d days"%days)
    C=cases(); byname=dict(C)
    lines=[line(n,c,run(image,c)) for n,c in C]
    text="".join(l+"\n" for l in lines)
    counts={}
    for l in lines:
        k=l.split("\t")[-2].split(" ")[0]; counts[k]=counts.get(k,0)+1
    print("cases %d outcomes %s"%(len(lines),sorted(counts.items())))
    for l in lines: print(l)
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
