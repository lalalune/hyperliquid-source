"""RE-010 spot whole call. Runs node #115's spot placement 0x58fe4d0 (engine
0x5905cf0) whole in tools/x86_115.py, on persistent state that only the
target writes, and prints one block of lines per operation: the reply, each
fill, the book (next ID, last trade price, total, levels with FIFOs and
client-ID entries), open-order counts and every spot balance. The world is
the perpetual one of RE-006-node115-whole-match-call plus the spot fields at
exchange +0x90 (pairs, tokens), +0x378 (quote halts) and +0x3f0 (users).

  python3 -B research/work-items/RE-010-node115-spot-whole-call/spot_replay.py [--save] [--check]
"""
import hashlib,random,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import replay as r
from replay import x,require,LIMIT

ENTRY=0x58fe4d0
VECTORS=ROOT/"src/exchange/tests/data/spot_call_115.tsv"
FUNDS=10**12


class Spot(r.World):
    ENTRY=ENTRY

    def build(self,users,funds):
        """funds: per user (quote total, base total)."""
        super().build(users)
        m=self.memory; put=self.words; S=self.S
        PAIRS=self.zero(32); put(PAIRS,1,0)                       # base token 1, quote token 0
        META=self.zero(0x158*2)
        put(META+0x38,self.new(4,b"USDC"),4)
        m.put_bytes(META+0x48,bytes((8,8))); m.put_bytes(META+0x158+0x48,bytes((2,8)))
        put(S+0x90,1,PAIRS,1,2,META,2)
        HALT=self.zero(16); put(S+0x378,1,HALT,0,1); put(HALT,0,0)  # quote 0 present, not halted
        US=self.zero(0x70*len(users)); keys=[]
        for i,u in enumerate(users):
            a=US+0x70*i; C=self.zero(32*4)
            put(a,4,C,0,2); put(C,0,funds[i][0],0,0,1,funds[i][1],0,0)
            m.put_bytes(a+0x58,u); keys.append(a+0x58); self.live[C]=32*4
        self.live[US]=0x70*len(users)
        self.fill_index(S+0x3f0,US,0x70,keys,0x4717440)

    def balances(self):
        out=[]
        for a in sorted(self.index_rows(self.S+0x3f0,0x70),key=lambda a:self.b(a+0x58,20)):
            cap,ptr,head,n=(self.q(a+8*i) for i in range(4)); require(cap!=LIMIT and n<=cap,"balance ring")
            rows=sorted((self.q(e),self.q(e+8),self.q(e+16),self.q(e+24)) for e in (ptr+32*((head+i)%cap) for i in range(n)))
            out+=["balance %s %d %d %d %d"%(self.name(self.b(a+0x58,20)),*row) for row in rows]
        return out

    def fill_record(self,a):
        sides=[]
        for k in range(2):
            p=a+0x128*k
            require(self.q(p+0x28)==0,"fill builder")
            cloid=self.b(p+0x115,16).hex() if self.u(p+0x114,1) else "-"
            sides.append("%s %d %s %d %d"%(self.name(self.b(p+0x100,20)),self.q(p+0xf8),cloid,self.q(p+8),self.q(p+16)))
        require(self.q(a+0x258)==0,"pair index")
        return "fill %s %s %d %d %d %s %d"%(*sides,self.q(a+0x250),self.q(a+0x260),self.q(a+0x268),
            "/".join(str(self.u(a+0x278+4*i,4)) for i in range(3)),self.u(a+0x284,1))

    def transact(self,op):
        kind,*f=op.split()
        if kind=="clock":
            self.clock(int(f[0]),int(f[1])); return []
        side,px,lots,tif=map(int,f[1:5]); cloid=None if f[5]=="-" else bytes.fromhex(f[5])
        R,EV=self.place(r.USERS[f[0]],side,px,lots,tif,0,cloid,0)
        if self.q(R)==LIMIT:
            tag=self.q(R+8)
            if tag>>63:
                code=tag^LIMIT
                out=["reply reason %d%s"%(code," %016x %016x"%(self.q(R+16),self.q(R+24)) if code==6 else "")]
            else:
                require(tag==4 and self.b(self.q(R+16),self.q(R+24))==b"USDC","error tag")
                out=["reply minimum USDC %016x"%self.q(R+32)]
        else:
            out=["reply ok %d %d"%(self.q(R+0x38),self.u(R+0x51,1))]
            out+=[self.fill_record(self.q(R+8)+0x288*j) for j in range(self.q(R+16))]
        out+=[l for l in self.state() if l.split()[0] in ("book","level","client")]
        out+=["orders %s %d"%(self.name(self.b(a+0x48,20)),self.q(a+0x28))
              for a in sorted(self.index_rows(self.S+self.field(0x968),0x60),key=lambda a:self.b(a+0x48,20)) if self.q(a+0x28)]
        return out+self.balances()


class SpotCopy(Spot):
    """The second wrapper 0x58fabd0 (engine 0x590da50) reads exchange fields
    from 0x7c0 up at +0xb70. Those fields are placed there and the 0xb70 bytes
    they skip are filled with 0xa5; any read of them stops the run."""
    SHIFT=0xb70
    ENTRY=0x58fabd0

    def build(self,*a,**k):
        super().build(*a,**k)
        lo,hi=self.S+0x7c0,self.S+0x7c0+self.SHIFT
        self.memory.put_bytes(lo,b"\xa5"*(hi-lo))
        read,bytes_at=self.memory.read,self.memory.bytes_at
        def guard(at,n):
            if at<hi and at+n>lo: raise x.Halt("read of skipped exchange bytes +%#x"%(at-self.S))
        self.memory.read=lambda at,n: (guard(at,n),read(at,n))[1]
        self.memory.bytes_at=lambda at,n: (guard(at,n),bytes_at(at,n))[1]


def o(u,side,px,lots,tif=2,cid="-"): return f"place {u} {side} {px} {lots} {tif} {cid}"
CID="0707070707070707070707070707070"


def directed():
    yield "rest_both_sides","AB",{},[o("A",0,49000,40000),o("B",1,51000,40000)]
    yield "maker_partial","AB",{},[o("A",0,50000,40000),o("B",1,50000,20000)]
    yield "maker_full","AB",{},[o("A",0,50000,20000),o("B",1,50000,20000)]
    yield "taker_rests","AB",{},[o("A",1,50000,20000),o("B",0,50000,40000)]
    yield "sweep_two_levels","AB",{},[o("A",0,50000,20000),o("A",0,50100,20000),o("B",1,49900,50000)]
    yield "price_improvement","AB",{},[o("A",1,49000,30000),o("B",0,52000,30000)]
    yield "time_priority","ABC",{},[o("A",0,50000,20000),o("B",0,50000,20000),o("C",1,50000,30000)]
    yield "ioc","AB",{},[o("A",0,50000,20000,1),o("B",1,50000,30000),o("A",0,50000,40000,1)]
    yield "alo","AB",{},[o("A",0,50000,20000,0),o("B",1,50000,20000,0),o("B",1,50100,20000,0)]
    yield "minimum_notional","AB",{},[o("A",0,50000,19999),o("A",0,50000,20000),o("B",1,50000,10000)]
    yield "self_trade","AB",{},[o("A",0,50000,20000),o("A",1,50000,30000),o("B",1,50000,20000)]
    yield "short_quote","AB",{"A":(999_999_999,FUNDS)},[o("A",0,50000,20000),o("A",0,50000,19999),o("B",1,50000,20000)]
    yield "short_base","AB",{"B":(FUNDS,19_999_999_999)},[o("B",1,50000,20000),o("A",0,50000,20000)]
    yield "client_ids","AB",{},[o("A",0,50000,20000,2,CID+"1"),o("A",0,49000,20000,2,CID+"2"),o("B",1,50000,20000,2,CID+"3")]
    yield "clock","AB",{},[o("A",0,50000,20000),"clock 30 5",o("B",1,50000,30000)]


def random_sequences(count=20,seed=0x5905cf0):
    rng=random.Random(seed)
    for n in range(count):
        ops=[]
        for _ in range(rng.randrange(4,12)):
            u=rng.choice("ABC"); side=rng.randrange(2)
            ops.append(o(u,side,rng.choice((49800,49900,50000,50100,50200)),rng.choice((20000,25000,40000,60000)),rng.choice((2,2,2,1,0))))
        yield f"random_{n}","ABC",{},ops


def scenarios(): return [*directed(),*random_sequences()]


def header(name,users,funds):
    extra=" ".join(f"{k}={q},{b}" for k,(q,b) in sorted(funds.items()))
    return f"scenario {name} {users} {FUNDS}"+(" "+extra if extra else "")


def run(image,case,patches=None,kind=None):
    name,users,funds,ops=case
    w=(kind or Spot)(image,patches)
    w.build([r.USERS[c] for c in users],[funds.get(c,(FUNDS,FUNDS)) for c in users])
    lines=[header(name,users,funds)]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def sweep(image,base):
    """Invert every conditional jump of the wrapper and the engine that the
    sequences execute, one at a time; rerun all sequences until one differs."""
    import json
    sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
    from verify import inverted
    cases=scenarios(); executed=set()
    for case in cases: executed|=set(run(image,case)[0].cache)
    rows={}
    for f in (ENTRY,0x5905cf0):
        start,end=image.fde(f)
        jumps=sorted(a for a in executed if start<=a<end and (0x70<=image.blob[image.offset(a)]<=0x7f or
                     (image.blob[image.offset(a)]==0x0f and 0x80<=image.blob[image.offset(a)+1]<=0x8f)))
        result={}
        for a in jumps:
            result[hex(a)]=None
            for case,want in zip(cases,base):
                try: got=run(image,case,inverted(image,a))[1]
                except Exception: result[hex(a)]="stops "+case[0]; break
                if got!=want: result[hex(a)]="differs "+case[0]; break
        rows[hex(f)]=dict(jumps=len(jumps),differs=sum(1 for v in result.values() if v and v.startswith("differs")),
                          stops=sum(1 for v in result.values() if v and v.startswith("stops")),
                          unchanged=sorted(a for a,v in result.items() if v is None))
        print(hex(f),{k:v for k,v in rows[hex(f)].items() if k!="unchanged"},flush=True)
    (HERE/"records.json").write_text(json.dumps(dict(sweep=rows),indent=1, sort_keys=True)+"\n")


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301","node #115")
    lines=[]; hit=set(); steps=0; ops=0; blocks=[]
    for case in scenarios():
        w,got=run(image,case); lines+=got; blocks.append(got); hit|=w.real.hit; ops+=len(case[3])
        steps+=w.steps
    text="\n".join(lines)+"\n"
    digest=hashlib.sha256(text.encode()).hexdigest()
    summary=[f"sequences {len(scenarios())} operations {ops} lines {len(lines)}",
             f"instructions {steps} functions {len(hit)} copy engine 0x590da50 executed {0x590da50 in hit} perp engine 0x5901dd0 executed {0x5901dd0 in hit}",
             "vectors sha256 "+digest]
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    print("\n".join(summary))
    if "--copy" in sys.argv:
        same=0; hit=set()
        for case,want in zip(scenarios(),blocks):
            w,got=run(image,case,kind=SpotCopy); hit|=w.real.hit
            if got==want: same+=1
            else: print("copy differs",case[0])
        class Unshifted(Spot): ENTRY=SpotCopy.ENTRY
        case=[c for c in scenarios() if c[0]=="maker_partial"][0]
        try: outcome="same" if run(image,case,kind=Unshifted)[1]==blocks[1] else "differs"
        except Exception as e: outcome="stops "+repr(e.__cause__ or e)[:100]
        print("control 0x58fabd0 with fields at the original offsets, maker_partial:",outcome)
        print(f"copy 0x58fabd0: sequences {len(blocks)} same {same}; engine 0x590da50 executed {0x590da50 in hit}, 0x5905cf0 executed {0x5905cf0 in hit}")
    if "--sweep" in sys.argv: sweep(image,blocks)


if __name__=="__main__":
    main()
