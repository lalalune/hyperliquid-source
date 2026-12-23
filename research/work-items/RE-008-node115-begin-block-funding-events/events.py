"""MIT. RE-008-node115-begin-block-funding-events: node #115 0x51fc8f0, the
call after each settlement in begin_block 0x54a9c70 (0x54aa26d), run whole
in tools/x86_115.py on a synthetic state. The payment records the
settlement returns are converted by 0x5960e20 and handed to the event
recorder 0x51ca4e0, which is cut at its entry. Vectors are consumed by
src/exchange/tests/funding_events_115.rs.

  --save / --check   write or compare the vectors
  --controls         jump inversions that must change the result
"""
import hashlib,random,struct,sys
from pathlib import Path

HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"tools")); sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import x86_115 as x
import replay as r

DIGEST="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY=0x51fc8f0; SEND=0x51ca4e0; CLOCK=0x1629690; PANIC=0x59610b1
VECTORS=ROOT/"src/exchange/tests/data/funding_events_115.tsv"
MIN=1<<63; M=(1<<64)-1
CLOCK_BYTES=bytes(range(0x31,0x3d))      # what the stubbed clock 0x1629690 returns
TIME=bytes(range(0x51,0x5d))             # the 12-byte time argument (rsi)


class Stop(Exception):
    pass


def require(ok,what):
    if not ok: raise AssertionError(what)


def bits(v): return struct.unpack("<Q",struct.pack("<d",v))[0]


class Events(r.World):
    def step(self,row):
        if row.va==SEND:
            c=self.regs
            self.sent.append(dict(byte=c[x.RSI]&255,first=self.b(c[x.RDX],12),
                                  record=self.b(c[x.RCX],0xf8),header=self.b(c[x.R8],24)))
            return self.pop()
        if row.va==CLOCK:
            self.memory.put_bytes(self.regs[x.RDI],CLOCK_BYTES); self.clocks+=1
            return self.pop()
        if row.va==PANIC: raise Stop
        return super().step(row)


def run(image,case,patches=None):
    dex,universe,records,sink=case
    w=Events(image,patches); w.sent=[]; w.clocks=0
    X=w.zero(0xb70)
    w.words(X+0x9f0,MIN)                       # optional consumer 0x50fde50: absent
    w.words(X+0x798,0 if sink else MIN)        # event sink present or absent
    w.memory.write(X+0xb68,1,0x7b)
    w.memory.put_bytes(X+0xb50,bytes(range(0x61,0x79)))
    META=w.zero(32*max(1,len(universe)))
    for i,(name,dec) in enumerate(universe):
        p=w.new(max(1,len(name)),name.encode() or b"\0"); w.live[p]=max(1,len(name))
        w.words(META+32*i,len(name),p,len(name)); w.memory.write(META+32*i+0x1d,1,dec)
    CH=w.zero(0x60); w.words(CH,len(universe),META,len(universe)); w.words(CH+0x50,dex)
    n=len(records); V=w.V=w.zero(72*max(1,n)); w.live[V]=72*max(1,n)
    for i,(asset,pay,size,rate,notional,user) in enumerate(records):
        a=V+72*i
        w.words(a,asset,pay,size,rate,notional)
        w.memory.put_bytes(a+40,user); w.memory.put_bytes(a+60,TIME)
    VEC=w.zero(24); w.words(VEC,max(1,n) if n else 0,V,n)
    if not n: w.live.pop(V)
    T=w.zero(16); w.memory.put_bytes(T,TIME)
    try: w.call(ENTRY,(X,T,VEC,CH))
    except Stop: return "panic",w
    return "ok",w


def out(status,w,case):
    if status=="panic": return "panic"
    if not w.sent:
        # No event: the record vector must have been freed (if allocated).
        return "none " + ("kept" if w.V in w.live else "freed")
    require(len(w.sent)==1 and w.clocks==1,"one send")
    s=w.sent[0]; rec=s["record"]
    require(s["byte"]==0x7b and s["first"]==CLOCK_BYTES and s["header"]==bytes(range(0x61,0x79)),"send arguments")
    require(rec[0xc8:0xe8]==bytes(32) and rec[0xe8:0xf4]==TIME,"hash and time")
    tag,cap,ptr,n=struct.unpack_from("<QQQQ",rec,0)
    rows=[]
    for i in range(n):
        a=ptr+72*i
        ncap,nptr,nlen=w.q(a),w.q(a+8),w.q(a+16)
        name=w.b(nptr,nlen) if nlen else b""
        rows.append(f"{name.hex() or '-'}:{w.q(a+24):016x}:{w.q(a+32):016x}:{w.q(a+40):016x}:{w.b(a+48,20).hex()}")
    return f"tag {tag-MIN} " + (";".join(rows) or "-")


def line(case,result):
    dex,universe,records,sink=case
    u=",".join(f"{n.encode().hex() or '-'}:{d}" for n,d in universe) or "-"
    rs=";".join(f"{a}:{p&M:x}:{s&M:x}:{rt:016x}:{nt&M:x}:{us.hex()}" for a,p,s,rt,nt,us in records) or "-"
    return f"{dex} {u} {int(sink)} {rs} => {result}"


def cases():
    rng=random.Random(0x51fc8f0)
    names=[("BTC",5),("ETH",4),("",0),("HYPE",2),("X",11)]
    rates=[bits(v) for v in (0.0,-0.0,1e-4,-3.5e-5,float("inf"),float("nan"),1e300)]+[0x7ff8dead00000001]
    ints=[0,1,-1,7,-12345678,10**12,-(10**12),(1<<63)-1,-(1<<63)]
    def user(): return bytes([rng.randrange(256)])*20
    # named
    yield 0,names,[],True
    yield 0,names,[(0,100,3,rates[2],5,user())],True
    yield 0,names,[(0,100,3,rates[2],5,user())],False
    yield 1,names,[(10001,-2500000,-40000,rates[3],9,user()),(10003,1,0,rates[0],0,user())],True
    yield 0,names,[(2,5,0,rates[1],0,user())],True              # empty name
    yield 0,names,[(7,5,0,rates[1],0,user())],True              # index past the universe, size 0
    yield 0,names,[(10002,5,0,rates[1],0,user())],True          # other dex, size 0
    yield 0,names,[(7,5,1,rates[1],0,user())],True              # index past the universe, size 1
    yield 1,names,[(2,5,4,rates[1],0,user())],True              # other dex, size 4
    yield 0,[],[(0,1,0,rates[0],0,user())],True                 # empty universe
    for _ in range(40):
        dex=rng.choice((0,1)); u=names[:rng.randrange(1,6)]
        recs=[]
        for _ in range(rng.randrange(0,6)):
            local=rng.randrange(0,7); other=rng.random()<0.15
            asset=(1-dex if other else dex)*10000+local
            valid=not other and local<len(u)
            size=rng.choice(ints) if valid or rng.random()<0.1 else 0
            recs.append((asset,rng.choice(ints),size,rng.choice(rates),rng.choice(ints),user()))
        yield dex,u,recs,rng.random()<0.85


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==DIGEST,"node #115")
    every=list(cases())
    lines=[line(c,out(*run(image,c),c)) for c in every]
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    kinds={}
    for l in lines:
        k=l.split("=> ")[1].split()[0]; kinds[k]=kinds.get(k,0)+1
    nrows=sum(len(l.split("=> tag ")[1].split()[1].split(";")) for l in lines if "=> tag " in l and not l.endswith(" -"))
    print(f"cases {len(lines)} rows {nrows} results",
          " ".join(f"{k}:{v}" for k,v in sorted(kinds.items())))
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())
    if "--controls" in sys.argv:
        from verify import inverted
        for at,what in CONTROLS:
            changed=0
            for c,l in zip(every[:10],lines[:10]):
                try: got=line(c,out(*run(image,c,inverted(image,at)),c))
                except Exception as e: got=type(e).__name__
                changed+=got!=l
            print(f"control {at:#x} {what}: {changed}/10 named cases change")


CONTROLS=((0x51fc977,"jne sink word +0x798 is not 1<<63"),
          (0x5960f65,"jne dex of the record differs"),
          (0x5960fa1,"je empty coin name"),
          (0x5961035,"je size 0 (no lookup)"))

if __name__=="__main__":
    main()
