"""Spot orders with a builder fee through node #115's whole calls.

Extends the world of RE-006-i3915-spot-modify-whole-call. The placement
0x58fe4d0 takes the optional builder of its request at +0x18, as 0x58fc770
does (RE-006-i3915-builder-orders): shares Vec cap (2^63 = none), ptr, len,
fee, recipient. Added operation:

  builder <recipient|-> [<fee> <user>:<share>,...|-]

sets the builder of the following `place` operations. `modify` takes none.

After the `fill` lines of a placement come `paid <fill> <side> <carried> |
<paid>` lines, one per side with a builder: the one the side carries (+0xc0)
and the one in its fee record (+0x38, tag below 2; builder {shares cap, ptr,
len, amount, recipient} at +0x60). The state ends with one `fee <oid>
<recipient> <fee> <shares>` line per resting order with a builder, and one
`credit <user> <token> <amount>` line per row of the ledger that 0x3c1a250
adds to (fee tracker +0x138: ring of users, each a ring of tokens at +0x18).
Only `modify` settles its fills (0x593cad0), so only it adds credits.
Spot fee rates are the two words of RE-010-node115-spot-whole-call-fees."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-spot-modify-whole-call"))
import replay_spot_modify as sm
sp,r,x,require,LIMIT=sm.sp,sm.r,sm.x,sm.require,sm.LIMIT


class SpotBuilderWorld(sm.SpotModifyWorld):
    RATES=(0.0007,0.0004)

    def build(self,users,funds):
        super().build(users,funds); self.fee=None; self.paid=[]
        self.words(self.F+0x78,*map(x.to_bits,self.RATES))

    def place(self,user,side,px,lots,tif=2,reduce=0,client=None,priority=0,entry=None):
        m=self.memory
        R=self.zero(0x100); ROWS=self.zero(72); ARG=self.zero(0x60); EV=self.new(24); U=self.new(20,user)
        self.words(ROWS,int(lots!=0),lots,tif,0x200,px,0,side|(reduce<<8)|((client is not None)<<16))
        if client is not None: m.put_bytes(ROWS+51,client)
        self.words(ARG,0,8,0,LIMIT); self.words(ARG+0x50,(priority<<32)|int(priority!=0))
        if self.fee:
            who,fee,shares=self.fee; at=8
            if shares:
                at=self.zero(32*len(shares)); self.live[at]=32*len(shares)
            for i,(u,n) in enumerate(shares): self.words(at+32*i,n); m.put_bytes(at+32*i+8,u)
            self.words(ARG+0x18,len(shares),at,len(shares),fee); m.put_bytes(ARG+0x38,who)
        self.words(EV,0,8,0)
        self.call(entry or self.ENTRY,(R,self.B,ROWS,U,ARG,self.S,EV))
        return R,EV

    def builder(self,at):
        if self.q(at)==LIMIT: return None
        ptr,n=self.q(at+8),self.q(at+16)
        shares=",".join("%s:%d"%(self.name(self.b(ptr+32*i+8,20)),self.q(ptr+32*i)) for i in range(n)) or "-"
        return "%s %d %s"%(self.name(self.b(at+0x20,20)),self.q(at+0x18),shares)

    def fill_record(self,a):
        n=self.count; self.count+=1
        for k in range(2):
            p=a+0x128*k; require(self.q(p+0x38)<3,"fee record tag")
            asked=self.builder(p+0xc0); got=self.builder(p+0x60) if self.q(p+0x38)<2 else None
            if asked or got: self.paid.append("paid %d %d %s | %s"%(n,k,asked or "-",got or "-"))
        return super().fill_record(a)

    def state(self):
        out=super().state(); slab=self.q(self.B+0x88); rows=[]
        for i in range(self.q(self.B+0x90)):
            o=slab+0x110*i
            if self.q(o)!=2: rows.append((self.q(o+0xf0),self.builder(o+0x78)))
        self.fees=["fee %d %s"%v for v in sorted(v for v in rows if v[1])]
        for at in self.ring_rows(self.F+0x138,56):
            self.fees+=["credit %s %d %d"%(self.name(self.b(at,20)),self.q(e),self.q(e+8)) for e in self.ring_rows(at+0x18,16)]
        return out

    def transact(self,op):
        kind,*f=op.split()
        if kind=="builder":
            self.fee=None if f[0]=="-" else (r.USERS[f[0]],int(f[1]),
                [] if f[2]=="-" else [(r.USERS[u],int(n)) for u,n in (v.split(":") for v in f[2].split(","))])
            return []
        self.paid=[]; self.count=0; self.fees=[]
        out=super().transact(op)
        at=1+max((i for i,l in enumerate(out) if l.startswith("fill ")),default=0)
        return out[:at]+self.paid+out[at:]+self.fees


class SpotBuilderCopy(SpotBuilderWorld):
    """The same calls on the +0xb70 exchange copy: placement 0x58fabd0 and
    modify 0x555f0d0. The 0xb70 bytes that the copies skip hold 0xa5 and stop
    the run when read, except the five words that the journal of the modify
    copy tests against None (RE-006-i3915-modify-twin-sink)."""
    SHIFT=0xb70
    ENTRY=0x58fabd0
    MODIFY=0x555f0d0
    NONE_WORDS=(0x3b0,0x478,0x540,0x6d0,0x9f0)

    def build(self,users,funds):
        super().build(users,funds)
        lo=self.S+0x7c0; hi=lo+self.SHIFT; allowed={lo+o for o in self.NONE_WORDS}
        self.memory.put_bytes(lo,b"\xa5"*self.SHIFT)
        for at in allowed: self.words(at,LIMIT)
        read,bytes_at=self.memory.read,self.memory.bytes_at
        def guard(at,n):
            if at<hi and at+n>lo and not (at in allowed and n==8):
                raise x.Halt("read of skipped exchange bytes +%#x"%(at-self.S))
        self.memory.read=lambda at,n: (guard(at,n),read(at,n))[1]
        self.memory.bytes_at=lambda at,n: (guard(at,n),bytes_at(at,n))[1]


def header(name,users,funds,rates):
    return sp.header(name,users,funds)+" rates=%016x,%016x,0"%tuple(map(x.to_bits,rates))


def run(image,case,patches=None,kind=SpotBuilderWorld):
    name,users,funds,rates,ops=case
    w=kind(image,patches); w.RATES=rates
    w.build([r.USERS[c] for c in users],[funds.get(c,(sp.FUNDS,sp.FUNDS)) for c in users])
    lines=[header(name,users,funds,rates)]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines
