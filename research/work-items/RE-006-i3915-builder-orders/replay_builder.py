"""Orders with a builder fee through node #115's perpetual book calls.

Extends the world of RE-006-i3915-trailing-activation. The placement
0x58fc770 takes an optional builder in its request (+0x18: shares Vec cap
(2^63 = none), ptr, len, fee, recipient [u8;20]). Added operations:

  builder <recipient|-> [<fee> <user>:<share>,...|-]

sets the builder that the following `place` operations carry (`-`: none), and
`place` accepts a trigger order, its TIF field written `t<trigger>/<market>/<kind>`
as in RE-006-i3915-trigger-modify. The prepared 72-byte row then holds the
trigger price at +0x10 and the market and kind bytes at +0x18 and +0x19 (kind
2: limit). `modify` and `activate` take no builder of their own.

After the `fill` lines of a reply come `paid <fill> <side> <carried> | <paid>`
lines, one per fill side with a builder: the builder the side carries (side
+0xb8) and the one in its fee record (side +0x30, tag below 2; builder {shares
cap, ptr, len, amount, recipient} at +0x28). Both print as recipient, fee or
amount, shares. The state ends with one `fee <oid> <recipient> <fee> <shares>`
line per live or stored order that carries a builder (Core +0x58)."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-trailing-activation"))
import replay_trailing as rt
r,x,require=rt.r,rt.x,rt.require
spec=rt.ra.rt.trigger_spec
LIMIT=r.LIMIT


class BuilderWorld(rt.TrailingWorld):
    def build(self,users,**k):
        super().build(users,**k); self.fee=None; self.sides={}

    def place(self,user,side,px,lots,tif=2,reduce=0,client=None,priority=0,entry=None):
        m=self.memory; trig=spec(tif) if isinstance(tif,str) else None
        R=self.zero(0x100); ROWS=self.zero(72); ARG=self.zero(0x60); EV=self.new(24); U=self.new(20,user)
        kind=(trig[0],trig[1]|trig[2]<<8) if trig else (int(tif),0x200)
        self.words(ROWS,int(lots!=0),lots,*kind,px,0,side|(reduce<<8)|((client is not None)<<16))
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

    def fill_line(self,a,px_at=0x240):
        both=[]
        for p in (a,a+0x120):
            require(self.q(p+0x30)<3,"fee record tag")
            both.append((self.builder(p+0xb8),self.builder(p+0x58) if self.q(p+0x30)<2 else None))
        if px_at==0x240: self.sides[a]=both
        else: require(both in self.sides.values(),"event copy carries the builders")
        return super().fill_line(a,px_at)

    def stored_line(self,who,row):
        """The base decoder requires Core +0x58 absent; `state` prints it."""
        at=row+8+8*(self.q(row+8)==2)+0x58; keep=self.q(at); self.words(at,LIMIT)
        try: return super().stored_line(who,row)
        finally: self.words(at,keep)

    def state(self):
        out=super().state(); rows=[]; slab=self.q(self.B+0x88)
        for i in range(self.q(self.B+0x90)):
            o=slab+0x110*i
            if self.q(o)!=2: rows.append((self.q(o+0xf0),self.builder(o+0x78)))
        for _,a in self.stored_rows(): rows.append((self.q(a),self.builder(a+8+8*(self.q(a+8)==2)+0x58)))
        return out+["fee %d %s"%v for v in sorted(v for v in rows if v[1])]

    def transact(self,op):
        kind,*f=op.split()
        if kind=="builder":
            self.fee=None if f[0]=="-" else (r.USERS[f[0]],int(f[1]),
                [] if f[2]=="-" else [(r.USERS[u],int(n)) for u,n in (v.split(":") for v in f[2].split(","))])
            return []
        if kind=="place" and spec(f[4]):
            before=len(self.logs)
            cloid=None if f[6]=="-" else bytes.fromhex(f[6])
            R,EV=self.place(r.USERS[f[0]],int(f[1]),int(f[2]),int(f[3]),f[4],int(f[5]),cloid,int(f[7]))
            tags=[self.q(self.q(EV+8)+0x2b8*i) for i in range(self.q(EV+16))]
            if self.q(R)==LIMIT:
                reason=self.q(R+8); require(reason>>63 and tags==[3,3],"refused trigger"); head="reply error %d"%(reason^LIMIT)
            else:
                require(self.q(R+16)==0 and tags==[3,3,10],"stored trigger"); head="reply ok %d %d"%(self.q(R+0x38),self.u(R+0x51,1))
            require(len(self.logs)==before,"unexpected diagnostic")
            return [head]+self.state()
        self.sides={}; out=super().transact(op)
        paid=["paid %d %d %s | %s"%(j,k,asked or "-",got or "-")
              for j,a in enumerate(sorted(self.sides)) for k,(asked,got) in enumerate(self.sides[a]) if asked or got]
        at=1+max((i for i,l in enumerate(out) if l.startswith("fill ")),default=0)
        return out[:at]+paid+out[at:]
