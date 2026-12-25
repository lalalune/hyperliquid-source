"""Orders on an isolated position through node #115's perpetual book calls.

Extends the world of RE-006-i3915-builder-orders by a second market (asset 1,
"DEF", same margin table, price 50000) and by the clearinghouse byte +0x509,
here CROSS_CAP. Added operations:

  leverage <user> <c|i> <n>    0x447c7d0(result, clearinghouse, &user, 0, is_cross, n),
                               the call 0x2c2d118 of the `updateLeverage` handler
  margin <user> <amount>       0x447d1d0(result, clearinghouse, &user, 0, amount), the
                               gate of `updateIsolatedMargin`
  mark <px>                    world input: price word +0x20 of the row of asset 0
  seen <px>                    world input: price word +0 of that row, which the
                               price band of an order is taken from
  only <0|1|2>                 world input: byte +0x1c of the market row of asset 0
  tiers <bound> <n> <deduction> <limit> world input: margin table 50 gets a second
                               tier (notional from <bound>, leverage <n>), and
                               both tiers the position limit <limit> (0: none)
  cash <user> <amount>         world input: the cross balance
  hold <user> <size> <n> <cash> world input: a cross position of <size> in asset 1
                               (its row made by 0x447c7d0 with leverage n) and the
                               cross balance, with the account's count of open
                               positions (+0x20) and the set of active users
                               (+0x110, by the target's insert 0x3901520)

The two gates reply `reply leverage <tag>` and `reply margin <tag>`. The state
lines are those of the base world for asset 0, with one `held <user> <size>
<leverage>` line per position in asset 1."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-builder-orders"))
import replay_builder as rb
r,x,require=rb.r,rb.x,rb.require
LIMIT=r.LIMIT
LEVERAGE,MARGIN,ACTIVE=0x447c7d0,0x447d1d0,0x3901520
CROSS_CAP=5
M=x.MASK[8]


class IsolatedWorld(rb.BuilderWorld):
    def build(self,users,**k):
        super().build(users,**k); self.second_market()

    def second_market(self):
        m=self.memory; put=self.words; CH=self.CH
        meta=self.zero(64); m.copy(meta,self.q(CH+8),32); m.copy(meta+32,meta,32)
        put(meta+32,3,self.new(16,b"DEF"+bytes(13)),3); put(CH,2,meta,2)
        rows=self.zero(192); m.copy(rows,self.q(CH+0x150),96); m.copy(rows+96,rows,96)
        put(CH+0x148,2,rows,2); m.write(CH+0x509,1,CROSS_CAP); self.other=False

    def gate(self,entry,user,asset,*args):
        R=self.new(0x70,b"\xa5"*0x70); U=self.new(20,user)
        self.call(entry,(R,self.CH,U,asset,*(a&M for a in args)))
        return self.u(R,2)

    def account(self,user):
        return next(a for a in self.index_rows(self.CH+0x60,0x98) if self.b(a+0x80,20)==user)

    def ring_rows(self,at,stride):
        rows=super().ring_rows(at,stride)
        return [a for a in rows if (self.q(a)==self.asset)!=self.other] if stride==72 else rows
    @property
    def asset(self): return self.q(self.B+0x110)

    def state(self):
        out=super().state(); self.other=True
        try:
            for a in sorted(self.index_rows(self.CH+0x60,0x98),key=lambda a:self.b(a+0x80,20)):
                for p in self.ring_rows(a,72):
                    require(self.u(p+8,4)==0,"cross position")
                    out.append("held %s %d %d"%(self.name(self.b(a+0x80,20)),self.s(p+0x18),self.u(p+12,4)))
        finally: self.other=False
        return out

    def transact(self,op):
        kind,*f=op.split()
        if kind=="mark": self.words(self.q(self.CH+0x150)+0x20,int(f[0])); return []
        if kind=="tiers":
            # Rows of 40 bytes: bound, limit option, limit, deduction, leverage.
            bound,n,less,limit=map(int,f); T=self.zero(80); some=int(limit>0)
            self.words(T,0,some,limit,0,25,bound,some,limit,less,n)
            self.words(self.q(self.CH+0x38)+0x18,2,T,0,2); return []
        if kind=="cash": self.words(self.account(r.USERS[f[0]])+0x48,int(f[1])); return []
        if kind=="seen": self.words(self.q(self.CH+0x150),int(f[0])); return []
        if kind=="only": self.memory.write(self.q(self.CH+8)+0x1c,1,int(f[0])); return []
        if kind not in ("leverage","margin","hold"): return super().transact(op)
        user=r.USERS[f[0]]; before=len(self.logs)
        if kind=="hold":
            require(self.gate(LEVERAGE,user,1,1,int(f[2]))==0x1a2,"row of asset 1"); self.other=True
            a=self.account(user); p,=self.ring_rows(a,72); self.other=False
            self.words(p+0x18,int(f[1])); self.words(a+0x48,int(f[3])); out=[]
            require(self.s(p+0x18)!=0,"a held position has a size")
            self.words(a+0x20,self.q(a+0x20)+1); self.call(ACTIVE,(self.CH+0x110,self.new(20,user)))
        else:
            tag=self.gate(LEVERAGE,user,0,int(f[1]=="c"),int(f[2])) if kind=="leverage" else self.gate(MARGIN,user,0,int(f[1]))
            out=[f"reply {kind} {tag:#x}"]
        require(len(self.logs)==before,"unexpected diagnostic")
        return out+self.state()
