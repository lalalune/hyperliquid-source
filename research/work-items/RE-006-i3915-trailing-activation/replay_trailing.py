"""Trailing-stop orders of node #115: placement 0x5569000 and activation 0x58f1c20, run whole.

Extends the activation world of RE-006-i3915-trigger-activation with:

  trail <user> <mode> <amount> <lots> <activation|-> <sell> <reduce>

which calls 0x5569000(out, exchange, &user, &request) the way the arm-89
handler 0x514a080 does at 0x514a9fd. The request is five words and two bytes:
+0x00 mode (0 = fraction in 1/100000, 1 = price amount), +0x08 amount,
+0x10 asset, +0x18 size, +0x20 activation price or 0, +0x28 sell, +0x29
reduce-only. 0x5569000 shapes the order (0x5a21510, RE-006-order-price-shape-115),
inserts it (0x5919fc0) and hands the events to 0x593a7a0. Its reply is the
0x70-byte envelope: word 0x1a2 with the oid at +8, or a status word.

An Ok activation prints, in place of the ring head at result +0x28, the
decoded per-owner map at result +0x18 (layout of
RE-006-i3915-activation-cancel-map: ring cap/ptr/head/len, 0x30-byte
entries with the owner at +0 and a Vec<u64> of order IDs at +0x18), as
`A:100,101 B:102`, or `-` when empty.

  cap <n>

sets exchange +0xa60, the limit 0x5919fc0 compares the count at +0xa68 with
(status 0xdf when the count is not below it). The world starts with CAP.

  best <user> <oid> <px>

writes value +0xd0 (the best price) of a stored trailing order. This is a
world input, not a target path: the writer of +0xd0 after placement is not
identified or run here. It lets the activation arm be run on a best price
other than the one 0x5a21510 stored (and on a waiting order).

State lines add each stored trailing order (the 0xe0-byte owner map row, value
tag other than 2) and the counters 0x5919fc0 keeps: exchange +0xa68 and the
per-user map at +0xa38 (ring form: cap, ptr, head, len; 32-byte rows, user at
+0, count at +0x18)."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-trigger-activation"))
import replay_activate as ra
r,x,require=ra.r,ra.x,ra.require
LIMIT=r.LIMIT
REST=0x5569000
CAP=1000
OK=0x1a2


class TrailingWorld(ra.ActivateWorld):
    def build(self,users,**k):
        super().build(users,**k)
        self.words(self.S+self.field(0xa60),CAP)

    def trail(self,user,mode,amount,lots,act,sell,ro):
        R=self.new(0x70,b"\xa5"*0x70); U=self.new(20,user); Q=self.zero(0x30)
        self.words(Q,mode,amount,self.q(self.B+0x110),lots,act); self.memory.put_bytes(Q+0x28,bytes([sell,ro]))
        self.call(REST,(R,self.S,U,Q))
        return R

    def stored_line(self,who,row):
        if self.q(row+8)==2: return super().stored_line(who,row)
        q=lambda o:self.q(row+8+o); u=lambda o,n=1:self.u(row+8+o,n)
        # Value words as the accepted record of 0x5a21510 lays them out (its
        # out +8 is the value): tag 1, size +0x08, the empty words and the
        # absent auxiliary vector, then price, stamp, flags and the trailing part.
        require(q(0)==1,"trailing value tag")
        require((q(0x10),q(0x20),q(0x30),q(0x38),q(0x40),q(0x48),q(0x58))==(0,0,0,8,0,10,LIMIT),"trailing constant words")
        require(u(0xa0)<2 and u(0xa1)==0 and u(0xb2)<2,"trailing flags")
        # Bytes +0xa2..+0xb1 and +0xb3..+0xb7 are not written by 0x5a21510 (stale).
        return "trailing %s %d %d %d %d %d %d %d %d %d %d"%(self.name(who),self.q(row),u(0xb2),q(0x08),q(0x90),q(0x98),
                                                      u(0xa0),q(0xb8),q(0xc0),q(0xc8),q(0xd0))

    def activate(self,user,oid):
        OUT,EV=super().activate(user,oid); self.out=OUT
        return OUT,EV

    def cancelled(self,OUT):
        """The per-owner map at result +0x18 (0x58f1c20 Ok replies)."""
        cap,ptr,head,n=(self.q(OUT+o) for o in (0x18,0x20,0x28,0x30))
        require(n<=cap and (head<cap or cap==0),"ring words")
        rows=[]
        for i in range(n):
            e=ptr+0x30*((head+i)%cap); vc,vp,vn=(self.q(e+o) for o in (0x18,0x20,0x28))
            require(vn<=vc,"inner Vec")
            rows.append((self.b(e,20),[self.q(vp+8*j) for j in range(vn)]))
        require([u for u,_ in rows]==sorted(u for u,_ in rows),"owners sorted")
        return " ".join("%s:%s"%(self.name(u),",".join(map(str,ids)) or "-") for u,ids in rows) or "-"

    def counters(self):
        S=self.S; f=self.field
        out=["trailing-count %d %d"%(self.q(S+f(0xa68)),self.q(S+f(0xa60)))]
        at=S+f(0xa38); cap=self.q(at)
        if cap==LIMIT: raise x.Halt("trailing user map in tree form")
        ptr,head,n=self.q(at+8),self.q(at+16),self.q(at+24)
        for i in range(n):
            a=ptr+32*((head+i)%cap) if cap else 0
            out.append("trailing-user %s %d"%(self.name(self.b(a,20)),self.q(a+0x18)))
        return out

    def state(self):
        return super().state()+self.counters()

    def transact(self,op):
        kind,*f=op.split()
        if kind=="cap":
            self.words(self.S+self.field(0xa60),int(f[0])); return []
        if kind=="best":
            rows=[a for w,a in self.stored_rows() if w==r.USERS[f[0]] and self.q(a)==int(f[1]) and self.q(a+8)!=2]
            require(len(rows)==1,"trailing order"); self.words(rows[0]+8+0xd0,int(f[2])); return []
        if kind=="activate":
            out=super().transact(op)
            if out[0].startswith("reply activate ok "):
                f=out[0].split(); require(int(f[5])==self.q(self.out+0x28),"ring head")
                out[0]=" ".join(f[:5]+[self.cancelled(self.out)])
            return out
        if kind!="trail": return super().transact(op)
        before=len(self.logs)
        mode,amount,lots=map(int,f[1:4]); act=0 if f[4]=="-" else int(f[4])
        R=self.trail(r.USERS[f[0]],mode,amount,lots,act,int(f[5]),int(f[6]))
        code=self.u(R,2)
        if code==OK: head="reply trail ok %d"%self.q(R+8)
        else:
            head="reply trail %#x"%code
            if code in (0x6c,0x63): head+=" %016x"%self.q(R+8)
        self.tags=[]; require(len(self.logs)==before,"unexpected diagnostic")
        return [head]+self.state()
