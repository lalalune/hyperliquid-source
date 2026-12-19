"""Whole calls of the node #115 perpetual `modify` operation 0x555d440.

Extends the world of RE-006-node115-whole-match-call (same exchange, book,
accounts and stubs) with what 0x555d440 reads before it reaches the book:
the perp-DEX table at exchange +0x3ac0 (one DEX whose book vector holds the
replay's book) and the price band at +0x4220. Every call below 0x555d440 is
interpreted; the result envelope (0x70 bytes) and the state lines are read
back."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-node115-whole-match-call"))
import replay as r
from replay import x,require
rm_require=r.require
LIMIT=r.LIMIT
MODIFY=0x555d440
BAND=0.25  # the band of the Rust OrderContext in src/exchange/tests/whole_call_115.rs
OK=0x1a2


class ModifyWorld(r.World):
    def build(self,users,**k):
        super().build(users,**k)
        self.tail_exceptions=[]
        # Vec<PerpDex> at +0x3ac0 {cap, ptr, len}; a DEX is 0x200 bytes with its
        # Vec<Book> at +0 {cap, ptr, len} (0x55e9f00: [ex+0x3ac8]+0x200*dex+8,
        # bounded by [ex+0x3ad0] and dex +0x10).
        dex=self.zero(0x200); self.words(dex,1,self.B,1)
        self.words(self.S+0x3ac0,1,dex,1)
        # f64 passed in xmm0 to the price check through slot 0x64e6a88 (0x517adf5).
        self.words(self.S+0x4220,x.to_bits(BAND))

    def row(self,side,px,lots,tif,reduce,client):
        """The 56-byte order lane (layout of perp_ledger::row in src/hl-node)."""
        b=bytearray(56); b[0]=tif; b[9]=2
        b[16:24]=(px*10**4).to_bytes(8,"little"); b[24:32]=(lots*10**6).to_bytes(8,"little")
        if client is not None: b[36]=1; b[37:53]=client
        b[53]=int(side==0); b[54]=reduce
        return bytes(b)

    def modify(self,user,key,row,always):
        """0x555d440(sret, exchange, &user, &key lane, &order lane, always), as 0x52087b0 calls it."""
        R=self.zero(0x70); U=self.new(20,user); K=self.zero(24)
        if isinstance(key,bytes): self.memory.put_bytes(K,b"\1"+key)
        else: self.words(K+8,key)
        O=self.new(56,row)
        self.call(MODIFY,(R,self.S,U,K,O,always))
        return R

    def events(self,EV,fills=(),fills_raw=()):
        """The decoder of RE-006-node115-whole-match-call, except that a tag 6
        tail that is not the constant it observed is recorded, not refused.
        Seen once here: payload +0x2a0 = 0x1f4 (see README)."""
        exceptions=[]
        def require(ok,what):
            if not ok and what=="fill event tail":
                exceptions.append(what); return
            rm_require(ok,what)
        r.require=require
        try: out=super().events(EV,fills,fills_raw)
        finally: r.require=rm_require
        if exceptions:
            ptr,n=self.q(EV+8),self.q(EV+16)
            for a in (ptr+0x2b8*i for i in range(n)):
                if self.q(a)==6:
                    p=a+8; require_tail=self.b(p+0x280,0x24)
                    if self.q(p+0x278)!=1 or require_tail!=bytes(0x1a)+b"\1"+bytes(9):
                        self.tail_exceptions.append(require_tail.hex())
        return out

    def transact(self,op):
        kind,*f=op.split()
        if kind!="modify": return super().transact(op)
        before=len(self.logs)
        user=r.USERS[f[0]]
        key=bytes.fromhex(f[1][2:]) if f[1].startswith("c:") else int(f[1])
        side,px,lots,tif,ro=map(int,f[2:7])
        cloid=None if f[7]=="-" else bytes.fromhex(f[7])
        R=self.modify(user,key,self.row(side,px,lots,tif,ro,cloid),int(f[8]))
        tag=self.u(R,2)
        head="reply modify %#x"%tag
        if tag==0x3d:
            # The placement's 0xc8 payload: reason word at +8; for reasons 1
            # (minimum notional) and 6 (ALO cross) the f64 bits at +0x10.
            reason=self.q(R+8); require(reason>>63,"inner reason")
            head+=" %d"%(reason^LIMIT)
            if reason^LIMIT in (1,6): head+=" %016x"%self.q(R+0x10)
        self.tags=[]; require(len(self.logs)==before,"unexpected diagnostic")
        return [head]+self.state()
