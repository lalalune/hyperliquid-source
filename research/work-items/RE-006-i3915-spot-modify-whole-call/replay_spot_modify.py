"""Whole calls of the spot arm (Y) of the node #115 `modify` operation 0x555d440.

Extends the spot world of RE-010-node115-spot-whole-call (exchange, one pair
of tokens 1/0, spot users, empty 0x120-byte book) with what arm Y reads
before and around the book:

  exchange +0x3ad8  Vec of spot books {cap, ptr, len}; book = [+0x3ae0] + 0x120*pair
  exchange +0x590   clearinghouse (+0x80) +0x510: map base token -> u64 read at 0x5af1b3f
  exchange +0x4220  f64 band passed in xmm0 to slot 0x64e6a90 (0x3c0f840) at 0x517b63f

Every call below 0x555d440 is interpreted; the result envelope (0x70 bytes)
and the state lines of the spot replay are read back."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-010-node115-spot-whole-call"))
import spot_replay as sp
r,x=sp.r,sp.x
require,LIMIT=r.require,r.LIMIT
MODIFY=0x555d440
BAND=0.25          # as in src/exchange/tests/spot_call_115.rs
MAX_SUPPLY=2*10**11  # base token 1: 0x5af1b59 halves it, 0x3c4b1a0 scales lots by 10^(8-2)
SPOT_ASSET=10000   # 0x46aac00: 10000 <= asset < 110000 selects pair asset-10000 (arm Y)


class SpotModifyWorld(sp.Spot):
    MODIFY=MODIFY
    def build(self,users,funds):
        super().build(users,funds)
        put=self.words
        put(self.S+self.field(0x3ad8),1,self.B,1)
        E=self.zero(16); put(E,1,MAX_SUPPLY)
        put(self.S+0x80+0x510,1,E,0,1)              # ring {cap, ptr, head, len} of (token, value)
        put(self.S+self.field(0x4220),x.to_bits(BAND))

    def row(self,side,px,lots,tif,client):
        """The 56-byte order lane (perp_ledger::row layout); price in units of
        10^-8 (pair price decimals 6), size in 10^-8 (base size decimals 2)."""
        b=bytearray(56); b[0]=tif; b[9]=2
        b[16:24]=(px*100).to_bytes(8,"little"); b[24:32]=(lots*10**6).to_bytes(8,"little")
        b[32:36]=SPOT_ASSET.to_bytes(4,"little")
        if client is not None: b[36]=1; b[37:53]=client
        b[53]=int(side==0)
        return bytes(b)

    def modify(self,user,key,row,always):
        """0x555d440(sret, exchange, &user, &key lane, &order lane, always), as 0x52087b0 calls it."""
        R=self.zero(0x70); U=self.new(20,user); K=self.zero(24)
        if isinstance(key,bytes): self.memory.put_bytes(K,b"\1"+key)
        else: self.words(K+8,key)
        O=self.new(56,row)
        self.call(self.MODIFY,(R,self.S,U,K,O,always))
        return R

    def transact(self,op):
        kind,*f=op.split()
        if kind!="modify": return super().transact(op)
        before=len(self.logs)
        user=r.USERS[f[0]]
        key=bytes.fromhex(f[1][2:]) if f[1].startswith("c:") else int(f[1])
        side,px,lots,tif=map(int,f[2:6])
        cloid=None if f[6]=="-" else bytes.fromhex(f[6])
        R=self.modify(user,key,self.row(side,px,lots,tif,cloid),int(f[7]))
        tag=self.u(R,2)
        head="reply modify %#x"%tag
        if tag==0x3d:
            # The placement's error, moved to +8: a market reason (LIMIT|r,
            # for r = 6 the two price words at +0x10/+0x18) or tag 4, the
            # minimum notional (quote name at +0x10/+0x18, f64 bits at +0x20).
            word=self.q(R+8)
            if word>>63:
                head+=" reason %d"%(word^LIMIT)
                if word^LIMIT==6: head+=" %016x %016x"%(self.q(R+0x10),self.q(R+0x18))
            else:
                require(word==4,"0x3d payload")
                head+=" minimum %s %016x"%(self.b(self.q(R+0x10),self.q(R+0x18)).decode(),self.q(R+0x20))
        elif tag==0x63:
            head+=" %016x"%self.q(R+8)   # f64: band times 100 (0x3c0fa43)
        elif tag==0xc8:
            head+=" %d %d"%(self.u(R+4,4),self.q(R+8)^LIMIT)
        self.tags=[]; require(len(self.logs)==before,"unexpected diagnostic")
        out=[head]+[l for l in self.state() if l.split()[0] in ("book","level","client")]
        out+=["orders %s %d"%(self.name(self.b(a+0x48,20)),self.q(a+0x28))
              for a in sorted(self.index_rows(self.S+self.field(0x968),0x60),key=lambda a:self.b(a+0x48,20)) if self.q(a+0x28)]
        return out+self.balances()
