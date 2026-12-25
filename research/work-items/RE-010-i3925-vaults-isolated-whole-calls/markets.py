"""Vaults of node #115 with isolated positions and more than one market."""
import struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-010-i3925-vaults-trading-whole-calls"))
import trading as t
from trading import r,x,require

# updateLeverage and updateIsolatedMargin of the router.
LEVERAGE,MARGIN=0x25bfd90,0x25c0200
# Price and size decimals of each market.
MARKETS=((50_000,2),(2_000,1),(30_000,0))
BOOK,PRICE=0x120,96

class World(t.World):
    def open(self,cash,routes,remainder,price,mode,cap):
        super().open(cash,routes,remainder,price,mode,cap)
        CH=self.CH; n=len(MARKETS)
        meta,prices,books=self.zero(32*n),self.zero(PRICE*n),self.zero(BOOK*n)
        for i,(px,decimals) in enumerate(MARKETS):
            name=self.new(16,b"ABC"[i:i+1]*3+bytes(13))
            self.words(meta+32*i,3,name,3); self.memory.write(meta+32*i+0x18,4,50); self.memory.write(meta+32*i+0x1d,1,decimals)
            self.memory.copy(prices+PRICE*i,self.prices,PRICE); self.memory.copy(books+BOOK*i,self.B,BOOK)
            self.words(books+BOOK*i+0x110,i)
        self.words(CH,n,meta,n); self.words(CH+0x148,n,prices,n); self.prices=prices
        self.books=[books+BOOK*i for i in range(n)]
        self.words(self.q(self.S+0x3ac8),n,books,n)
        for i,(px,_) in enumerate(MARKETS): self.mark(i,px)
    def mark(self,asset,px):
        at=self.prices+PRICE*asset; self.words(at,px); self.words(at+0x20,px)
    def order(self,user,asset,side,px,lots,tif):
        self.B=self.books[asset]; return super().order(user,side,px,lots,tif)
    def setting(self,entry,user,layout,*values):
        A,R=self.new(0x18,struct.pack(layout,*values)),self.zero(0x100)
        self.call(entry,(R,A,self.new(20,user),self.S)); return "%x"%self.reply(R)
    def apply(self,f):
        if f[0]=="leverage":
            asset,cross,leverage=map(int,f[2:]); return self.setting(LEVERAGE,self.who(f[1]),"<IIB",leverage,asset,cross)
        if f[0]=="margin": return self.setting(MARGIN,self.who(f[1]),"<qI",int(f[3]),int(f[2]))
        return super().apply(f)

    def positions(self,account):
        """Market, mode, leverage, balance and size. A cross position has stale bytes for the balance."""
        for p in self.ring_rows(account,72):
            mode=self.u(p+8,4); require(mode<2,"margin mode")
            yield self.q(p),mode,self.u(p+12,4),self.s(p+0x10) if mode else 0,self.s(p+0x18)
    def every(self): return [row for a in self.accounts() for row in self.positions(a)]
    def money(self): return super().money()+sum(row[3] for row in self.every())
    def sizes(self): return {asset:sum(row[4] for row in self.every() if row[0]==asset) for asset in range(len(MARKETS))}
    def state(self,name):
        out=[]
        for a in self.accounts():
            who=name(self.b(a+0x80,20)); out.append("cash\t%s\t%d"%(who,self.s(a+0x48)))
            for asset,mode,leverage,balance,size in self.positions(a):
                out.append("mode\t%s\t%d\t%d\t%d"%(who,asset,mode,leverage))
                if size or balance: out.append("position\t%s\t%d\t%d\t%d"%(who,asset,size,balance))
        for a in self.index_rows(self.CH+0xa8,0x70):
            if self.q(a+0x48): out.append("reserve\t%s\t%d"%(name(self.b(a+0x58,20)),self.q(a+0x48)))
        for asset,book in enumerate(self.books):
            out+=["order\t%d\t%s\t%d\t%d\t%d\t%d"%(oid,name(who),asset,*rest) for oid,who,*rest in self.orders(book)]
        return out+self.shares(name)
