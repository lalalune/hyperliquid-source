"""Vaults of node #115 that trade: the lifecycle world with an order book."""
import struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-010-i3925-vaults-lifecycle-whole-calls"))
import lifecycle as l
from lifecycle import r,x,require

CANCEL,CLOSE,FINISH=0x23cdb30,0x23ebea0,0x2419810

class World(l.World):
    def __init__(self,image,patches=None):
        super().__init__(image,patches); self.made=[]
    def who(self,text): return self.made[int(text[1:])] if text[0]=="v" else bytes.fromhex(text)*20
    def show(self,key): return "v%d"%self.made.index(key) if key in self.made else "%02x"%key[0]
    def step(self,row):
        if row.va in (CANCEL,CLOSE): self.calls.append(self.seen_call(row.va))
        return super().step(row)
    def seen_call(self,va):
        R=self.regs
        if va==CANCEL: return f"cancel\t{R[x.RDX]}\t{R[x.R9]&255}"
        order=R[x.RDX]
        # The insertion with its order record: size, limit, side and time in force.
        return "close\t%d\t%d\t%d\t%d"%(self.q(order+8),self.q(order+0x90),self.u(order+0xb2,1),self.u(order+0xdc,1))
    def open(self,cash,routes,remainder,price,mode,cap):
        self.calls=[]
        super().open(cash,routes,remainder,price,mode)
        self.memory.write(self.CH+0x509,1,cap)
        self.prices=self.q(self.CH+0x150)
    def mark(self,px): self.words(self.prices,px); self.words(self.prices+0x20,px)
    def spot(self,user,total):
        """One spot account that holds only token 0, in the index map at +0x3f0."""
        row=self.zero(0x70); held=self.zero(0x20); self.words(held,0,total); self.words(row,1,held,0,1)
        self.index_map(row+0x20,False); self.memory.put_bytes(row+0x58,user); self.live[row]=0x70; self.live[held]=0x20
        self.fill_index(self.S+0x3f0,row,0x70,[row+0x58],0x4717440)
    def order(self,user,side,px,lots,tif):
        R,_=self.place(user,side,px,lots,tif); self.calls=[]
        return "ok" if self.q(R)!=r.LIMIT else "refused"
    def accounts(self): return self.index_rows(self.CH+0x60,0x98)
    def money(self): return sum(self.s(a+0x48) for a in self.accounts())
    def sizes(self): return {0:sum(self.s(p+0x18) for a in self.accounts() for p in self.ring_rows(a,72))}
    def apply(self,f):
        """The reply to an operation, or None if it only changes the inputs."""
        kind,f,who=f[0],f[1:],self.who
        if kind=="clock": return self.at(*map(int,f))
        if kind=="mark": return self.mark(*map(int,f))
        if kind=="spot": return self.spot(who(f[0]),int(f[1]))
        if kind=="order": return self.order(who(f[0]),*map(int,f[1:]))
        if kind=="create":
            user,usd,fee,nonce,title,text=f
            self.made.append(self.create(who(user),title.encode(),text.encode(),int(usd),int(fee),int(nonce)))
            return self.made[-1].hex()
        return "%x"%getattr(self,kind)(who(f[0]),who(f[1]),*map(int,f[2:]))
    def state(self,name):
        out=[]
        for a in self.accounts():
            who=self.b(a+0x80,20); out.append("cash\t%s\t%d"%(name(who),self.s(a+0x48)))
            for p in self.ring_rows(a,72):
                require(self.u(p+8,4)==0 and self.q(p)==0,"a cross position of asset 0")
                if self.s(p+0x18): out.append("position\t%s\t%d"%(name(who),self.s(p+0x18)))
        for a in self.index_rows(self.CH+0xa8,0x70):
            if self.q(a+0x48): out.append("reserve\t%s\t%d"%(name(self.b(a+0x58,20)),self.q(a+0x48)))
        out+=["order\t%d\t%s\t%d\t%d\t%d"%(oid,name(who),*rest) for oid,who,*rest in self.orders(self.B)]
        return out+self.shares(name)
    def orders(self,book):
        """ID, user, side, price and size of each resting order, by price level."""
        out=[]; slab=self.q(book+0x88)
        for side,off in enumerate((0xa8,0xc8)):
            for key,level in self.level_rows(book+off):
                at=(self.q(level),self.q(level+8))
                while at[0]&1:
                    o=slab+0x110*at[1]; at=(self.q(o+0x10),self.q(o+0x18))
                    out.append((self.q(o+0xf0),self.b(o+0xf8,20),side,key if side else -key,self.q(o+0xe0)))
        return out
    def shares(self,name):
        out=[]
        for key,v in self.vaults():
            out.append("vault\t%s\t%s"%(name(key),self.b(v+0xb4,4).hex()))
            out+=["entry\t%s\t%s\t%016x\t%d\t%d"%(name(key),name(user),self.q(at),self.q(at+8),self.s(at+16)) for user,at in self.entries(v)]
        out.append("sums\t%d\t%d"%(self.s(self.CH+0x4a8),self.s(self.F+0x178)))
        require(self.q(self.S+0x58)==0,"nesting count")
        return out
