"""Vaults of node #115 whose orders have a parent, a peer or children, and with stored trigger orders."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-010-i3925-vaults-isolated-whole-calls"))
import markets as m
from markets import r,x,require

# The target's own functions that write the links, on (book, &user, ...).
PEERS,CHILDREN=0x58e48e0,0x58edb20
SLOT,ROW=0x110,0xe0

class World(m.World):
    def link(self,entry,user,asset,first,second):
        self.call(entry,(self.books[asset],self.new(20,self.who(user)),first,second)); return "linked"
    def placed(self,user,asset,side,px,kind,reduce,lots):
        """The entry 0x58fc770 with an order row of 72 bytes. `kind` is its two words at +0x10."""
        R,rows,arg,events=self.zero(0x100),self.zero(72),self.zero(0x60),self.new(24)
        self.words(rows,1,lots,*kind,px,0,side|reduce<<8); self.words(arg,0,8,0,r.LIMIT); self.words(events,0,8,0)
        self.call(self.ENTRY,(R,self.books[asset],rows,self.new(20,self.who(user)),arg,self.S,events)); self.calls=[]
        return "ok" if self.q(R)!=r.LIMIT else "refused"
    def apply(self,f):
        kind,v=f[0],f[2:]
        if kind=="exit": asset,side,px,lots=map(int,v); return self.placed(f[1],asset,side,px,(2,0x200),1,lots)
        if kind=="trigger":
            asset,side,px,lots,at,which,reduce=map(int,v); return self.placed(f[1],asset,side,px,(at,which<<8),reduce,lots)
        if kind=="peers": return self.link(PEERS,f[1],*map(int,v))
        if kind=="children":
            ids=[int(i) for i in v[2].split(",")]; at=self.new(8*len(ids)); self.live[at]=8*len(ids); self.words(at,*ids)
            row=self.new(24); self.words(row,len(ids),at,len(ids)); return self.link(CHILDREN,f[1],int(v[0]),int(v[1]),row)
        if kind=="group": return self.group(f[1],int(v[0]),v[1])
        return super().apply(f)
    def group(self,user,asset,kind):
        """Link the first two or three orders of a user that have no links yet, by ID."""
        book=self.books[asset]; linked={row[0] for row in self.links(book)}
        free=[oid for oid,who,*_ in sorted(self.orders(book)) if who==self.who(user) and oid not in linked]
        if len(free)<2: return "none"
        if kind=="peers": return self.apply(["peers",user,asset,*free[:2]])
        first,*rest=free[:3] if kind!="last" else free[2::-1]
        self.apply(["children",user,asset,first,",".join(map(str,rest))])
        if kind=="bracket" and len(rest)==2: self.apply(["peers",user,asset,*rest])
        return "linked"
    def stored(self,book):
        """Owner and row of each stored trigger order."""
        for a in self.ring_rows(book+0xe8,0x70):
            for row in self.ring_rows(a+0x38,ROW):
                require(self.q(row+8)==2,"a trigger order"); yield self.b(a,20),row
    def links(self,book):
        slab=self.q(book+0x88); rows=[slab+SLOT*i for i in range(self.q(book+0x90))]
        cores=[(self.q(o+0xf0),o+0x20) for o in rows if self.q(o)!=2]+[(self.q(a),a+0x10) for _,a in self.stored(book)]
        for oid,core in sorted(cores):
            parent,peer=(self.q(core+at+8) if self.q(core+at)&1 else "-" for at in (0x10,0x20))
            kids=[self.q(self.q(core+0x38)+8*i) for i in range(self.q(core+0x40))]
            if kids or (parent,peer)!=("-","-"): yield oid,parent,peer,",".join(map(str,kids)) or "-"
    def state(self,name):
        out=super().state(name)
        for asset,book in enumerate(self.books):
            out+=["stored\t%d\t%s\t%d\t%d\t%d\t%d\t%d"%(self.q(a),name(who),asset,self.u(a+0xc2,1),self.q(a+0xa0),self.q(a+0x18),self.q(a+0xc8))
                for who,a in self.stored(book)]
            out+=["link\t%d\t%s\t%s\t%s"%row for row in self.links(book)]
        for a in self.index_rows(self.S+0x968,0x60):
            if self.q(a+0x28): out.append("open\t%s\t%d"%(name(self.b(a+0x48,20)),self.q(a+0x28)))
        return out
