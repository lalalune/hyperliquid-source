"""Linked orders through node #115's perpetual book calls.

Extends the world of RE-006-i3915-builder-orders. The links between orders are
written by the target's own functions, the two that the order batch calls:

  peers <user> <oid> <oid>              0x58e48e0(book, &user, first, second)
  children <user> <parent> <oid>,...    0x58edb20(book, &user, parent, &Vec<u64>)

The placement 0x58fc770, `modify` 0x555d440, the cancel 0x58e0280, the
activation 0x58f1c20 and the scan 0x591c1e0 then meet linked orders.

The state ends with one line per live or stored order that has a link:

  link <oid> <parent|-> <peer|-> <child>,...|-     (Core +0x10, +0x20, +0x30)

An order record whose vector at +0x30 is not empty holds the descriptions of
the order's children (0xa8 bytes each, RE-006-i3915-children). They follow the
line of the record, in braces and in order, with the fields that the line of a
stored order has up to the TIF byte."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
for p in ("RE-006-i3915-builder-orders","RE-006-i3915-trailing-scan"): sys.path.insert(0,str(ROOT/"research/work-items"/p))
import replay_builder as rb
import replay_scan as rs
r,x,require=rb.r,rb.x,rb.require
LIMIT=r.LIMIT
PEERS,CHILDREN=0x58e48e0,0x58edb20


class LinkedWorld(rb.BuilderWorld,rs.ScanWorld):
    def links_at(self,core):
        """(address of parent, peer and child vector) as (parent, peer, ids)."""
        opt=lambda o:self.q(core+o+8) if self.q(core+o)&1 else None
        ptr,n=self.q(core+0x38),self.q(core+0x40); require(n<=self.q(core+0x30),"child vector")
        return opt(0x10),opt(0x20),[self.q(ptr+8*i) for i in range(n)]

    def cores(self):
        """(oid, Core address) of every live and stored order."""
        slab=self.q(self.B+0x88)
        live=[(self.q(o+0xf0),o+0x20) for o in (slab+0x110*i for i in range(self.q(self.B+0x90))) if self.q(o)!=2]
        return live+[(self.q(a),a+8+8*(self.q(a+8)==2)) for _,a in self.stored_rows()]

    def stored_line(self,who,row):
        """The base decoders require an order without links."""
        core=row+8+8*(self.q(row+8)==2); keep=self.b(core+0x10,0x38)
        self.words(core+0x10,0,0,0,0,0,8,0)
        try: return super().stored_line(who,row)
        finally: self.memory.put_bytes(core+0x10,keep)

    def child_text(self,d):
        text=[self.b(self.q(d+k+8),self.q(d+k+16)).decode() for k in (0,24,72)]
        cloid=self.b(d+0x95,16).hex() if self.u(d+0x94,1) else "-"
        n=self.q(d+0x40)
        body=" ".join(map(str,[text[0],text[2],self.q(d+0x70),self.q(d+0x78),*("%016x"%self.q(d+k) for k in (0x60,0x68,0x88)),
            self.u(d+0x90,1),self.u(d+0x92,1),self.u(d+0x93,1),cloid,self.u(d+0xa5,1),"|",text[1],"%016x"%self.q(d+0x80)]))
        return body+self.nested(d)

    def nested(self,d):
        ptr,n=self.q(d+0x38),self.q(d+0x40)
        return " {"+"; ".join(self.child_text(ptr+0xa8*i) for i in range(n))+"}" if n else ""

    def description(self,d,closed):
        n=self.q(d+0x40); more=self.nested(d); self.words(d+0x40,0)
        try: return super().description(d,closed)+more
        finally: self.words(d+0x40,n)

    def state(self):
        out=super().state()
        for oid,core in sorted(self.cores()):
            parent,peer,kids=self.links_at(core)
            if parent is not None or peer is not None or kids:
                out.append("link %d %s %s %s"%(oid,*("-" if v is None else v for v in (parent,peer)),",".join(map(str,kids)) or "-"))
        return out

    def transact(self,op):
        kind,*f=op.split()
        if kind not in ("peers","children"): return super().transact(op)
        U=self.new(20,r.USERS[f[0]]); before=len(self.logs)
        if kind=="peers": self.call(PEERS,(self.B,U,int(f[1]),int(f[2])))
        else:
            ids=[int(v) for v in f[2].split(",")]; at=self.new(8*len(ids)); self.live[at]=8*len(ids); self.words(at,*ids)
            V=self.new(24); self.words(V,len(ids),at,len(ids)); self.call(CHILDREN,(self.B,U,int(f[1]),V))
        require(len(self.logs)==before,"unexpected diagnostic")
        return self.state()
