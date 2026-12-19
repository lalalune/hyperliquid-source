"""Trigger orders through the node #115 perpetual `modify` operation 0x555d440.

Extends the world of RE-006-i3915-modify-whole-call. A `modify` line may
carry a trigger order in its TIF field, written `t<trigger>/<market>/<tpsl>`:
the 56-byte order lane then holds the trigger price at +0 (units of 10^-8),
the market byte at +8 and the trigger kind at +9 (2 would be a limit order).

The state lines add the stored (untriggered) orders of each owner: book
+0xe8 is the owner map (0x70-byte records, RE-006-book-peer-links-115) and
the record body (+0x18) keeps its orders at body +0x20 as an L1Map of
0xe0-byte rows (key oid, then the 0xd8-byte value; tag 2 shifts the shared
body by eight bytes, RE-010-node115-exchange-perp-stored-description)."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-modify-whole-call"))
import replay_modify as rm
r,x,require=rm.r,rm.x,rm.require
LIMIT=r.LIMIT
STORED=0xe0  # row stride of the owner order map in ring form


def trigger_spec(text):
    """`t49000/0/1` -> (49000, 0, 1); None for an integer TIF."""
    if not text.startswith("t"): return None
    trig,market,kind=text[1:].split("/")
    return int(trig),int(market),int(kind)


class TriggerWorld(rm.ModifyWorld):
    def row(self,side,px,lots,tif,reduce,client):
        spec=trigger_spec(tif) if isinstance(tif,str) else None
        b=bytearray(super().row(side,px,lots,0 if spec else int(tif),reduce,client))
        if spec:
            trig,market,kind=spec
            b[0:8]=(trig*10**4).to_bytes(8,"little"); b[8]=market; b[9]=kind
        return bytes(b)

    def stored_rows(self):
        """(owner, row address) of every stored order, in owner then oid order."""
        out=[]
        for a in self.ring_rows(self.B+0xe8,0x70):
            who=self.b(a,20); m=a+0x18+0x20
            if self.q(m)==LIMIT: raise x.Halt("stored orders in tree form")
            cap,ptr,head,n=(self.q(m+8*i) for i in range(4))
            keys=[]
            for i in range(n):
                row=ptr+STORED*((head+i)%cap); keys.append(self.q(row)); out.append((who,row))
            require(keys==sorted(keys) and len(set(keys))==n,"stored order keys")
        return out

    def stored_line(self,who,row):
        q=lambda o:self.q(row+o); u=lambda o,n=1:self.u(row+o,n)
        # Value tag 2 (trigger), shared body at row +0x10.
        require(q(0x08)==2,"stored order tag")
        require(u(0x10)<2,"size option")
        require(q(0x20)==0 and q(0x30)==0 and q(0x50)==0,"no parent, peer or children")
        require(q(0x68)==LIMIT,"auxiliary vector absent")
        market,kind,side=u(0xd0),u(0xd1),u(0xc2)
        require(market<2 and kind<2 and side<2 and u(0xb0)<2 and u(0xb1)<2,"stored flags")
        # Description word (body +0x48): 2 + 2*kind + (1 - market).
        require(q(0x58)==2+2*kind+(1-market),"stored description")
        size=str(q(0x18)) if u(0x10) else "-"
        cloid=self.b(row+0xb2,16).hex() if u(0xb1) else "-"
        return "trigger %s %d %d %d %s %d %d %d %d %d %s"%(self.name(who),q(0),side,q(0xa0),size,q(0xc8),
                                                         market,kind,q(0xa8),u(0xb0),cloid)

    def description(self,d,closed):
        """A closed stored (trigger) order: the ordinary fields of the base
        decoder, then its condition text (record +0x18) and the trigger price
        (+0x80, binary64). Ordinary orders keep the base line."""
        text=self.b(self.q(d+0x20),self.q(d+0x28)).decode()
        if text=="N/A": return super().description(d,closed)
        require(closed and self.q(d+0x40)==0,"stored order status")
        keep=self.memory.bytes_at(d+0x18,24)
        na=self.new(3,b"N/A"); self.words(d+0x18,3,na,3)
        try: line=super().description(d,closed)
        finally: self.memory.put_bytes(d+0x18,keep)
        return "%s | %s %016x"%(line,text,self.q(d+0x80))

    def state(self):
        out=super().state()
        lines=[self.stored_line(w,a) for w,a in self.stored_rows()]
        at=next((i for i,l in enumerate(out) if l.startswith(("user ","index ","house "))),len(out))
        return out[:at]+lines+out[at:]

    def transact(self,op):
        kind,*f=op.split()
        if kind=="opened":
            # Set a user's open-order count (exchange +0x968, 0x60-byte rows, owner
            # at +0x48, count at +0x28). The row must exist.
            rows=[a for a in self.index_rows(self.S+self.field(0x968),0x60) if self.b(a+0x48,20)==r.USERS[f[0]]]
            require(len(rows)==1,"open-order row"); self.words(rows[0]+0x28,int(f[1])); return []
        if kind!="modify" or trigger_spec(f[5]) is None: return super().transact(op)
        before=len(self.logs)
        user=r.USERS[f[0]]
        key=bytes.fromhex(f[1][2:]) if f[1].startswith("c:") else int(f[1])
        side,px,lots=map(int,f[2:5]); ro=int(f[6])
        cloid=None if f[7]=="-" else bytes.fromhex(f[7])
        R=self.modify(user,key,self.row(side,px,lots,f[5],ro,cloid),int(f[8]))
        tag=self.u(R,2); head="reply modify %#x"%tag
        if tag==0x3d:
            reason=self.q(R+8); require(reason>>63,"inner reason")
            head+=" %d"%(reason^LIMIT)
            if reason^LIMIT in (1,6): head+=" %016x"%self.q(R+0x10)
        self.tags=[]; require(len(self.logs)==before,"unexpected diagnostic")
        return [head]+self.state()
