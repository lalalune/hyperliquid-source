"""The stored-order scan of node #115's book, 0x591c1e0, run whole.

0x54d57b0 calls 0x591c1e0(out, book, exchange) at 0x54d6d35. The function
reads the best bid and ask of the book (0x50eaf10 on book +0xa8), the price
word +0x20 of the asset's 0x60-byte row in the clearinghouse at exchange +0x7c8
(row vector at clearinghouse +0x150/+0x158, asset modulo 10000), and walks the
stored orders of every owner (book +0xe8). For a trailing order (value tag 1)
it moves the best price (value +0xd0), rewrites the stored price (value +0x90)
and decides whether the trigger price is reached; for a trigger order (tag 2)
it compares the trigger price with the asset price. It returns the selected
orders. This world extends RE-006-i3915-trailing-activation with:

  mark <px>    writes the price word +0x20 of the asset row (the world starts
               with 50000 there and at +0, the oracle the shaper reads)
  scan         calls 0x591c1e0 and prints its result
  sweep        scan, then `activate` each selected (owner, oid) in the order
               of the result (a world choice: the caller's own loop in
               0x54d57b0 is not run here)

The result (0x30 bytes): a first word 2^63 means none (no best bid or ask).
Otherwise a Vec of 0x20-byte rows (+0 oid, +8 owner, 20 bytes; +0x1c is not
printed), the midpoint of best bid and ask at +0x18, the price at +0x20 and the
asset at +0x28. The reply line is

  reply scan <mid> <px> <asset> <owner>:<oid> ...   or   reply scan none
"""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-trailing-activation"))
import replay_trailing as rt
r,x,require=rt.r,rt.x,rt.require
ra=rt.ra
LIMIT=r.LIMIT
SCAN=0x591c1e0


class ScanWorld(rt.TrailingWorld):
    def asset_row(self):
        CH=self.q(self.S+self.field(0x7c8)); require(CH==self.CH,"clearinghouse")
        require(self.q(CH+0x158)==1,"one asset row"); return self.q(CH+0x150)

    def scan(self):
        OUT=self.new(0x30,b"\xa5"*0x30)
        self.call(SCAN,(OUT,self.B,self.S))
        if self.q(OUT)==LIMIT: return None
        cap,ptr,n=(self.q(OUT+o) for o in (0,8,16))
        require(n<=cap,"result Vec")
        rows=[(self.b(ptr+0x20*i+8,20),self.q(ptr+0x20*i)) for i in range(n)]
        return self.q(OUT+0x18),self.q(OUT+0x20),self.q(OUT+0x28),rows

    def scan_line(self,res):
        if res is None: return "reply scan none"
        mid,px,asset,rows=res
        return " ".join(["reply scan %d %d %d"%(mid,px,asset)]+["%s:%d"%(self.name(u),o) for u,o in rows])

    def transact(self,op):
        kind,*f=op.split()
        if kind=="mark":
            self.words(self.asset_row()+0x20,int(f[0])); return []
        if kind not in ("scan","sweep"): return super().transact(op)
        before=len(self.logs)
        res=self.scan(); require(len(self.logs)==before,"unexpected diagnostic")
        out=[self.scan_line(res)]+self.state()
        if kind=="sweep" and res is not None:
            for u,o in res[3]:
                line="activate %s %d"%(self.name(u),o)
                out.append("> "+line); out.extend(super().transact(line))
        return out
