"""Activation of a stored (trigger) order by node #115's book function 0x58f1c20.

0x5593ec0 (the per-asset closure that 0x54d57b0 runs) calls
  0x58f1c20(out, book, &{oid u64, user [u8;20], pad}, rcx, r8, exchange, &events)
and hands the events to the journal 0x593a7a0. This world extends the trigger
world of RE-006-i3915-trigger-modify (stored orders are created by `modify`
with a trigger lane) with one operation:

  activate <user> <oid>

Its reply line decodes the 0x58-byte result:
  first word below 2^63  -> Ok: fills Vec at +0 (0x278-byte rows), a second Vec at +0x18, oid at +0x38
  2^63                   -> placement error: reason word at +8 (as `modify` prints it)
  2^63+1                 -> price refusal: price +8, text (ptr +0x10, len +0x18), oid +0x20, side +0x3c
  2^63+2 / 2^63+3        -> owner / order not found
Then the event records (all tags must be known) and the state lines."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-trigger-modify"))
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-modify-whole-call"))
import replay_trigger as rt
r,x,require=rt.r,rt.x,rt.require
LIMIT=r.LIMIT
ACTIVATE=0x58f1c20
KNOWN=(2,3,10,"end")


class ActivateWorld(rt.TriggerWorld):
    def activate(self,user,oid):
        OUT=self.new(0x58,b"\xa5"*0x58); K=self.zero(32); self.words(K,oid); self.memory.put_bytes(K+8,user)
        EV=self.new(24); self.words(EV,0,8,0)
        # rcx and r8 as 0x5593ec0 passes them (captures +0x10 and +0x18): not read on
        # the paths run here (rcx is overwritten before any read; r8 only spilled).
        self.call(ACTIVATE,(OUT,self.B,K,0,0,self.S,EV))
        return OUT,EV

    def transact(self,op):
        kind,*f=op.split()
        if kind!="activate": return super().transact(op)
        before=len(self.logs)
        OUT,EV=self.activate(r.USERS[f[0]],int(f[1]))
        tag=self.q(OUT); raw=[]; fills=[]
        if tag<LIMIT:
            raw=[self.q(OUT+8)+0x278*i for i in range(self.q(OUT+16))]
            self.R_fill=lambda j: raw[j]; fills=[self.fill_line(a) for a in raw]
            head="reply activate ok %d %d %d"%(self.q(OUT+0x38),len(raw),self.q(OUT+0x28))
        elif tag==LIMIT:
            reason=self.q(OUT+8); require(reason>>63,"inner reason")
            head="reply activate error %d"%(reason^LIMIT)
            if reason^LIMIT in (1,6): head+=" %016x"%self.q(OUT+0x10)
        elif tag==LIMIT+1:
            text=self.b(self.q(OUT+0x10),self.q(OUT+0x18)).decode()
            require(self.b(OUT+0x28,20)==r.USERS[f[0]],"refusal user")
            head="reply activate price %d %s %d %d"%(self.q(OUT+8),text,self.q(OUT+0x20),self.u(OUT+0x3c,1))
        elif tag in (LIMIT+2,LIMIT+3):
            head="reply activate missing %d"%(tag-LIMIT)
        else: raise x.Halt("activation result %#x"%tag)
        out,tags=self.events(EV,fills,raw)
        require(all(t in KNOWN for t in tags),"event tags %r"%tags)
        # 0x58f1c20 pushes no fill records (tags 6/8); its caller's journal does not
        # see the fills through the event vector.
        require(6 not in tags and 8 not in tags,"no fill events")
        self.tags=tags; require(len(self.logs)==before,"unexpected diagnostic")
        return [head]+fills+out+self.state()
