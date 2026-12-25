"""RE-010 spot whole call: the event vector. Reruns the sequences of
RE-010-node115-spot-whole-call (node #115 spot placement 0x58fe4d0, engine
0x5905cf0, whole in tools/x86_115.py) and after each operation also prints
every 712-byte record that the target appended to the caller's event vector
(the seventh argument), in order:

  event 2 <80 bytes>          level change, the prefix of the record
  event 3 <code> <time> <user> <description>
                              status. Word +8 below 1<<63: code byte +0x129,
                              12-byte time +0xe8, user +0xf4, description at
                              +8 (layout of RE-010-node115-exchange-spot-description).
                              Word +8 equal to 1<<63: code byte +0x110, time
                              +0xf0, user +0xfc, description at +0x10; the
                              layout itself is not printed (counted in the
                              log), nor the other bytes of that variant
  event 3 end                 status record whose +8 word is (1<<63)+2
  event 6 <oid> <oid> <f0> <f1>   trade: the oids of the two fill sides in
                              the copied fill at +8, bytes +0x2b1/+0x2b2
  event 8 <oid> <oid> <price> <side>  participant: word +0x290, byte +0x29a
  event 10 <asset> <n> [<user> <k> <oid>...]  collection: asset +0x28, the
                              removal ring at +8 (48-byte groups)

Not printed: the record bytes after these fields, +0x108 and the payload
fields other than the two oids (the fill line already prints the fill).

  python3 -B research/work-items/RE-010-node115-spot-whole-call-events/events.py [--save|--check]
"""
import hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-010-node115-spot-whole-call"))
import spot_replay as s
from spot_replay import x,r,require,LIMIT

VECTORS=ROOT/"src/exchange/tests/data/spot_events_call_115.tsv"
RECORD=712
VARIANTS={}   # (status layout, code) -> count, for the log


class Events(s.Spot):
    def place(self,*a,**k):
        R,EV=super().place(*a,**k); self.ev=EV; return R,EV

    def text(self,a):
        n=self.q(a+16); require(n<64,"string"); return self.b(self.q(a+8),n).hex() or "-"

    def description(self,a,depth=0):
        require(depth<4,"description depth")
        out=[self.text(a+k) for k in (0,24,72)]
        out+=[str(self.q(a+k)) for k in range(0x60,0x90,8)]
        out+=[str(self.u(a+k,1)) for k in range(0x90,0x95)]
        out+=[self.b(a+0x95,16).hex() if self.u(a+0x94,1) else "-",str(self.u(a+0xa5,1))]
        count=self.q(a+0x40); require(count<8,"children"); out.append(str(count))
        for i in range(count): out+=self.description(self.q(a+0x38)+168*i,depth+1)
        return out

    def event(self,a):
        tag=self.q(a)
        if tag==2: return "event 2 "+self.b(a,80).hex()
        if tag==3:
            word=self.q(a+8)
            if word==LIMIT+2: return "event 3 end"
            if word==LIMIT:
                # Variant with the word 1<<63 at +8 (built at 0x5908921 in
                # the engine): description at +0x10, time +0xf0, user +0xfc,
                # code byte +0x110 (0x5908919 stores 1 there).
                code=self.u(a+0x110,1); VARIANTS["removed",code]=VARIANTS.get(("removed",code),0)+1
                return " ".join(["event 3",str(code),self.b(a+0xf0,12).hex(),
                                 self.name(self.b(a+0xfc,20)),*self.description(a+0x10)])
            require(word<LIMIT,"status variant %#x"%word)
            code=self.u(a+0x129,1); VARIANTS["plain",code]=VARIANTS.get(("plain",code),0)+1
            return " ".join(["event 3",str(code),self.b(a+0xe8,12).hex(),
                             self.name(self.b(a+0xf4,20)),*self.description(a+8)])
        if tag in (6,8):
            oids=[str(self.q(a+8+0x128*k+0xf8)) for k in range(2)]
            if tag==6: return " ".join(["event 6",*oids,str(self.u(a+0x2b1,1)),str(self.u(a+0x2b2,1))])
            return " ".join(["event 8",*oids,str(self.q(a+0x290)),str(self.u(a+0x29a,1))])
        if tag==10:
            cap,ptr,head,n=(self.q(a+8+8*i) for i in range(4)); require(n<=cap or cap==0,"ring")
            out=["event 10",str(self.q(a+40)),str(n)]
            for j in range(n):
                g=ptr+48*((head+j)%cap); k=self.q(g+40); require(k<64,"ids")
                out+=[self.name(self.b(g,20)),str(k)]+[str(self.q(self.q(g+32)+8*i)) for i in range(k)]
            return " ".join(out)
        raise AssertionError(f"event tag {tag}")

    def transact(self,op):
        self.ev=None
        out=super().transact(op)
        if self.ev is not None:
            n=self.q(self.ev+16); ptr=self.q(self.ev+8); require(n<64,"events")
            out+=[self.event(ptr+RECORD*i) for i in range(n)]
        return out


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301","node #115")
    lines=[]; tags={}
    for case in s.scenarios():
        _,got=s.run(image,case,kind=Events); got[0]+=" events"; lines+=got
        for l in got:
            if l.startswith("event "):
                t="3_end" if l=="event 3 end" else l.split()[1]
                tags[t]=tags.get(t,0)+1
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    print(f"sequences {len(s.scenarios())} lines {len(lines)} events",
          " ".join(f"{k.replace(' ','_')}:{v}" for k,v in sorted(tags.items())))
    print("status layouts and codes:"," ".join(f"{k}/{c}:{n}" for (k,c),n in sorted(VARIANTS.items())))
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
