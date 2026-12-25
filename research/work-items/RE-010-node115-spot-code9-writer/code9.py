"""RE-010 spot code 9: where node #115 writes status code 9.

Reruns the RE-010-node115-spot-whole-call sequences that produce status
code 9 (self_trade, random_8, random_13, random_15, random_19), plus four
sequences between the exempt addresses P and Q of 0x421a520, through the
spot placement 0x58fe4d0 whole in tools/x86_115.py (events.Events world),
and records for every status record with word +8 = 1<<63 that is appended
to the event vector:

  * the instruction that last wrote its code byte +0x110 before the copy;
  * the entries to 0x58e06e0 (return address, r9b) and to 0x58e1f40;
  * the engine's per-maker decision byte (frame +0x4f0, read into r14d at
    0x590725e, dispatched by the jump table at 0x5907631).

  python3 -B research/work-items/RE-010-node115-spot-code9-writer/code9.py [--save|--check]
  python3 -B research/work-items/RE-010-node115-spot-code9-writer/code9.py --controls
"""
import collections,hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-010-node115-spot-whole-call-events"))
import events as e
s=e.s; x=e.x; LIMIT=e.LIMIT; require=e.require; o=s.o

DIGEST="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=ROOT/"src/exchange/tests/data/spot_code9_115.tsv"
OLD=("self_trade","random_8","random_13","random_15","random_19")
DECISION=0x5907267      # test r14d, r14d: the per-maker decision byte just loaded at 0x590725e
REMOVE=0x58e06e0        # removal with a status code (r9d)
STATUS=0x58e1f40        # builds the 1<<63 status record; the code goes to +0x110 at 0x58e27a8
CODE9=0x590779d         # immediate of mov byte [rax+rcx*8+0x20], 9 (decision 2)
CODE10=0x5907729        # immediate of mov byte [rax+rcx*8+0x20], 0xa (decision 1)
SAME_USER=0x5906b62     # je 0x5906ba3: maker user == taker user -> decision 2
MAKER_EXEMPT=0x5906ba1  # je 0x5906bb0: maker not exempt (0x421a520) -> not decision 2


def exempt_cases():
    yield "exempt_pair","PQA",{},[o("P",0,50000,20000),o("Q",1,50000,30000),o("A",0,50000,20000)]
    yield "exempt_one","APQ",{},[o("A",0,50000,20000),o("P",1,50000,20000),o("Q",0,50100,20000),o("P",1,50100,20000)]
    yield "exempt_ioc","PQ",{},[o("P",0,50000,20000),o("P",0,50100,20000),o("Q",1,50000,40000,1)]
    yield "exempt_and_user","PQA",{},[o("P",0,50000,20000),o("A",0,50000,20000),o("Q",1,50000,40000)]


class Trace(e.Events):
    def __init__(self,*a,**k):
        super().__init__(*a,**k)
        self.last={}; self.pc=0; self.log=collections.Counter()
        mem=self.memory; write=mem.write; put=mem.put_bytes; me=self
        def w(addr,count,value):
            write(addr,count,value)
            for i in range(count): me.last[addr+i]=me.pc
        def p(addr,data):
            put(addr,data)
            if len(data)<=16:
                for i in range(len(data)): me.last[addr+i]=me.pc
        mem.write=w; mem.put_bytes=p

    def step(self,row):
        self.pc=row.va
        if row.va==DECISION: self.log["decision",self.regs[x.R14]&0xff]+=1
        elif row.va==REMOVE: self.log["remove",hex(self.q(self.regs[x.RSP])),self.regs[x.R9]&0xff]+=1
        elif row.va==STATUS: self.log["status",hex(self.q(self.regs[x.RSP])),self.regs[x.R9]&0xff]+=1
        return super().step(row)

    def copy(self,c):
        d,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        if n==0x2c8 and self.q(src)==3 and self.q(src+8)==LIMIT:
            self.log["code",self.u(src+0x110,1),hex(self.last.get(src+0x110,0))]+=1
        return super().copy(c)


def cases():
    old={c[0]:c for c in s.scenarios()}
    return [old[n] for n in OLD]+list(exempt_cases())


def run(image,case,patches=None):
    w,lines=s.run(image,case,patches,kind=Trace); lines[0]+=" events"
    return lines,w.log


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==DIGEST,"node #115")
    if "--controls" in sys.argv: return controls(image)
    lines=[]; total=collections.Counter()
    events=(ROOT/"src/exchange/tests/data/spot_events_call_115.tsv").read_text()
    for case in cases():
        got,log=run(image,case)
        if case[0] in OLD: require("\n".join(got)+"\n" in events,f"{case[0]}: differs from spot_events_call_115.tsv")
        else: lines+=got
        total+=log
        if "--lines" in sys.argv and case[0].startswith("exempt"): print("\n".join(got))
        nine=sum(v for k,v in log.items() if k[0]=="code" and k[1]==9)
        print(f"{case[0]}: code-9 records {nine}, decisions "+" ".join(f"{k[1]}:{v}" for k,v in sorted(log.items()) if k[0]=="decision")
              +"; status codes "+" ".join(f"{k[1]}@{k[2]}:{v}" for k,v in sorted(log.items()) if k[0]=="code"))
    print("totals:")
    for k,v in sorted(total.items(),key=str): print("  "+" ".join(map(str,k)),v)
    nine=sum(v for k,v in total.items() if k[0]=="code" and k[1]==9)
    require(all(k[2]=="0x58e27a8" for k in total if k[0]=="code" and k[1]==9),"code 9 written at 0x58e27a8")
    require(total["decision",2]==nine,"one decision 2 per code-9 record")
    require(sum(v for k,v in total.items() if k[0]=="remove" and k[2]==9)==nine,"one 0x58e06e0 call with r9b 9 per code-9 record")
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    print(f"code-9 records {nine} in {len(cases())} sequences; exempt vectors {len(lines)} lines sha256 {hashlib.sha256(text.encode()).hexdigest()}")


def controls(image):
    picks=[c for c in cases() if c[0] in ("self_trade","exempt_pair","exempt_one","exempt_ioc")]
    base={c[0]:run(image,c)[0] for c in picks}
    sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
    import verify
    edits=[("code 9 immediate 9 -> 42",{CODE9:42}),("code 10 immediate 10 -> 43",{CODE10:43}),
           ("invert 0x5906b62 (same user)",verify.inverted(image,SAME_USER)),
           ("invert 0x5906ba1 (maker exempt)",verify.inverted(image,MAKER_EXEMPT))]
    for label,patch in edits:
        out=[]
        for c in picks:
            try: got=run(image,c,patch)[0]
            except Exception as ex: out.append(f"{c[0]} stops {type(ex).__name__}"); continue
            b=base[c[0]]
            if got==b: out.append(f"{c[0]} same"); continue
            moved=[l for l in got if l not in b]; lost=[l for l in b if l not in got]
            only=len(got)==len(b) and all(g==bb or (g.startswith("event 3 42 ") and bb.startswith("event 3 9 ") and g.split(" ",3)[3]==bb.split(" ",3)[3]) for g,bb in zip(got,b))
            out.append(f"{c[0]} differs ({len(lost)} lines lost, {len(moved)} new"+(", only code 9 -> 42" if only else "")+")")
        print(f"control {label}: "+"; ".join(out))


if __name__=="__main__":
    main()
