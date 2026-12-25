"""RE-008 begin_block distribute_funding. Calls node #115's begin_block
0x54a9c70 from its entry (world and clock as in
RE-008-node115-begin-block-funding-guards) with distribute_funding due, one
dex and one funding row at exchange +0x4638, and stops at the per-dex
settlement 0x44770f0. Records every (key, rate bits) passed to the rate map
insert 0x4dcf640 and the missing-key vector (stack +0x2f0: cap, ptr, len)
when the row loop exits at 0x54aa129 (it is freed before the settlement).

Funding row (0x200 bytes), o = row+0x18 (layout of RE-014-funding-rate-value-115):
  o+0x48 multiplier map, o+0x90 interest map, o+0xd8 clamp map (entries of
  24 bytes: hash, key, f64 at +0x10; 0 or 1 entries here), o+0x120 sample
  ring (cap, ptr, head, len; 32-byte rows key, cap, ptr, len of f64),
  o+0x140 default clamp. Clearinghouse +0x10 item count, +0x50 dex index,
  +0x4c8 excluded keys (B-tree set: root, height, length).

  python3 -B research/work-items/RE-008-node115-begin-block-distribute-funding/distribute.py [--save|--check]
"""
import hashlib,random,struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-008-node115-begin-block-funding-guards"))
import guards as g
from guards import x,require

VECTORS=ROOT/"src/exchange/tests/data/distribute_funding_115.tsv"
INSERT=0x4dcf640; SETTLE=0x44770f0; LOOP_END=0x54aa129
DATE,SEC=0xfd0016,43200


def bits(v): return struct.unpack("<Q",struct.pack("<d",v))[0]


class Stop(Exception):
    pass


AFTER,END=0x51fc8f0,0x54aa9df
LOCKS=(0x54aa712,0x54aa79d,0x54aa9c6)
TIMER,TIMER_RESUME=0x54aa9a2,0x54aa9c2
THROUGH=ROOT/"src/exchange/tests/data/distribute_funding_through_115.tsv"


class Distribute(g.Begin):
    through=False

    def stub_settlement(self):
        """--through: 0x44770f0 and 0x51fc8f0 (called through GOT slots
        0x64e78a8 and 0x64ebc58) record their arguments and return
        without running, and the run goes on to the end of the phase at
        0x54aa9df."""
        self.through=True; self.settled=[]; self.locks=[]; self.timers=0

    def step(self,row):
        if self.through:
            if row.va==END: raise Stop
            if row.va in LOCKS: self.locks.append(row.va)
            # Both callees are reached through GOT slots that hold real
            # code, so they are cut at their entries and return at once.
            if row.va==SETTLE:
                self.settled.append(("settle",self.regs[x.RSI],self.regs[x.RDX]&255,self.regs[x.R8]))
                return self.pop()
            if row.va==TIMER:
                # 0x51eaff0 (metric handle for the phase timer) and the
                # record through GOT 0x64e1010 are not run: the handle's
                # one-time set-up reaches getenv. The run resumes at the
                # lock release 0x54aa9c2.
                self.timers+=1
                return TIMER_RESUME
            if row.va==AFTER:
                self.settled.append(("after",self.regs[x.RDI],self.regs[x.RDX],self.regs[x.RCX]))
                return self.pop()
        if row.va==INSERT:
            self.inserts.append((self.regs[x.RSI],self.xmm[0]&(2**64-1)))
        elif row.va==LOOP_END:
            mv=self.regs[x.RSP]+0x2f0
            self.missing=[self.q(self.q(mv+8)+8*i) for i in range(self.q(mv+16))]
        elif row.va==SETTLE and not self.through:
            raise Stop
        return super().step(row)


def run(image,case,patches=None,through=False):
    dex,count,samples,interest,clamp,mult,default,excluded=case
    w=Distribute(image,{}) if patches is None else None
    if w is None:
        class P(Distribute):
            def __init__(s,image,stops):
                g.copy_replay.Copy.__init__(s,image,patches); s.stops=stops; s.slots[g.CLOCK_SLOT]=s.clock_gettime
        w=P(image,{})
    w.inserts=[]
    if through: w.stub_settlement()
    w.build([g.r.USERS["A"]])
    S=w.S; CH=w.q(S+0x1338)
    w.words(S+0x60,DATE|(SEC<<32)); w.memory.write(S+0x68,4,0)
    for f,_,_,_ in g.PHASES.values(): w.words(S+f,g.NEVER,0)
    w.words(S+0x4cc8,1000,0)
    w.words(CH+0x10,count); w.words(CH+0x50,dex)
    if excluded:
        node=w.zero(0x68); w.memory.write(node+0x62,2,len(excluded))
        for i,k in enumerate(sorted(excluded)): w.words(node+8+8*i,k)
        w.words(CH+0x4c8,node,0,len(excluded))
    ROW=w.zero(0x200); w.words(S+0x4630,1,ROW,1); o=ROW+0x18
    for off,table in ((0x48,mult),(0x90,interest),(0xd8,clamp)):
        if table:
            (k,v),=table.items(); e=w.zero(24); w.words(e,0,k,bits(v)); w.words(o+off,1,e,1)
        else: w.words(o+off,0,8,0)
        w.words(o+off+0x38,1,2)
    cap=max(1,len(samples)); RING=w.zero(32*cap)
    for i,(k,vals) in enumerate(sorted(samples.items())):
        V=w.new(8*max(1,len(vals)),b"".join(struct.pack("<d",v) for v in vals) or bytes(8))
        w.words(RING+32*i,k,max(1,len(vals)),V,len(vals))
    w.words(o+0x120,cap,RING,0,len(samples)); w.words(o+0x140,bits(default))
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(g.BEGIN,(ctx,))
    except Stop: pass
    else: raise AssertionError("settlement not reached")
    if through:
        # Each ring entry is (key, capacity, pointer, length).
        rows=[tuple(w.q(RING+32*i+8*k) for k in range(4)) for i in range(len(samples))]
        return dict(settled=w.settled,locks=w.locks,timers=w.timers,rows=rows,S=S,CH=CH,ROW=ROW)
    return w.inserts,w.missing


def fmt(d): return ",".join(f"{k}:{bits(v):016x}" for k,v in sorted(d.items())) or "-"


def line(case,inserts,missing):
    dex,count,samples,interest,clamp,mult,default,excluded=case
    s=";".join(f"{k}:"+",".join(f"{bits(v):016x}" for v in vals) for k,vals in sorted(samples.items())) or "-"
    return " ".join([str(dex),str(count),s,fmt(interest),fmt(clamp),fmt(mult),f"{bits(default):016x}",
                     ",".join(map(str,sorted(excluded))) or "-","=>",
                     ",".join(f"{k}:{v:016x}" for k,v in inserts) or "-",",".join(map(str,missing)) or "-"])


def cases():
    yield (0,1,{0:[0.001,0.003]},{},{},{},0.0005,())
    yield (0,1,{},{},{},{},0.0005,())
    yield (0,1,{0:[]},{},{},{},0.0005,())
    yield (0,3,{1:[0.0002]},{},{},{},0.0005,(2,))
    yield (0,3,{},{},{},{},0.0005,(0,1,2))
    yield (1,2,{10001:[0.01,-0.02,0.005]},{},{},{},0.0005,())
    yield (0,2,{0:[-0.004],1:[0.0001,0.0001]},{0:0.0002},{1:0.00001},{0:2.0},0.001,())
    yield (0,1,{0:[1.0]},{},{},{},float("inf"),())
    yield (0,1,{0:[0.0]},{0:-0.0},{0:0.0},{},0.0,())
    rng=random.Random(0x54a9c70)
    for _ in range(40):
        dex=rng.choice((0,0,0,1)); count=rng.randrange(1,5); base=10000*dex
        keys=[base+i for i in range(count)]
        samples={k:[rng.choice((-1,1))*rng.random()*rng.choice((1e-4,1e-3,1e-2)) for _ in range(rng.randrange(0,5))]
                 for k in keys if rng.random()<0.7}
        pick=lambda: {rng.choice(keys):rng.choice((1e-4,-2e-4,5e-4,0.0))} if rng.random()<0.4 else {}
        mult={rng.choice(keys):rng.choice((0.5,2.0,1.0))} if rng.random()<0.3 else {}
        excluded=tuple(sorted({rng.choice(keys) for _ in range(rng.randrange(0,3))}))
        yield (dex,count,samples,pick(),pick(),mult,rng.choice((0.0005,0.0001,0.004)),excluded)


def through_line(case,out):
    """Calls in order (settle: clearinghouse is the dex row, byte argument;
    after: first argument relative to the exchange, third is settle's
    output), then each sample entry as key:capacity:length, then the lock
    sites passed."""
    S,CH=out["S"],out["CH"]; calls=[]; settle_out=None
    for c in out["settled"]:
        if c[0]=="settle":
            calls.append(f"settle:+{c[1]-CH:#x}:{c[2]}")
        else:
            calls.append(f"after:+{c[1]-S:#x}")
    entries=",".join(f"{k}:{cap}:{n}" for k,cap,_,n in sorted(out["rows"])) or "-"
    return " ".join([line(case,[],[]).split(" =>")[0],"=>",";".join(calls),entries,
                     ",".join(hex(a) for a in out["locks"])])


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301","node #115")
    lines=[line(c,*run(image,c)) for c in cases()]
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    n=sum(1 for l in lines if l.split("=> ")[1].split()[0]!="-")
    print(f"cases {len(lines)} with inserts {n} missing keys {sum(len(l.split()[-1].split(',')) for l in lines if not l.endswith(' -'))}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())
    if "--through" in sys.argv:
        rows=[through_line(c,run(image,c,through=True)) for c in cases()]
        t="\n".join(rows)+"\n"
        if "--save" in sys.argv: THROUGH.write_text(t)
        elif "--check" in sys.argv: require(THROUGH.read_text()==t,"through vectors drift")
        print(f"through cases {len(rows)} settle calls {sum(r.count('settle:') for r in rows)} "
              f"after calls {sum(r.count('after:') for r in rows)} "
              f"all lengths zero {all(e.endswith(':0') for r in rows for e in r.split()[-2].split(',') if e!='-')}")
        print("through vectors sha256",hashlib.sha256(t.encode()).hexdigest())
        if "--controls" in sys.argv:
            sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
            from verify import inverted
            directed=[c for c in cases() if c[2]][:9]
            want={id(c):through_line(c,run(image,c,through=True)) for c in directed}
            for at,what in THROUGH_CONTROLS:
                changed=0
                for c in directed:
                    try: got=through_line(c,run(image,c,inverted(image,at),through=True))
                    except Exception as e: got=type(e).__name__
                    changed+=got!=want[id(c)]
                print(f"through control {at:#x} {what}: {changed}/{len(directed)} cases with samples change")
    if "--controls" in sys.argv:
        sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
        from verify import inverted
        directed=list(cases())[:9]
        for at,what in CONTROLS:
            changed=0
            for c,l in zip(directed,lines):
                try: got=line(c,*run(image,c,inverted(image,at)))
                except Exception as e: got=type(e).__name__
                changed+=got!=l
            print(f"control {at:#x} {what}: {changed}/{len(directed)} directed cases change")


THROUGH_CONTROLS=((0x54aa2da,"je on capacity 0 of the sample ring"),
                  (0x54aa366,"jne kind 2 (ring) of the sample map"),
                  (0x54aa376,"je end of the ring entries"),
                  (0x54aa293,"jne word +0x138 differs from 1<<63"))
CONTROLS=((0x54aa06c,"je after the rate call (rate present)"),
          (0x54aa07f,"ja key > 0x270f (no missing entry)"),
          (0x54aa0d5,"je key found in the excluded set"),
          (0x54aa0b3,"je end of the excluded node keys"))


if __name__=="__main__":
    main()
