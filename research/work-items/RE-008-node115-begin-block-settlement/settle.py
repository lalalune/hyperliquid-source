"""MIT. Node #115 begin_block 0x54a9c70 with the per-dex settlement
0x44770f0 run whole (rayon split, map, reduce, sort, collection), up to
the end of the distribute_funding phase 0x54aa9df.

World: RE-008-node115-begin-block-distribute-funding (distribute.py
--through): one dex, one funding row, the phase timer record skipped, and
0x51fc8f0 cut at its entry (its arguments are recorded).

Stubs, exactly (everything else on the settlement path is target code):
  0x5bbd780  returns the address of rayon's WORKER_THREAD_STATE slot
             (target: fs:[0]-0x488). The stub returns TLS, a zeroed block
             with [TLS] = WORKER = TLS+0x100, [WORKER+0x110] = REGISTRY =
             TLS+0x300 and [REGISTRY+0x208] = the thread count.
  0x3b914d3, 0x3b914f4  `mov rdx, fs:[r15]` with r15 = -0x488 (the same
             slot read directly). tools/x86_115.py ignores segment
             prefixes, so both instructions are replaced by rdx = WORKER.
  0x432bd30  pop from the worker's local deque. The target's push writes
             the job (pointer, vtable) to slot [QUEUE+0x108] of SLOTS and
             increments it; the stub decrements and returns the last job
             (the target's own LIFO order) or, with order="fifo", the
             oldest job still queued. WORKER+0x118 = QUEUE, +0x120 = SLOTS,
             +0x128 = 32 slots.
Without the fs replacement 0x3b914c0 finds no worker and goes to the
global registry 0x5bbc210 -> 0x5c87d50 -> 0x5bbd570 -> 0x5bbc310 ->
0x5bc07a0 -> 0x5c9a340 and stops at the getenv call 0x5c8198d.

  python3 -B research/work-items/RE-008-node115-begin-block-settlement/settle.py --probe
"""
import collections,hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-008-node115-begin-block-distribute-funding"))
import distribute as d
from distribute import g,x,require

DIGEST="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORKER_SLOT=0x5bbd780; FS_READS=(0x3b914d3,0x3b914f4); POP=0x432bd30
PATH=(0x44770f0,0x3c6d940,0x3d9cb20,0x3ebf5a0,0x3b8b8c0,0x3914040,0x4205370,0x35c3610,0x3d73430,0x51fc8f0)
NAMES={0x44770f0:"settle",0x3c6d940:"collect",0x3d9cb20:"scheduler",0x3ebf5a0:"bridge",0x3b8b8c0:"join",
       0x3914040:"map",0x4205370:"user",0x35c3610:"reduce",0x3d73430:"records",0x51fc8f0:"event"}


class Settle(d.Distribute):
    threads=1; order="lifo"
    def setup_rayon(self):
        t=self.TLS=self.zero(0x1000); self.WORKER=t+0x100
        self.words(t,self.WORKER); self.words(self.WORKER+0x110,t+0x300); self.words(t+0x508,self.threads)
        self.QUEUE=self.zero(0x200); self.SLOTS=self.zero(16*32)
        self.words(self.WORKER+0x118,self.QUEUE,self.SLOTS,32)
        self.path=[]; self.pops=[]

    def step(self,row):
        va=row.va
        if va in NAMES: self.path.append(NAMES[va])
        if va==WORKER_SLOT:
            self.regs[x.RAX]=self.TLS; return self.pop()
        if va in FS_READS:
            self.regs[x.RDX]=self.WORKER; return va+4
        if va==POP:
            n=self.q(self.QUEUE+0x108)
            if n==0:
                self.regs[x.RAX]=0; self.regs[x.RDX]=0; self.pops.append(None)
            else:
                j=n-1 if self.order=="lifo" else 0
                job=(self.q(self.SLOTS+16*j),self.q(self.SLOTS+16*j+8))
                # Close the gap so the deque stays contiguous.
                for k in range(j,n-1):
                    self.memory.put_bytes(self.SLOTS+16*k,self.memory.bytes_at(self.SLOTS+16*(k+1),16))
                self.words(self.QUEUE+0x108,n-1)
                self.regs[x.RAX],self.regs[x.RDX]=job; self.pops.append(j)
            return self.pop()
        if va==d.SETTLE:
            self.settled.append(("settle",self.regs[x.RSI],self.regs[x.RDX]&255,self.regs[x.R8]))
            return super(d.Distribute,self).step(row)
        return super().step(row)


def world(image,users,threads=1,order="lifo",select_all=False):
    class W(Settle): pass
    W.threads=threads; W.order=order
    w=W(image,{}); w.inserts=[]; w.stub_settlement(); w.setup_rayon()
    w.build([g.r.USERS[c] for c in users])
    if select_all: w.memory.write(w.CH+0x140,1,1)
    return w


def probe(image,users,threads,select_all=True):
    w=world(image,users,threads,select_all=select_all)
    case=(0,1,{0:[0.001]},{},{},{},0.0005,())
    S=w.S; CH=w.CH
    w.words(S+0x60,d.DATE|(d.SEC<<32)); w.memory.write(S+0x68,4,0)
    for f,_,_,_ in g.PHASES.values(): w.words(S+f,g.NEVER,0)
    w.words(S+0x4cc8,1000,0); w.words(CH+0x10,1); w.words(CH+0x50,0)
    ROW=w.zero(0x200); w.words(S+0x4630,1,ROW,1); o=ROW+0x18
    for off in (0x48,0x90,0xd8): w.words(o+off,0,8,0); w.words(o+off+0x38,1,2)
    RING=w.zero(32); V=w.new(8,d.struct.pack("<d",0.001)); w.words(RING,0,1,V,1)
    w.words(o+0x120,1,RING,0,1); w.words(o+0x140,d.bits(0.0005))
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(g.BEGIN,(ctx,))
    except d.Stop: return w
    raise AssertionError("phase end not reached")


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==DIGEST,"node #115")
    if "--probe" in sys.argv:
        for users,threads in (("A",1),("ABC",1),("ABC",4),("ABCDEF",4),("ABCDE",2)):
            w=probe(image,users,threads)
            c=collections.Counter(w.path)
            print(f"probe users {len(users)} threads {threads}: phase end 0x54aa9df reached; "
                  +" ".join(f"{n}:{c[n]}" for n in NAMES.values())+f" pops {w.pops}")


if __name__=="__main__":
    main()
