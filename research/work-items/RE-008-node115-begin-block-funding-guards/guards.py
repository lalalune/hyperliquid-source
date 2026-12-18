"""RE-008 begin_block funding guards. Calls node #115's begin_block
0x54a9c70 from its entry in tools/x86_115.py (exchange as the first word of
the context argument) and stops when the first two timed phases decide:

  distribute_funding    period/last at exchange +0x4cc8/+0x4cd0
                        runs: 0x54a9edf   skipped: 0x54aa9df
  update_funding_rates  period/last at exchange +0x4cd8/+0x4ce0
                        runs: 0x54aaae8   skipped: 0x54ab437

Each line: phase, time words at exchange +0x60, period, last bucket before,
then whether the phase runs and the last bucket after.

  python3 -B research/work-items/RE-008-node115-begin-block-funding-guards/guards.py [--save|--check]
"""
import hashlib,itertools,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-006-node115-engine-copy"))
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import copy_replay
import replay as r
from replay import x,require

VECTORS=ROOT/"src/exchange/tests/data/begin_block_guards_115.tsv"
BEGIN=0x54a9c70
PHASES={"distribute_funding":(0x4cc8,0x54a9edf,0x54aa9df,0x929db8),
        "update_funding_rates":(0x4cd8,0x54aaae8,0x54ab437,0x929df5)}
CLOCK_SLOT=0x64e1248  # clock_gettime import used by Instant::now 0x5c842e0
NEVER=1<<62


class Decided(Exception):
    pass


class Begin(copy_replay.Copy):
    """The world of the engine copy: begin_block reads the dex rows at +0x1338."""
    def __init__(self,image,stops):
        super().__init__(image)
        self.stops=stops
        self.slots[CLOCK_SLOT]=self.clock_gettime

    def clock_gettime(self,cpu):
        # The monotonic reading only feeds the step timers.
        self.words(cpu.regs[x.RSI],1000,0); cpu.regs[x.RAX]=0

    def step(self,row):
        if row.va in self.stops:
            self.decided=self.stops[row.va]; raise Decided
        return super().step(row)


def decide(image,phase,date,sec,ns,period,last):
    field,runs,skips,_=PHASES[phase]
    w=Begin(image,{runs:1,skips:0})
    w.build([r.USERS["A"]])
    S=w.S
    w.memory.put_bytes(S+0x60,bytes(12))
    w.words(S+0x60,date|(sec<<32)); w.memory.write(S+0x68,4,ns)
    for f,_,_,_ in PHASES.values(): w.words(f+S,NEVER,0)
    w.words(S+field,period,last)
    ctx=w.zero(8); w.words(ctx,S)
    try: w.call(BEGIN,(ctx,))
    except Decided: pass
    else: raise AssertionError("no decision")
    return w.decided,w.q(S+field+8)


def cases():
    dates=(0xf6401a,0xfd0016,0xfd0b86)
    times=((0,0),(25,0),(59,999_999_999),(86_399,999_999_999),(43_200,500_000_000),(59,1_500_000_000),(86_399,1_999_999_999))
    for phase,date,(sec,ns) in itertools.product(PHASES,dates,times):
        for period in (1,1000,60_000,3_600_000):
            yield phase,date,sec,ns,period,0
        # last bucket at, just below and above the current one
        yield phase,date,sec,ns,1000,"cur-1"
        yield phase,date,sec,ns,1000,"cur"
        yield phase,date,sec,ns,1000,"cur+1"


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301","node #115")
    for phase,(_,_,_,name) in PHASES.items():
        o=image.offset(name); require(image.blob[o:o+len(phase)]==phase.encode(),"phase name")
    lines=[]; runs=0
    for phase,date,sec,ns,period,last in cases():
        if isinstance(last,str):
            # current bucket as the target computes it: run once with last 0, period 1000
            _,cur=decide(image,phase,date,sec,ns,1000,0)
            last=max(0,cur+{"cur-1":-1,"cur":0,"cur+1":1}[last])
        ran,after=decide(image,phase,date,sec,ns,period,last)
        runs+=ran
        lines.append(f"{phase} {date:#x} {sec} {ns} {period} {last} {ran} {after}")
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    print(f"cases {len(lines)} runs {runs} skips {len(lines)-runs}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
