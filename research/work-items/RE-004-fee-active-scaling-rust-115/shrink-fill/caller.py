"""RE-004 #3913. User and aggregate conversion at fill diagnostic boundaries. MIT."""
from pathlib import Path
from itertools import product
import sys

q=Path(__file__).resolve().parent
sys.path[:0]=[str(q.parent/p) for p in ("tree-fill","tree-shrink")]
import check_fill as fill
import shrink

assert shrink.m is fill.m
cases=[]
for sel,same,marker,key,sizes in product(
        (0,1),(0,1),(0,255),(2,1,0x80000000,0xffffffc2),
        [(31,32,31),(32,11,32),(12,31,1)]):
    probes=[(1,12000001,100,0)]+[(1,12000001,fill.top,h) for h in range(5)]
    probes.extend([(1,12000001,fill.top-18,1),(0,95238,100,0),(0,95239,100,0),
                   (1,606061,100,0)])
    for quote,price,seed,halt in probes:
        w=fill.fixture(sel,1,quote,price,1,2,0,1,4,0,1,2,4096,same)
        args,out=fill.book(w,key,marker,seed,sizes,halt,shrink)
        assert args[len(w)+3]==halt
        args=list(args)
        args[len(w)+3]+=8  # Tree fixture flag in driver only.
        cases.append((args,out))
print("events",sorted(fill.counts.items()))
fill.tree.report()
for j in [0,2,3,4,5,6,7,8,9]:
    print("sample",j,cases[j][1])
for name in ("user shrink","aggregate shrink","alias deque","alias tree pointer",
             "halt UserScaled","halt UserRaw","halt Key(0)","halt Key(1)",
             "halt AggregateScaled","halt AggregateRaw"):
    assert fill.counts[name],name
fill.compare(fill.q,cases,"tree.len() < 32","false")
fill.compare(fill.q,cases,"overflow(kind, *word)?;","*word = u64::MAX; overflow(kind, *word)?;")
fill.compare(fill.q,cases,"let index = usize::from(lane);","let index = usize::from(!lane);")
fill.compare(fill.q,cases,"if self.scaled >= 1_000_000 {\n                let pair =",
             "if self.scaled > 1_000_000 {\n                let pair =")
