"""Accept a no-error terminal partition only if all intervals have a common split history."""
from functools import lru_cache
from pathlib import Path
import sys

from schedule import intervals
from capture import P,require


def valid(calls,workers,injected):
    want={(a,b) for a,b in calls}
    if not calls or [i for a,b in calls for i in range(a,b)]!=list(range(59)):
        return False

    @lru_cache(None)
    def can(lo,hi,b,moved):
        if hi-lo<2 or (not moved and b==0):
            return (lo,hi) in want
        if (lo,hi) in want:
            return False
        half=lo+(hi-lo)//2
        n=max(workers,b//2) if moved else b//2
        injected_here=lo==0 and hi==59 and injected
        return can(lo,half,n,injected_here) and any(can(half,hi,n,flag) for flag in {injected_here,True})

    return can(0,59,workers,False)


def verify(text):
    seen=set()
    for row in text.splitlines():
        if not row.startswith(("local ","injected ")):
            continue
        mode,count,*fields=row.split()
        require(fields[:7]==["successes","2","single_failures","236","paired_failures","58","intervals"],
                "incomplete behavioral run")
        w=int(count)
        injected=mode=="injected"
        require((mode,w) not in seen,"duplicated run")
        seen.add((mode,w))
        got=[tuple(map(int,item.split("-"))) for item in fields[7:]]
        possible,n=intervals(w,injected)
        require(len(got) in n and set(got)<={(a,b) for _,a,b in possible}
                and valid(got,w,injected),"invalid partition")
        require(not valid([(0,59)],w,injected) and not valid(got[1:],w,injected),"bad launch accepted")
        if w==1:
            require(len(got)==(8 if injected else 2),"single thread nonreentrant control")
            require(not valid(got,w,not injected),"mode error")
        print(mode,w,"passes, no-stop zip intervals",len(got))
    require(seen=={(m,w) for m in ("local","injected") for w in (1,2,8,32)},"driver omission")
    print("verified 16 successes including reuse, 1888 individual and 464 paired failure launches")


if __name__=="__main__":
    verify((Path(sys.argv[1]) if sys.argv[1:] else P/"behavior.log").read_text())
