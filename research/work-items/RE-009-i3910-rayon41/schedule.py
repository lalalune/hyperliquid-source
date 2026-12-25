"""Conservative enumeration for a fixed nonempty Rayon registry. No runtime assumptions on size."""
from collections import defaultdict
from functools import lru_cache

from capture import eq, require


def intervals(workers, injected, mode="either"):
    """Return possible worker calls, possible no-stop counts.

    The registry remains stable for the whole join. Below the first join,
    the left arm inherits false. The queued right can enter through the
    callback (true), or run inline with the join's inherited flag. These
    choices model machine branches. They need not be simultaneously
    realizable by a particular scheduler.
    """
    require(workers > 0 and mode in ("either","take","queue"), "worker domain")

    @lru_cache(None)
    def visit(lo,hi,depth,b,moved):
        require(0<=lo<hi<=59 and depth<=6,"partition bounds")
        n=hi-lo
        if n<2 or (not moved and b==0):
            return {(depth,lo,hi)}, {1}
        m=lo+n//2
        next_b=max(workers,b//2) if moved else b//2
        moved_left=bool(injected and not depth)
        choices=({moved_left,True} if mode=="either" else {moved_left or mode=="queue"})
        left,nleft=visit(lo,m,depth+1,next_b,moved_left)
        right,nright=set(),set()
        for moved_right in choices:
            calls,ns=visit(m,hi,depth+1,next_b,moved_right)
            right.update(calls)
            nright.update(ns)
        return left|right, {a+b for a in nleft for b in nright}

    return visit(0,59,0,workers,False)


def per_leaf(workers,injected):
    """Independent bit-path computation, using depletion distance since the latest migration."""
    result=set()
    for slot in range(59):
        lo,hi=0,59
        steps=[]
        while hi-lo>1:
            m=(lo+hi)//2
            right=slot>=m
            steps.append(right)
            if right:
                lo=m
            else:
                hi=m
        # Bit set at depth j iff this path takes a right callback at j.
        for picks in range(1<<len(steps)):
            lo,hi=0,59
            stop_depth=workers.bit_length()
            for depth in range(7):
                migrated=(injected if depth==1 else False) or (
                    depth>0 and steps[depth-1] and (picks>>(depth-1)) & 1)
                if migrated:
                    stop_depth=depth+1+workers.bit_length()
                if hi-lo==1 or depth==stop_depth:
                    result.add((depth,lo,hi))
                    break
                m=(lo+hi)//2
                if steps[depth]:
                    lo=m
                else:
                    hi=m
    return result


def count_for(rows):
    return dict(slots=len(rows),tables=len({r["table"] for r in rows}),
                visits=len({r["visitor"] for r in rows}),
                creates=len({r["constructor"] for r in rows}))


def summary(g):
    whole=set(map(tuple,g.base["rayon"]["possible_intervals"]))
    eq(len(whole),117,"transport tree")
    by_mode={}
    tree=set()
    pairs=defaultdict(set)
    log=[]
    for injected in (False,True):
        label="injected" if injected else "local"
        states={}
        for w in range(1,65):
            calls,counts=intervals(w,injected)
            eq(per_leaf(w,injected),calls,"depletion crosscheck")
            least,most=intervals(w,injected,"take"),intervals(w,injected,"queue")
            for terms in (least,most):
                flat=[i for depth,l,r in sorted(terms[0]) for i in range(l,r)]
                eq(sorted(flat),list(range(59)),"no duplicate slot")
                eq(terms[1],{len(terms[0])},"worker count")
            eq((len(least[0]),len(most[0])),(min(counts),max(counts)),"choice extrema")
            level=min(32,1<<(w.bit_length()-1))
            level_state=(calls,counts,least[0],most[0])
            eq(states.setdefault(level,level_state),level_state,"budget bucket")
        for w,(calls,counts,least,most) in states.items():
            level={}
            for depth in sorted({t[0] for t in calls}):
                active=sorted((lo,hi) for j,lo,hi in calls if j==depth)
                slots=sorted({i for l,r in active for i in range(l,r)})
                for i in slots:
                    pairs[(label,w,i)].add(depth)
                level[depth]=dict(intervals=active,**count_for([g.rows[i] for i in slots]))
                tree.update(active)
            by_mode[label+str(w)]=dict(by_depth=level,no_stop_counts=sorted(counts),
                no_further_queue=sorted(least),always_queue=sorted(most))
            log.append(f"{label} W={w}..{2*w-1 if w<32 else 'max'} "
                       f"calls {min(counts)}..{max(counts)} candidate_intervals {len(calls)} "
                       + " ".join(f"d{k}:{v['slots']}/{v['visits']}/{v['creates']}" for k,v in level.items()))
    eq(whole-tree,{(0,59)},"only root is never consumed as a unit")
    eq(tree-whole,set(),"new intervals")
    eq(len(pairs),59*12,"receiver reachability")
    return by_mode,log,pairs
