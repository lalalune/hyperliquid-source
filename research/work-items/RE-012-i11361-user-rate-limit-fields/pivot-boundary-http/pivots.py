# SPDX-License-Identifier: MIT
"""RE-012 #11361. Which side receives the upward carry at edges 5/6/7?"""
from pathlib import Path
import runpy

base = Path(__file__).resolve().parent.parent/'full-grandparent-http/raise.py'
run = runpy.run_path(str(base))['run']
state = run.__globals__
leaf,top,root,branch,upper,crown,siblings,transfers = (
    state[k] for k in 'leaf top root branch upper crown siblings transfers'.split())
plans = [state[k] for k in ('before','debit','settled')]
ordinary = transfers[:4]+transfers[8:]


def fixture(rank,pivot):
    # Every cold subtree spans exactly 35 consecutive opaque keys.
    cuts = list(range(5-36*(rank-1),6,36))+[190+36*i for i in range(11-rank)]
    edges = list(siblings)
    edges.insert(rank,root)
    for i,parent in enumerate(edges):
        if i == rank:
            continue
        start = cuts[i]-35 if i < rank else cuts[i-1]+1
        children = [parent+512*j for j in range(1,7)]
        for plan in plans:
            plan[parent] = (list(range(start+5,start+35,6)),children)
            for j,child in enumerate(children):
                k = start+6*j
                plan[child] = (list(range(k,k+5)),[])
    plans[0][top] = (cuts,edges)
    combined = cuts[:rank]+[60]+cuts[rank:]
    children = edges[:rank+1]+[branch]+edges[rank+1:]
    mid = combined.index(cuts[pivot])
    for plan in plans[1:]:
        plan[top] = (combined[:mid],children[:mid+1])
        plan[upper] = (combined[mid+1:],children[mid+1:])
        plan[crown] = ([combined[mid]],[top,upper])

    def inorder(ptr,height):
        keys,links = plan[ptr]
        assert len(links) == (len(keys)+1 if height else 0)
        for j,k in enumerate(keys):
            if height:
                yield from inorder(links[j],height-1)
            yield k
        if height:
            yield from inorder(links[-1],height-1)
    for i,plan in enumerate(plans):
        seq = list(inorder(crown,3) if i else inorder(top,2))
        assert len(seq) == 479+i and sorted(set(seq)) == seq
        assert state['packed'](seq) == b''.join(sorted(state['packed']([v]) for v in seq))

    n = 10-pivot
    moves = [(2056+20*(pivot+1),3080,20*n),(2280+8*(pivot+1),3304,8*(n+1))]
    if rank > pivot and rank < 11:
        assert rank == pivot+1
        moves.extend([(3080,3100,20*n),(3312,3320,8*n)])
    transfers[:] = ordinary[:4]+moves+ordinary[4:]
    print('edge/pivot/promoted/moves',rank,pivot,cuts[pivot],moves)


def cases(tests):
    for rank,pivot in [(5,5),(6,5),(11,6),(7,6)]:
        fixture(rank,pivot)
        yield from tests


class Matrix(list):
    def __iter__(self):
        return cases(self[:8])


state['tests'] = Matrix(state['tests']*4)
state['env']['ns']['lines'] *= 4
run([(0x350671d,249,250,'keys'),(0x3506724,1,0,'upper shift'),(0x3506727,6,5,'length')])
