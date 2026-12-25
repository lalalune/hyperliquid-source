#!/usr/bin/env python3
"""Compare graphs by compiler edges, then rerun predictions with the fresh graph."""
import json
from pathlib import Path
import sys

from predict import HERE,OBJECTS,Plan,check,sha,read


def profile(g):
    # Name-independent DFS. Preserve topology, full section contents and
    # ELF relocation positions, kinds, widths implicit in kind, and addends.
    seen={}
    roles=[]
    def visit(k):
        if k not in seen:
            i=len(roles)
            seen[k]=i
            roles.append(None)
            s=g['sections'][k]
            fields=[(f['offset'],f['kind'],f['position'],f['addend'],
                     visit(f['child']) if 'child' in f else None) for f in s['fields']]
            roles[i]=(s['raw'],fields)
        return seen[k]
    visit(g['root'])
    check(len(seen)==len(g['sections']),'unreachable compiler sections')
    return roles


if __name__=='__main__':
    fresh=Path(sys.argv[1])
    new=json.loads(fresh.read_bytes())
    old=json.loads(read(HERE/'objects.json',OBJECTS))
    print('cold',sha(fresh.read_bytes()),'archived',OBJECTS,flush=True)
    check(set(new)==set(old),'root inventory')
    different=sum(new[v]!=old[v] for v in new)
    for va in new:
        check(profile(new[va])==profile(old[va]),'compiler profile '+va)
    print('roots',len(new),'with different filenames, symbols or section IDs',different,flush=True)
    print('all section bytes and graph profiles agree',flush=True)
    x=Plan(compiler=fresh)
    for name,data in x.freeze().items():
        check(data==(HERE/name).read_bytes(),'fresh prediction changed '+name)
        print('reproduced',name,len(data),sha(data))
