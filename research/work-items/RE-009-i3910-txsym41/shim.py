#!/usr/bin/env python3
"""Post-link follow-up. Keep every first disagreement and control for the FnOnce shim section."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import csv
from pathlib import Path

from link import capture, read_rows
from sweep import digest, inventory, invoke, pairs, require, summarize, u


def main():
    parser = ArgumentParser()
    parser.add_argument('deps',type=Path)
    parser.add_argument('out',type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    deps = args.deps.resolve()
    rows = read_rows(out/'trials.tsv')
    with (out/'pairs.tsv').open() as f:
        missed = {x['shape']:(int(x['a']),int(x['b'])) for x in csv.DictReader(f,delimiter='\t')
                  if x['scope_a']!=x['scope_b']}
    print('retained disagreements',len(missed))
    def trial(i,link):
        folder = out/'retry'
        b = invoke(folder,deps,i,link)
        require(summarize(b)==rows[i],'replication failed')
        obj = u.Object(b)
        methods = inventory(obj)[5]
        require(methods[1]==23 and methods[0] in (35,37),'callback grouping')
        if link:
            r = capture(b,(folder/'txsym').read_bytes())
            return r['observation_sha256'],r['artifact_sha256']
        return methods[0]
    sections = {}
    with (out/'sections.tsv').open('w') as f:
        print('trial','shim',sep='\t',file=f)
        for i,row in enumerate(rows):
            if row[3] in missed:
                sections[i] = trial(i,False)
                print(i,sections[i],sep='\t',file=f,flush=True)
    print('section controls',len(sections),Counter(sections.values()))
    require(all(sections[a]!=sections[b] for a,b in missed.values()),'unexpected counterexample')
    candidates = defaultdict(list)
    for a,b in pairs(rows):
        key = rows[a][3]
        if key in missed and sections[a]==sections[b]:
            candidates[key].append((a,b))
    count = Counter()
    with (out/'second.tsv').open('w') as f:
        print('shape','a','b','scope_a','scope_b','pie_a','pie_b',sep='\t',file=f)
        for key in sorted(missed):
            if not candidates[key]:
                count['no pair'] += 1
                print('no pair',key)
                continue
            a,b = candidates[key][0]
            x,y = trial(a,True),trial(b,True)
            count['equal' if x[0]==y[0] else 'different'] += 1
            print(key,a,b,x[0],y[0],x[1],y[1],sep='\t',file=f,flush=True)
    print('follow-up',count)
    for f in ['sections.tsv','second.tsv']:
        print(f,digest((out/f).read_bytes()))


if __name__=='__main__':
    main()
