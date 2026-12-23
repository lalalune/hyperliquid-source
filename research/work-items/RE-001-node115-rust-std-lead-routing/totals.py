"""Route category totals of routes.tsv (comp = component:* and first-party window:*, vend = crate:* and window:*/vendored-crates)."""
import sys, collections
rows=[l.rstrip('\n').split('\t') for l in open('research/work-items/RE-001-node115-rust-std-lead-routing/routes.tsv')][1:]
c=collections.defaultdict(lambda:[0,0])
for r in rows:
    k=r[5]
    if k.startswith('crate:') or k.endswith('/vendored-crates'): k='vend'
    elif k.startswith('component:') or k.startswith('window:'): k='comp'
    c[k][0]+=1; c[k][1]+=int(r[1]); c['total'][0]+=1; c['total'][1]+=int(r[1])
for k in sorted(c): print(k, *c[k])
