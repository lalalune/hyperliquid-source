"""Only the existing independent rules and fixture generator. No machine run."""
import sys, collections
sys.path.insert(0,'tools')
import consensus_signer_front_115 as f

def keys(node):
    if node:
        yield from node.keys
        for child in node.edges or []:
            yield from keys(child)

counts=collections.Counter()
with open('work/i3926-front.txt','w') as out:
    for i in range(3200):
        case=f.make_case('front',i)
        s=case['set']
        if s.get('damage'):
            counts['excluded_damage']+=1
            continue
        _,record,events=f.spec_front(case)
        p=case['plan']
        recovered=p['recover'][1]
        rows=[r[:20] for r in s['rows']] if s['kind']=='ring' else sorted(keys(s.get('root')))
        counts[s['kind']]+=1
        calls=','.join(e[0] for e in events)
        counts[calls]+=1
        print(case['block']['bytes'].hex(),events[0][2],f.record_bytes(*p['stakes']).hex(),
              recovered.hex() if recovered else '-',f.record_bytes(*p['verify']).hex(),
              record[:72].hex(),calls,b''.join(rows).hex() or '-',s['kind'],s.get('cap',0),s.get('head',0),file=out)
print(dict(counts))
