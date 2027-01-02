import json,re,sys,collections

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


lanes=json.load(open(sys.argv[1]), object_pairs_hook=_strict_object_pairs_264_2334); rows=[l.rstrip('\n').split('\t') for l in open('work/residual.tsv')]
items=[]
for r in rows:
    n,c,t=int(r[0]),int(r[1]),int(r[2])
    if n<3000: continue
    o=r[5:]; items.append(dict(size=n,copies=c,total=t,shape=r[3],starts=r[4],owner=(o[4] if len(o)>4 and o[4] else 'unknown'),rule=(o[5] if len(o)>5 else ''),ev=(o[6] if len(o)>6 else '')))
comp=collections.defaultdict(list)
for l in lanes: comp[l['component']].append(l['id'])
dep=[l['id'] for l in lanes if l['component'] not in {'exchange','dex-registry','assets','node-runtime','action-wire','orderbook','risk','abci','evm','l1-shared','consensus','evm-rpc','action-dispatch','bridge','fees','vaults','staking','transport','info-api','storage','serialization'}]
total=sum(i['total'] for i in items); cap=total/len(lanes)*1.02
load={l['id']:0 for l in lanes}; out={l['id']:[] for l in lanes}
items.sort(key=lambda i:(i['owner'],-i['total']))
late=[]
def put(l,i): out[l].append(i); load[l]+=i['total']
for i in items:
    c=i['owner'].split(':')[-1]
    cand=comp.get(c,[]) if i['owner'].startswith('component:') else dep
    cand=[l for l in cand if load[l]+i['total']<=cap or not out[l]]
    if cand: put(min(cand,key=lambda l:(load[l])),i)
    else: late.append(i)
# overflow stays grouped by owner: fill the emptiest lane until full
late.sort(key=lambda i:(i['owner'],-i['total'])); cur=None; co=None
for i in late:
    if cur is None or i['owner']!=co or load[cur]+i['total']>cap*1.1: cur=min(load,key=load.get); co=i['owner']
    put(cur,i)
assert sum(len(v) for v in out.values())==len(items)
with open(sys.argv[2],'w') as f:
    f.write('lane\tsize\tcopies\ttotal_bytes\tshape\tstarts\towner_lead\trule\tevidence\n')
    for l in sorted(out):
        for i in sorted(out[l],key=lambda i:-i['total']): f.write('\t'.join(str(x) for x in (l,i['size'],i['copies'],i['total'],i['shape'],i['starts'],i['owner'],i['rule'],i['ev']))+'\n')
for l in sorted(out): print(l,len(out[l]),load[l],dict(collections.Counter(i['owner'].split(':')[-1] for i in out[l]).most_common(3)))
