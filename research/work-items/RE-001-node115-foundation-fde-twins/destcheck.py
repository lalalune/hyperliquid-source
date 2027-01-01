import json,sys,collections
sys.path.insert(0,'tools')
from byte_progress import load_registry

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


d=json.load(open('research/work-items/RE-001-node115-foundation-fde-twins/windows.json'), object_pairs_hook=_strict_object_pairs_263_2304)
W=[w for w in load_registry('.')['windows'] if w['target']=='node115']
by=collections.defaultdict(list)
for w in W: by[w['start']].append(w)
def body(va):
    ws=by.get(va)
    if not ws: return None
    w=ws[0]
    return (w['source']['path'],w['source'].get('offset',0),w['source'].get('body_sha256'),w['end']-w['start'])
def key(va):
    b=body(va)
    return None if b is None else (b[2],b[3])
c=collections.Counter(); full=0; anyrec=0
for r in d['records']:
    ok=True; diff=False
    for x in r['relocation_destinations']:
        if x['same_destination']: continue
        diff=True
        va=int(x['va'],16); cv=int(x['canonical_va'],16)
        if x['section']!='.text': c['non-text']+=1; ok=False; continue
        kv,kc=key(va),key(cv)
        if kv is None and kc is None: c['text: neither registered']+=1; ok=False
        elif kv is None: c['text: twin dest unregistered']+=1; ok=False
        elif kc is None: c['text: canonical dest unregistered']+=1; ok=False
        elif kv==kc: c['text: same source body']+=1
        else: c['text: different source bodies']+=1; ok=False
    if diff:
        anyrec+=1; full+=ok
print(c.most_common()); print('records with differing dests',anyrec,'all text dests same-body',full)
