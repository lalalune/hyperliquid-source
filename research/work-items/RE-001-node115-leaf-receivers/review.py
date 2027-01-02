"""RE-001 #3929. Eight-component snapshot around the state-root leaf descriptors.
Registry replay adapted from RE-001-node115-client-map-removal/refresh.py (MIT).
"""
import gzip
from pathlib import Path
from collections import Counter, defaultdict
from functools import lru_cache
import json,csv,sys,subprocess
sys.path[:0]=['tools','research/work-items/RE-001-node115-consensus-timeout-chain']
import compare_chain as c
from byte_progress import load_registry,compare
BASE = "a2810ac4bbf66bd99ac431ceeb21d531f47a3b81"

@lru_cache(maxsize=16)
def fetch(path):
    q=Path(path)
    data=q.read_bytes() if q.is_file() else b''
    if c.sha(data)!=pins[path]:
        data=subprocess.check_output(["git","show",BASE+":"+path])
    if not (c.sha(data)==pins[path]):
        raise AssertionError()
    return data

@lru_cache(maxsize=4)
def doc(path):
    return json.loads(fetch(path))

def check(r):
    a,e=r['start'],r['end']
    t=c.read(img,a,e-a)
    if not (c.sha(t)==r['target_body_sha256']):
        raise AssertionError()
    s=r['source']
    x=fetch(s['path'])
    if s['encoding']=='hex':
        x=bytes.fromhex(x.decode())
    else:
        if not (s['encoding']=='binary'):
            raise AssertionError()
    off=s.get('offset',0)
    x=x[off:off+s.get('length',e-a)]
    if not (c.sha(x)==s['body_sha256']):
        raise AssertionError()
    if r.get('comparison_mode')=='extent-mismatch':
        if not (len(x)!=len(t) and not r.get('relocations')):
            raise AssertionError()
        return 'extent',len(x),0,0
    rel=r.get('relocations')
    v=[]
    if rel:
        v=doc(rel['path'])
        for key in rel['pointer']:
            v=v[key]
        if isinstance(v,dict):
            v=[v]
    u=compare(x,t,v)
    if not (u["relocation_qualified"]):
        raise AssertionError()
    return c.inv.status(u),len(x),u['raw_equal_bytes'],u['non_relocation_bytes']

# Preserve every hold in the parent except owner-table-only leads with new
# registry evidence. Each physical start belongs to at most one proposal.
import importlib.util
HERE=Path(__file__).resolve().parent
ITEMS=HERE.parent
spec=importlib.util.spec_from_file_location("leaf_delta",HERE/"census.py")
leaf=importlib.util.module_from_spec(spec)
spec.loader.exec_module(leaf)
build_delta=leaf.historical_delta
if not (__debug__):
    raise AssertionError()
index,out=map(Path,sys.argv[1:])
out.mkdir(exist_ok=True,parents=True)
img=c.Image(c.TARGET.read_bytes())
if not (c.sha(img.data)==c.SHA):
    raise AssertionError()
ends=dict(c.load_fdes(img.data))
reg=load_registry(index)
if not (c.sha(json.dumps(reg,sort_keys=True,separators=(',',':')).encode())=='7673dc95fd7dcfd2b3056d8221574ed344d47973c64e245ba23364281db12c49'):
    raise AssertionError()
data=(HERE/'census.json').read_bytes()
doc115=json.loads(data)
if not (doc115['target_sha256']==c.SHA):
    raise AssertionError()
delta=build_delta(doc115['records'],c.sha((HERE/'bodies.bin').read_bytes()),c.sha(data))
pins=reg['evidence_sha256']|delta['evidence_sha256']
w={r['start']:r for r in reg['windows'] if r['target']=='node115'}
for r in delta['windows']:
    if not (r['start'] not in w):
        raise AssertionError()
    w[r['start']]=r
print('node 115',c.SHA,'base',BASE)
prev=ITEMS/'RE-001-node115-driver-timing/observer/inventory.tsv'
if not (c.sha(prev.read_bytes())=='c517f0022a6b7ed0e052ec76dbf5ac0c0c3d41168484eef063fe018a8a7a6fb9'):
    raise AssertionError()
with prev.open() as f:
    prior={int(r['start'],16):r for r in csv.DictReader(f,delimiter='\t')}
selected={a:r for a,r in prior.items() if r['component']!='-'}
components={r['component'] for r in selected.values()}
if not (len(components)==8):
    raise AssertionError()
rows={}
for a,r in w.items():
    if r.get('dependency') or r['component'] not in components:
        continue
    status,size,raw,fixed=check(r)
    if status=='raw' and ('prior_candidate' in r or 'placed' in r['source']['path']):
        status='raw-flagged'
    rows[a]=(status,size,raw,fixed)
print('rechecked',len(rows),sorted(Counter(x[0] for x in rows.values()).items()))
if not ({a for a in rows if ends.get(a)!=w[a]['end']}=={0x141b1ff}):
    raise AssertionError()
if not (w[0x141b1ff]['end']==ends[0x141b1e0]):
    raise AssertionError()
del rows[0x141b1ff]

_,entries,literals=c.inv.mapping(img,ends)
edges,inc,loc,paths,strings,slots,used,unresolved,indirect,family,strict=c.inv.graph(img,ends,literals)
relative=defaultdict(list)
for s,a in img.relative.items():
    if a in ends:
        relative[a].append(s)
receivers=set()
for d,r in doc115['descriptors'].items():
    addr=int(d,16)
    for field,key in [(0,'drop'),(24,'visit'),(32,'fresh')]:
        if not r[key]:
            continue
        a=int(r[key],16)
        if not (addr+field in relative[a]):
            raise AssertionError()
        receivers.add(a)
    for key in ('writer','constructor'):
        receivers.add(int(r[key],16))
direct=set()
for parent,r in doc115['callers'].items():
    a=int(parent,16)
    direct.update((a,r['writer']))
    for pc,raw,dst,b in r['calls']:
        if not (any(site==pc and target==b for site,kind,target,slot in edges[a])):
            raise AssertionError()
        direct.add(b)
        if b==0x57ba3f0:
            if not (inc[b]=={a} and not relative[b]):
                raise AssertionError()
# The suffix window at +31 overlaps this complete packed-time visitor.
# Recheck the independently archived full method once, without registering it.
packed=0x141b1e0
folder=ITEMS/'RE-001-node115-abci-buffered-leaves'
buf=json.loads((folder/'census.json').read_bytes())
if not (buf.get('sha256',buf.get('target_sha256'))==c.SHA):
    raise AssertionError()
r,=[v for v in buf['records'] if v['start']==packed]
n=ends[packed]-packed
off=r['source_offset']
body=(folder/'bodies.bin').read_bytes()[off:off+n]
raw=c.read(img,packed,n)
if not (r['end']==ends[packed] and c.sha(body)==r['source_body_sha256']):
    raise AssertionError()
if not (c.sha(raw)==r['target_body_sha256'] and packed not in w):
    raise AssertionError()
fields=[dict(offset=v['offset'],kind=v['type'],width=v['size'],addend=v['addend']) for v in r['relocations']]
metrics=compare(body,raw,fields)
if not (metrics['relocation_qualified'] and not metrics['raw_equal']):
    raise AssertionError()
print('supplemental',hex(packed),n,metrics['raw_equal_bytes'],metrics['non_relocation_bytes'])
for a in (receivers|direct)-{packed}:
    if not (ends[a]==w[a]['end']):
        raise AssertionError()
    if a not in rows:
        if not (w[a].get('dependency')):
            raise AssertionError()
        check(w[a])
print('descriptor destinations',len(receivers),'shared',len(receivers-rows.keys()))
print('leaf anchors',sorted(Counter((w[a]['component'],w[a].get('dependency','-')) for a in receivers).items()))

members={}
held={}
for a in sorted(set(selected)|rows.keys()):
    old=prior.get(a)
    if a in w and a not in rows:
        held[a]=w[a].get('dependency') or w[a]['component']
    elif a==packed:
        members[a]=('abci','leaf-call-pair','reloc',n,metrics['raw_equal_bytes'],
                    metrics['non_relocation_bytes'],old['evidence'])
    elif a in rows:
        if old and old['component']=='-' and old['basis']!='owner table only':
            held[a]=old['basis']
            continue
        basis='registry'
        owner=w[a]['component']
        if old and old['basis'].startswith('reader-from-'):
            owner,basis=old['component'],old['basis']
        if a in receivers:
            basis='leaf-descriptor'
        if a in direct:
            basis='leaf-call-pair'
        members[a]=(owner,basis,*rows[a],w[a]['id'])
    else:
        if not (int(old['end'],16)==ends[a]):
            raise AssertionError()
        status=old['status']
        if status in ('raw','raw-flagged','reloc'):
            status='prior-'+status
        members[a]=(old['component'],old['basis'],status,old['source_size'],'-','-',old['evidence'])
if not (all(r['start'] in members for r in delta['windows'])):
    raise AssertionError()
if not (all(a in members for a in receivers if not w[a].get('dependency'))):
    raise AssertionError()
print('held',sorted(Counter(held.values()).items()))
print('added',len(members.keys()-selected.keys()),'removed',len(selected.keys()-members.keys()))
with (out/'members.tsv').open('w') as f,(out/'edges.jsonl').open('w') as g,(out/'changes.tsv').open('w') as h:
    full,changes=[csv.writer(x,delimiter='\t',lineterminator='\n') for x in (f,h)]
    header='start end component basis status source_size raw fixed evidence callers slots locations entries literals family same_references unresolved indirect'.split()
    full.writerow(header)
    changes.writerow(header+['prior','prior_status'])
    last=0
    for a in sorted(members.keys()|held.keys()):
        if not (last<=a<ends[a]):
            raise AssertionError()
        last=ends[a]
        old=prior.get(a,{})
        row=members.get(a) or ('-',held[a],'held','-','-','-',w[a]['id'])
        line=[hex(a),hex(last),*row,len(inc[a]),len(relative[a]),len(loc[a]),len(entries[a]),len(strings[a]),
              hex(family[a]),hex(strict[a]),unresolved[a],indirect[a]]
        if a in receivers or a in direct or a in held or (old.get('component'),old.get('status'),old.get('evidence'))!=(row[0],row[2],row[6]):
            changes.writerow(line+[old.get('component','-'),old.get('status','-')])
        if not (inc[a] or relative[a] or entries[a]):
            raise AssertionError(hex(a))
        if a in members:
            full.writerow(line)
        sites=sorted((s,pc,k,slot) for s in inc[a] for pc,k,d,slot in edges[s] if d==a)
        record=dict(start=a,incoming=sites,outgoing=sorted(edges[a]),relative=sorted(relative[a]),
                    locations=sorted(loc[a]),entries=sorted(entries[a]),literals=sorted(strings[a]))
        print(json.dumps(record,sort_keys=True,separators=(',',':')),file=g)
for comp in sorted(components)+['all']:
    addrs={a for a,v in members.items() if comp=='all' or v[0]==comp}
    external={d for a in addrs for pc,k,d,slot in edges[a] if d not in members and d not in w}
    print(comp,len(addrs),sum(ends[a]-a for a in addrs),len({strict[a] for a in addrs}),len(external),
          sum(unresolved[a] for a in addrs),sum(indirect[a] for a in addrs),
          sorted(Counter(members[a][2] for a in addrs).items()))
for name in ('members.tsv','edges.jsonl','changes.tsv'):
    print(name,c.sha((out/name).read_bytes()))
