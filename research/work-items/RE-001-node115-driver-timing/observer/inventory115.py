"""RE-001 #3929. Eight-component snapshot around the common observer.
Registry replay adapted from RE-001-node115-client-map-removal/refresh.py (MIT).
"""
import gzip
from pathlib import Path
from collections import Counter, defaultdict
from functools import lru_cache
import json,csv,sys,subprocess


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)

sys.path[:0]=['tools','research/work-items/RE-001-node115-consensus-timeout-chain']
import compare_chain as c
from byte_progress import load_registry,compare
BASE = "8601f561946621fd1df781ba9520b7454db3a17d"

@lru_cache(maxsize=16)
def fetch(path):
    q=Path(path)
    data=q.read_bytes() if q.is_file() else b''
    if c.sha(data)!=pins[path]:
        data=subprocess.check_output(["git","show",BASE+":"+path])
    assert c.sha(data)==pins[path]
    return data

@lru_cache(maxsize=4)
def doc(path):
    return json.loads(fetch(path))

def check(r):
    a,e=r['start'],r['end']
    t=c.read(img,a,e-a)
    assert c.sha(t)==r['target_body_sha256']
    s=r['source']
    x=fetch(s['path'])
    if s['encoding']=='hex':
        x=bytes.fromhex(x.decode())
    else:
        assert s['encoding']=='binary'
    off=s.get('offset',0)
    x=x[off:off+s.get('length',e-a)]
    assert c.sha(x)==s['body_sha256']
    if r.get('comparison_mode')=='extent-mismatch':
        assert len(x)!=len(t) and not r.get('relocations')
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
    assert u["relocation_qualified"]
    return c.inv.status(u),len(x),u['raw_equal_bytes'],u['non_relocation_bytes']

assert __debug__
index, roster, output = map(Path,sys.argv[1:])
output.mkdir(parents=True,exist_ok=True)
base = Path('research/work-items')
timing = base/'RE-001-node115-driver-timing'
owners = base/'RE-001-node115-function-owners/owners.tsv.gz'
assert c.sha(owners.read_bytes())=='37cdb288399fb1639e04582777900bd48b0117839f037353795ad4e49df4a798'
assert c.sha(roster.read_bytes())=='60a04c4e355b99e1abaf121b61ece7719a51ba03d49b36825c826597de011666'
img=c.Image(c.TARGET.read_bytes())
assert c.sha(img.data)==c.SHA
ends=dict(c.load_fdes(img.data))
print('node 115',c.SHA)
reg=load_registry(index)
digest=c.sha(json.dumps(reg,sort_keys=True,separators=(',',':')).encode())
print('registry',digest)
assert digest=='8ca63c474f379d2583f266a41bd431d947a14eee08f3ea983b8c6c98f34cc408'
pins=reg['evidence_sha256']
windows=[r for r in reg['windows'] if r['target']=='node115']
w={r['start']:r for r in windows}
assert len(w)==len(windows)
def read_tsv(f, key):
    return {int(r[key],16):r for r in csv.DictReader(f,delimiter='\t')}
with gzip.open(owners,'rt') as stream:
    claims=read_tsv(stream,'start_va')
assert claims.keys()==ends.keys() and all(int(row['end_va'],16)==ends[a] for a,row in claims.items())
with roster.open() as stream:
    prior=read_tsv(stream,'start')
components={r['component'] for r in prior.values()}
assert len(components)==8
with (timing/'review.tsv').open() as stream:
    drivers=read_tsv(stream,'start')
assert c.sha((timing/'review.tsv').read_bytes())=='b01ca296ac531dd3e54ed9d56ca23a8e432abdd94c755a07eecec07613b6d379'
assert drivers.keys()-prior.keys()=={0x51c9cb0,0x5a34440}
prior.update(drivers)
held=set()
for name in ('client-value-drops','client-map-removal'):
    with (base/('RE-001-node115-'+name)/'members.tsv').open() as stream:
        for row in csv.DictReader(stream,delimiter='\t'):
            if 'hold-consensus' in (row.get('role'),row.get('prior_review')):
                held.add(int(row['start'],16))
assert len(held)==10
rows={}
for a,r in w.items():
    if r.get('dependency') or r['component'] not in components:
        continue
    status,size,raw,fixed=check(r)
    if status=='raw' and ('prior_candidate' in r or 'placed' in r['source']['path']):
        status='raw-flagged'
    rows[a]=(status,size,raw,fixed)
partial={a for a in rows if ends.get(a)!=w[a]['end']}
print('partial', [hex(a) for a in sorted(partial)])
print('rechecked', len(rows), sorted(Counter(r[0] for r in rows.values()).items()))
mapped,entries,literals=c.inv.mapping(img,ends)
edges,inc,loc,paths,strings,slots,used,unresolved,indirect,family,strict=c.inv.graph(img,ends,literals)
print('graph loaded')
assert partial=={0x141b1ff} and ends[0x141b1e0]==w[0x141b1ff]['end']
assert 0x141b1e0 in prior
here=Path(__file__).resolve().parent
obj=json.loads((here/'objects.json').read_bytes())
assert obj['target']==c.SHA
observer, drop, token, twin=0x1548bb0,0x154f790,0x154f5b0,0x4770830
report=json.loads((timing/'drivers.json').read_bytes())
assert report['target']==c.SHA
ref=report['graph'][hex(observer)]
incoming=sorted([src,pc,k,slot] for src in inc[observer] for pc,k,d,slot in edges[src] if d==observer)
assert incoming==ref['incoming'] and len(inc[observer])==33 and len(incoming)==35
assert img.relative[0x64e1020]==observer and ref['slots']==[0x64e1020]
for src,pc,k,slot in incoming:
    assert k=='branch_slot' and slot==0x64e1020
    b=c.read(img,pc,6)
    assert b[:2]==b'\xff\x15' and c.dest(b,pc,2)==slot
assert inc[0x15474d0]=={observer}
assert len(loc[observer])==1 and next(iter(loc[observer]))[2].endswith('chrono/src/datetime/mod.rs')
assert sorted(p for p,k,d,_ in edges[observer] if d==drop and k=='call')==[0x1548edf,0x1548eec,0x1548f20,0x1548f2a]
assert family[drop]==family[twin] and strict[drop]!=strict[twin]
outer=0x154f4c0
assert inc[drop]=={observer,outer} and inc[twin]=={0x4770650}
assert [(hex(p),k) for p,k,d,_ in sorted(edges[outer]) if d==drop]==[
    ('0x154f515','call'),('0x154f52b','jump'),('0x154f53d','call')]
assert strict[outer]!=strict[0x4770650] and strict[token]==strict[0x47706e0]
assert 0x47706e0 in obj['records'][hex(token)]['bound']
for a in (observer,drop,token,outer):
    r=obj['records'][hex(a)]
    assert ends[a]==r['end'] and c.read(img,a,ends[a]-a).hex()==r['target']
    if a!=observer:
        assert r['metrics']['relocation_qualified']
        assert a in r['bound']
    else:
        assert len(bytes.fromhex(r['source']))!=ends[a]-a
cleanup=obj['records'][hex(drop)]
assert cleanup['bound']==[drop] and [v[0] for v in cleanup['hits']]==[drop,twin]
assert [i for i,(x,y) in enumerate(zip(*cleanup['hits'],strict=True)) if x!=y]==[0,1,6]
assert w[token]['dependency']=='rust-core'
print('caller sites',len(incoming),'distinct',len(inc[observer]),'cleanup callers',*[hex(a) for a in sorted(inc[drop])])
print('cleanup token',len(obj['records'][hex(token)]['bound']),'identical destination vectors')

# Preserve independent map-review evidence where no registration exists.
# A registration in another lane or dependency holds the conflicting proposal.
members={}
excluded={}
for a in sorted((set(rows)-partial)|set(prior)|{observer}):
    prev=prior.get(a)
    if a in (drop,twin) or a in held:
        excluded[a]='shared option drop' if a in (drop,twin) else 'prior cleanup hold'
        continue
    if a in w and a not in rows:
        excluded[a]=w[a].get('dependency') or 'other/'+w[a]['component']
        continue
    if a==observer:
        assert a not in w and a not in prior
        members[a]=('foundation','observer calls and writer cleanup','extent','objects.json')
    elif a in rows:
        owner=w[a]['component']
        why='registry'
        if prev and prev['basis'].startswith('reader-from-'):
            owner,why=prev['component'],prev['basis']
        members[a]=(owner,why,rows[a][0],w[a]['id'])
    else:
        assert int(prev['end'],16)==ends[a]
        status=prev['status']
        if status not in ('open','extent','placed') and a!=0x51c9cb0:
            status='prior-'+status
        members[a]=(prev['component'],prev['basis'],status,prev['evidence'])
sampler=json.loads((timing/'census.json').read_bytes())['records'][0]
assert sampler['start']==0x51c9cb0 and sampler['end']==ends[0x51c9cb0]
assert sampler['target']==c.read(img,0x51c9cb0,789).hex()
assert compare(bytes.fromhex(sampler['source']),bytes.fromhex(sampler['target']),
               sampler['relocations'])['relocation_qualified']
assert members[0x51c9cb0][2]=='reloc'
assert members[0x5a34440][2]=='open'
print('excluded',sorted(Counter(excluded.values()).items()))
print('owner changes',sorted(Counter((prior[a]['component'],r[0]) for a,r in members.items()
      if a in prior and prior[a]['component']!=r[0]).items()))
relative=defaultdict(list)
for slot,d in img.relative.items():
    if d in ends:
        relative[d].append(slot)

# Separate competing leads, including the owner table's library inference.
leads={a for a,row in claims.items() if row['owner'].removeprefix('component:') in components}
candidates=set(members)|leads|set(excluded)|{outer,token,0x4770650,0x47706e0}
for a in candidates:
    assert set(slots[a])<=set(relative[a])
print('members without observed incoming calls, tables, relative pointers or entry anchors',
      sum(not (inc[a] or relative[a] or entries[a]) for a in members))
assert _strict_all(inc[a] or relative[a] or entries[a] for a in members)
print('owner-table candidates outside review',len(leads-set(members)))
print('member conflicts with owner table',sum(bool(claims[a]['owner']) and claims[a]['owner']!='component:'+r[0]
                                           for a,r in members.items()))
with (output/'inventory.tsv').open('w') as f,(output/'edges.jsonl').open('w') as g:
    t=csv.writer(f,delimiter='\t',lineterminator='\n')
    t.writerow('start end component basis status evidence source_size raw_bytes fixed_bytes claim class rule callers slots locations entries literals family same_references unresolved indirect'.split())
    last=0
    for a in sorted(candidates):
        assert last<=a<ends[a]
        last=ends[a]
        claim=claims[a]
        record=members.get(a,('-',excluded.get(a,'owner table only' if a in leads else 'shared glue'),'held',w[a]['id'] if a in w else '-'))
        metrics=('-','-','-')
        if a in rows:
            status,n,raw,fixed=rows[a]
            metrics=(n,raw,fixed) if status!='extent' else (n,'-','-')
        elif a==observer:
            metrics=(len(bytes.fromhex(obj['records'][hex(a)]['source'])),'-','-')
        elif a==0x51c9cb0:
            metrics=(789,sampler['comparison']['raw_equal_bytes'],sampler['comparison']['non_relocation_bytes'])
        t.writerow([hex(a),hex(last),*record,*metrics,claim['owner'] or '-',claim['class'],claim['rule'],
                    len(inc[a]),len(relative[a]),len(loc[a]),len(entries[a]),len(strings[a]),
                    hex(family[a]),hex(strict[a]),unresolved[a],indirect[a]])
        sources=sorted((src,pc,k,slot) for src in inc[a] for pc,k,d,slot in edges[src] if d==a)
        data=dict(start=a,incoming=sources,outgoing=sorted(edges[a]),slots=sorted(relative[a]),
                  locations=sorted(loc[a]),entries=sorted(entries[a]),literals=sorted(strings[a]))
        print(json.dumps(data,sort_keys=True,separators=(',',':')),file=g)
for comp in sorted(components):
    addrs={a for a,r in members.items() if r[0]==comp}
    bound={d for a in addrs for _,_,d,_ in edges[a] if d not in members and d not in w}
    miss=sum(unresolved[a] for a in addrs)
    ind=sum(indirect[a] for a in addrs)
    # Count a physical interval once even if reached through several tables.
    print(comp,len(addrs),sum(ends[a]-a for a in addrs),len({strict[a] for a in addrs}),
          len(bound),miss,ind,sorted(Counter(members[a][2] for a in addrs).items()))
print('unregistered destinations beyond members',len({d for a in members for _,_,d,_ in edges[a]
      if d not in members and d not in w}))
print('all',len(members),sum(ends[a]-a for a in members),len({strict[a] for a in members}),
      sorted(Counter(r[2] for r in members.values()).items()))
for path in ('inventory.tsv','edges.jsonl'):
    print(path,c.sha((output/path).read_bytes()))
