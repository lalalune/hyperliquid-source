"""Static node #115 counted insertion and inventory update."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
OLD = ITEMS/'RE-001-node115-staking-map-closure'
OWNERS = ITEMS/'RE-001-node115-seven-drop-owners'
sys.path.insert(0,str(OLD))
from trace import base, closure, compare, resolve, sha, v

REV = '08da7a1a5ae03232d724406e5f7868e01099226f'
POOL, INSERT, DROP = 0x4210ce0, 0x3ce37d0, 0x3d85960
SLOT = 0x64e6e30


def compiled(t,label):
    functions = {}
    for path in sorted((Path('work/pool13')/label).glob('upd.upd.*.rcgu.o')):
        obj = base.Obj(path)
        for f in obj.funcs:
            if f[0]=='replace':
                a = POOL
            elif '6insert17' in f[0] and len(f[1])==504:
                a = INSERT
            else:
                continue
            assert a not in functions
            record = compare(t,a,(obj,f))
            record.update(source=f[1].hex(),relocations=base.rows_for(f),name=f[0])
            functions[a] = record
    p,i = functions[POOL],functions[INSERT]
    assert p['result']=='extent mismatch' and p['length']==270
    roles = p['relocations']
    assert roles[0]['symbol']==i['name'] and roles[0]['offset']==(77 if label=='wrapped' else 53)
    assert roles[1]['symbol']==roles[3]['symbol'] and 'Payload' in roles[1]['symbol']
    assert roles[2]['symbol']==roles[4]['symbol']=='_rjem_sdallocx'
    assert roles[5]['symbol']=='_Unwind_Resume' and 'panic_in_cleanup' in roles[6]['symbol']
    assert i['result']=='qualified' and i['relocation_bytes']==56
    source = bytes.fromhex(i['source'])
    target = t.read(INSERT,504)
    check = base.byte_progress.compare(source,target,i['relocations'])
    assert check['relocation_qualified']
    assert not base.byte_progress.compare(source,t.read(INSERT+1,504),i['relocations'])['relocation_qualified']
    bad = bytes([target[0]^1])+target[1:]
    assert not base.byte_progress.compare(source,bad,i['relocations'])['relocation_qualified']
    i.update(differences=check['raw_difference_offsets'])
    return dict(pool=p,insert=i)


def trace(t,g):
    assert t.fde[POOL]==0x4210dfe and POOL+1 not in t.fde and t.fde[INSERT]==INSERT+504
    assert t.rel[SLOT]==POOL and t.rel.get(SLOT+8)!=POOL
    callers = {}
    for a in sorted(g.referrers(POOL)):
        sites = []
        for dest,kind,pc in g.sites[a]:
            if dest!=SLOT:
                continue
            assert kind=='call' and t.read(pc,2)==b'\xff\x15'
            assert resolve(t,pc+2)==SLOT and resolve(t,pc+1)!=SLOT
            sites.append([hex(pc),t.read(pc,6).hex()])
        assert len(sites)==3
        callers[hex(a)] = dict(end=hex(t.fde[a]),sites=sites)
    assert set(callers)=={'0x29a6b90','0x5601e50','0x5605ee0'}
    body = t.read(POOL,286)
    ops = v.instructions(body,POOL)
    destinations = [(pc,v.destination(ins)) for pc,ins in ops.items() if ins.mnemonic=='call']
    assert destinations==[(0x4210d30,INSERT),(0x4210d80,DROP),(0x4210d9b,0x64df4a0),
                          (0x4210dcf,DROP),(0x4210dea,0x64df4a0),(0x4210df3,0x63f0a50),
                          (0x4210df8,0x64df4c0)]
    assert t.rel[0x64df4a0]==0x635de30 and t.rel[0x64df4c0]==0x1680cab
    assert all('0x160' in ops[pc].op_str for pc in (0x4210d76,0x4210d8f,0x4210dc5,0x4210dde))
    assert all(ops[pc].mnemonic=='cmovae' for pc in (0x4210d00,0x4210d07,0x4210d50))
    assert t.read(0x4210d30,1)==b'\xe8' and resolve(t,0x4210d31)==INSERT
    assert resolve(t,0x4210d32)!=INSERT
    return dict(start=hex(POOL),end=hex(t.fde[POOL]),slot=hex(SLOT),callers=callers,
                target=body.hex(),calls=[[hex(pc),hex(x)] for pc,x in destinations],
                instructions=[[hex(pc),op.mnemonic,op.op_str] for pc,op in ops.items()])


def reconcile(t,g):
    raw = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    data = json.loads(raw)
    assert data['targets']['node115']['sha256']==base.SHA
    prior = (OLD/'members.tsv').read_bytes()
    choices = json.loads((OWNERS/'records.json').read_bytes())
    assert choices['prior_sha256']==sha(prior) and choices['target_sha256']==base.SHA
    exclude = {int(a,16) for group in choices['groups'] for a in group['proposed_dependency']}
    assert len(exclude)==4
    old = {int(r['start'],16):r for r in csv.DictReader(prior.decode().splitlines(),delimiter='\t')}
    owners,classes,keys = {},{},{}
    for a,r in old.items():
        assert int(r['end'],16)==g.end[a]
        owners[a],classes[a],keys[a] = r['proposal'],r['comparison'],r['evidence']
    known = {}
    for w in data['windows']+data['extent_mismatches']:
        if w['target']!='node115':
            continue
        a = w['start']
        owner = 'dep/'+w['dependency'] if w.get('dependency') else w['component']
        if g.end.get(a)!=w['end']:
            assert a not in old and owner not in closure.LANE
            continue
        assert a not in known
        known[a] = owner
        if a in exclude or owner not in closure.LANE:
            owners.pop(a,None)
            continue
        assert sha(t.read(a,g.end[a]-a))==w['target_body_sha256']
        assert owners.setdefault(a,owner)==owner
        keys[a] = w['id']
        classes[a] = 'raw' if w.get('raw_equal') else 'reloc' if w.get('relocation_qualified') else 'miss'
    assert owners[POOL]=='evm' and POOL not in known and classes[POOL]=='open'
    classes[POOL],keys[POOL] = 'miss','records.json#pool'
    dex = json.loads((ITEMS/'RE-001-node115-deployer-pair/census.json').read_bytes())
    assert dex['target_sha256']==base.SHA
    for row in dex['comparisons'][1:]:
        r = row['reader']
        a = int(r['start'],16)
        assert owners[a]=='dex-registry' and a not in known and classes[a]=='open'
        target = t.read(a,g.end[a]-a)
        assert sha(target)==r['target_sha256'] and len(target)==17
        assert base.byte_progress.compare(bytes.fromhex(r['source']),target,r['relocations'])['relocation_qualified']
        assert t.read(resolve(t,a+3),12)==b'Hip3Deployer' and resolve(t,a+13)==int(row['helper']['start'],16)
        classes[a],keys[a] = 'context','RE-001-node115-deployer-pair#'+hex(a)
    loc,_,anchors = closure.anchors(g)
    groups = defaultdict(list)
    for a in g.starts:
        groups[sha(t.read(a,g.end[a]-a))].append(a)
    twins = {a:hex(group[0]) for group in groups.values() if len(group)>1 for a in group}
    rows,stats = [],{}
    stops = {a for a,c in known.items() if not c.startswith('dep/')}
    for c in closure.LANE:
        own = {a for a,k in owners.items() if k==c}
        def outside(block):
            return {a for k,a in closure.walk(g,own,block) if k=='f' and a not in known and a not in owners}
        near,far = outside(known),outside(stops)
        assert near<=far
        stats[c] = dict(count=len(own),split=Counter(classes[a] for a in own),
                        near=len(near),through_dependencies=len(far),
                        indirect_sites=sum(len(g.indirect[a]) for a in own))
        for a in sorted(own):
            refs = g.referrers(a)
            rows.append([hex(a),hex(g.end[a]),c,classes[a],keys[a],twins.get(a,'-'),
                         closure.join(loc[a]),closure.join(anchors[a]),len(refs),
                         closure.join(hex(x) for x in sorted(refs)[:3])])
    assert len(rows)==len(owners)
    closure.HERE = HERE
    closure.emit('members.tsv','start end proposal comparison evidence raw_group locations anchors referrers sample',rows,'--write' in sys.argv)
    print(stats,len(rows),Counter(r[3] for r in rows), flush=True)
    return dict(commit=REV,sha256=sha(raw),components=stats,prior_sha256=sha(prior),
                removed={hex(a):known[a] for a in sorted(old.keys()-owners.keys())},
                added={hex(a):keys[a] for a in sorted(owners.keys()-old.keys())})


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    t = base.Target()
    builds = compiled(t,'poola')
    assert builds==compiled(t,'poolb')
    control = compiled(t,'wrapped')
    g = closure.Graph(t.raw,'--cache' in sys.argv)
    doc = dict(target_sha256=base.SHA,builds=builds,wrapped=control,pool=trace(t,g),inventory=reconcile(t,g))
    closure.save('records.json',json.dumps(doc,indent=1,sort_keys=True)+'\n','--write' in sys.argv)
