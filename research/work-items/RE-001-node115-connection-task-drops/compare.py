"""RE-001 #3929, pair Tokio task tables and compare async drop glue. MIT."""
import csv
import gzip
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
STAGES = HERE.parent / 'RE-001-node115-task-stage-owners'
sys.path.insert(0, str(STAGES))
from replay import (Image, SHA, TARGET, sha, read, load_fdes, eh_frame_records,
                    ELFFile, fields, dest, unwind, inv, HB, CACHE_SHA)
from check import ref_name

BASE = 'b3cb0dcbab751c3ec8fcfe678eb7c0809c62bdc7'
C, G = 0x5a5b750, 0x5a40910
CL, GL, CR, GR = 0x5a44740, 0x5a445b0, 0x5a44a60, 0x5a44a10
CW, GW, CO, GO = 0x5a5b3b0, 0x5a5ae00, 0x5a41a80, 0x5a41860
PAIR, ARC, RESUME, CLEAN = 0x5a51a80, 0x64e7208, 0x63f0a50, 0x64df4c0
SLOTS = {ARC: 0x5a8c110, CLEAN: 0x1680cab}
NAMES = {C:'connect', G:'incoming', CL:'limit', GL:'dispatch', CR:'report', GR:'record'}
LINKS = {
    C:[CW, ARC, CW, ARC, PAIR, CO, ARC, PAIR, PAIR, ARC, PAIR, RESUME, CLEAN],
    G:[0x5a4c110, 0x5a50650, GW, PAIR, GO, PAIR, 0x5a50650, PAIR, RESUME, CLEAN],
    CL:[CW, CW, CO, RESUME], GL:[GW, GW, GO, RESUME],
    CR:[CO, CW, RESUME], GR:[GO, GW, RESUME],
}
SYMBOLS = {
    CW:'tasks..Value$LT$153_', GW:'tasks..Value$LT$171_',
    CO:'tasks..Report$LT$tasks..Value$LT$153_', GO:'tasks..Report$LT$tasks..Value$LT$171_',
    PAIR:'tasks..Pair', ARC:'9drop_slow', RESUME:'_Unwind_Resume', CLEAN:'panic_in_cleanup',
    0x5a4c110:'tasks..Client', 0x5a50650:'tasks..Stream',
}


# The two specialized branches admit the same object with distinct destinations.
A, B, T = 0x2a9fee0, 0x2aace10, 0x2aac2a0
L, R, I, J = 0x2aac810, 0x2aace80, 0x2aabe00, 0x2aac7d0
W, X, Y = 0x2aa1c40, 0x2aa59f0, 0x2aa7750
O, U, V = 0x2aa7210, 0x2aa9d60, 0x2aaaac0
POLL1, POLL2 = 0x2accee0, 0x2ad0db0
NAMES.update({A:'accept', B:'gate', T:'trace', L:'handle', R:'handle', I:'finish', J:'finish'})
LINKS.update({
    A:[W,0x2ab9750,W,O,RESUME], B:[W,W,O,RESUME], T:[O,W,RESUME],
    L:[X,X,U,RESUME], R:[Y,Y,V,RESUME], I:[U,X,RESUME], J:[V,Y,RESUME],
})
SYMBOLS.update({
    W:'tasks..Value$LT$477_', X:'tasks..Value$LT$480_', Y:'tasks..Value$LT$480_',
    O:'tasks..Report$LT$tasks..Value$LT$477_', U:'tasks..Report$LT$tasks..Value$LT$480_',
    V:'tasks..Report$LT$tasks..Value$LT$480_', 0x2ab9750:'tasks..Stream',
})
SWAPS = {CW:GW,GW:CW,CO:GO,GO:CO,X:Y,Y:X,U:V,V:U,W:X,O:U}


def sections(path):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    result = {}
    for a, key in NAMES.items():
        sec, = [s for s in obj.iter_sections() if s.name.startswith('.text.')
                and 'drop_in_place$LT$tasks..'+key in s.name]
        sym, = [q for q in obj.get_section_by_name('.symtab').iter_symbols()
                if q['st_info']['type']=='STT_FUNC' and q['st_shndx']==obj.get_section_index(sec.name)]
        if not (sym['st_value']==0 and sym['st_size']==sec.data_size):
            raise AssertionError()
        result[a] = sec
    return obj, result


def compare(root, img, ends):
    obj, bodies = sections(root/'normal.o')
    bad, wider = sections(root/'wider.o')
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in NAMES}
    result, symbols = {}, {}
    for a, sec in bodies.items():
        b, w = sec.data(), wider[a].data()
        t = read(img,a,ends[a]-a)
        if not (len(b)==len(t)):
            raise AssertionError()
        mask, refs = set(), []
        for (o,k,add,q),d in zip(fields(obj,sec),LINKS[a],strict=True):
            name = ref_name(obj,q)
            if not (SYMBOLS[d] in name and symbols.setdefault(d,name)==name):
                raise AssertionError()
            if not (k==(9 if d in SLOTS else 4) and add==-4 and b[o:o+4]==bytes(4)):
                raise AssertionError()
            if d in SLOTS:
                if not (img.relative[d]==SLOTS[d] and b[o-2:o]==b'\xff\x15'):
                    raise AssertionError()
            else:
                if not (b[o-1] in (0xe8,0xe9)):
                    raise AssertionError()
                if not (d in ends or (d==RESUME and img.within(d,'.plt'))):
                    raise AssertionError()
            mask.update(range(o,o+4))
            refs.append([o,k,add,name,d])
        if not (len(mask)==4*len(refs)):
            raise AssertionError()
        def fixed(x):
            return len(x)==len(b) and all(i in mask or v==x[i] for i,v in enumerate(b))
        def accepts(x):
            return fixed(x) and all(dest(x,a,o)==d for o,_,_,_,d in refs)
        if not (accepts(t) and not accepts(t[:-1]) and not accepts(t+b'\0')):
            raise AssertionError()
        if not (all(not accepts(t[:i]+bytes([v^1])+t[i+1:]) for i,v in enumerate(t))):
            raise AssertionError()
        if not (not fixed(w)):
            raise AssertionError()
        for o,_,_,_,d in refs:
            if d in SWAPS:
                wrong = SWAPS[d]
                swapped = t[:o]+(wrong-a-o-4).to_bytes(4,'little',signed=True)+t[o+4:]
                if not (fixed(swapped) and not accepts(swapped)):
                    raise AssertionError()
        same = [q for q,end in ends.items() if end-q==len(b)]
        hits = [[q,*[dest(x,q,o) for o,*_ in refs]] for q in same
                if fixed(x:=read(img,q,len(b)))]
        if not (any(h[0]==a for h in hits)):
            raise AssertionError()
        if not (len(hits)==(4 if a in (CL,CR) else 2 if a in (L,R,I,J) else 1)):
            raise AssertionError((hex(a),len(hits)))
        if not (sum(h[1:]==LINKS[a] for h in hits)==1):
            raise AssertionError()
        neg = [i for i,v in enumerate(b) if i not in mask and w[i]!=v] if len(w)==len(b) else None
        result[hex(a)] = dict(start=a,end=ends[a],source=b.hex(),target=t.hex(),fields=refs,
            symbol=sec.name,raw=sum(v==u for v,u in zip(b,t)),fixed=len(b)-len(mask),
            wider=w.hex(),wider_diff=neg,wider_fields=[[o,k,ad,ref_name(bad,q)] for o,k,ad,q in fields(bad,wider[a])],
            same_length=len(same),fixed_hits=hits,unwind=unwind(img,obj,sec,frames[a]))
        r = result[hex(a)]
        print(hex(a),NAMES[a],len(t),'raw',r['raw'],'fixed',r['fixed'],'fields',len(refs),
              'same size',len(same),'fixed hits',len(hits),'wider',len(w),neg,
              'FDE fixed',r['unwind']['same_fixed'])
    if not (symbols.keys()==SYMBOLS.keys()):
        raise AssertionError()
    if not (symbols[X]==symbols[Y] and symbols[U]==symbols[V]):
        raise AssertionError()
    if not (symbols[0x2ab9750]==symbols[0x5a50650]):
        raise AssertionError()
    if not (len(set(symbols.values()))==len(SYMBOLS)-3):
        raise AssertionError()
    if not (all(r['unwind']['same_fixed'] for r in result.values())):
        raise AssertionError()
    return result


def routes(img, ends, registry, prior):
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    refs, into = {}, defaultdict(list)
    with inv.CACHE.open() as fp:
        if not (json.loads(next(fp))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            start,end,_,edges=json.loads(line)
            if not ((a,e)==(start,end)):
                raise AssertionError()
            refs[a]=edges
            for o,k,d in edges:
                if k in ('call','jump','lea'):
                    into[d].append((a,o,k))
    loc = img.locations()
    def calls(a):
        return [t for _,k,t in refs.get(a,[]) if k=='call']
    def edge(a,o,k,t):
        pc=a+o
        b=read(img,pc,7 if k=='lea' else 5)
        if k=='lea':
            if not (b[1]==0x8d and dest(b,pc,3)==t):
                raise AssertionError()
        else:
            if not (b[0]=={'call':0xe8,'jump':0xe9}[k] and dest(b,pc,1)==t):
                raise AssertionError()
        return [a,ends[a],pc,k,t,b.hex()]
    def links(a,d):
        sites=[edge(a,o,k,d) for o,k,t in refs[a] if t==d]
        if not (sites):
            raise AssertionError()
        return sites
    def before(t):
        (a,o,k),=into[t]
        return a,edge(a,o,k,t)
    def locations(a):
        out=[]
        for o,k,t in refs[a]:
            if t in loc and loc[t].startswith('node/src/'):
                out.append([edge(a,o,k,t),loc[t],int.from_bytes(read(img,t+16,4),'little'),
                            int.from_bytes(read(img,t+20,4),'little')])
        return out
    def member(a):
        w=registry.get(a,{})
        return [a,ends[a],w.get('id'),w.get('dependency') or w.get('component'),inv.status(w)]
    tables,rows={},[]
    nodes=defaultdict(set)
    for r in prior['workers']['rows']:
        f,stage,setter=r['future'][0],r['start'],r['setter']
        if not (f in calls(setter) and links(stage,f)[0][3]=='jump'):
            raise AssertionError()
        candidates={q for q,_,_ in into[setter] if calls(q).count(setter)>=4}
        pair=[p for p,d in img.relative.items() if d in candidates]
        if not (len(pair)==2 and len(candidates)==2):
            raise AssertionError()
        a,b=sorted(candidates)
        poll,=(set(calls(a)) & set(calls(b)))-{setter,RESUME}
        if not (poll in ends):
            raise AssertionError()
        sites=locations(poll)
        owner={('consensus' if name.startswith('node/src/consensus/') else 'node-runtime')
               for _,name,_,_ in sites}
        if not (len(owner)<=1):
            raise AssertionError()
        group=next(iter(owner),'dependency')
        if group=='dependency':
            if not (registry[f]['dependency'] in ('rust-core','vendored-crates')):
                raise AssertionError()
        nodes[group].add(f)
        for p in pair:
            slots=[img.relative[p+8*i] for i in range(7)]
            if not (all(d in ends for d in slots)):
                raise AssertionError()
            if not ([i for i,d in enumerate(slots) if setter in calls(d)]==[0,4,6]):
                raise AssertionError()
            maker,load=before(p)
            if not (load[3]=='lea'):
                raise AssertionError()
            tables[hex(p)]=dict(slots=[member(d) for d in slots],load=load,
                setter_calls=sum((links(slots[i],setter) for i in (0,4,6)),[]),
                poll_call=links(slots[0],poll))
            if f in (C,G):
                bind,allocation=before(maker)
                spawn,launch=before(bind)
                if not (spawn=={C:0x5a77000,G:0x5a5e290}[f]):
                    raise AssertionError()
                if not (poll=={C:0x5a77350,G:0x5a60a50}[f]):
                    raise AssertionError()
                line=690 if f==C else 107
                source='node/src/'+('consensus/server.rs' if f==C else 'gossip_rpc.rs')
                if not (all(any(name==source and n==line for _,name,n,_ in ll)
                           for ll in [sites,locations(spawn)])):
                    raise AssertionError()
                tables[hex(p)].update(launch=launch,allocation=allocation,locations=locations(spawn))
        rows.append(dict(future=member(f),stage=member(stage),setter=member(setter),
            poll=member(poll),scope=group,locations=sites,tables=sorted(pair),
            setter_to_stage=links(setter,stage),setter_to_drop=links(setter,f),stage_to_drop=links(stage,f)))
    if not (len(tables)==30 and len(set().union(*nodes.values()))==len(rows)==15):
        raise AssertionError()
    unique={a for t in tables.values() for a,*_ in t['slots']}
    print('tables',len(tables),'slots',7*len(tables),'distinct',len(unique),
          'slot comparisons',sorted(Counter(member(a)[4] for a in unique).items()))
    for group,items in sorted(nodes.items()):
        print(group,'task drops',len(items),'bytes',sum(ends[a]-a for a in items),
              'snapshot',sorted(Counter(member(a)[4] for a in items).items()))
    incoming={hex(d):[edge(a,o,k,d) for a,o,k in into[d]] for d in NAMES}
    if not (NAMES.keys().isdisjoint(img.relative.values())):
        raise AssertionError()
    for root,middle,last,poll,outer,work in [(C,CL,CR,0x5a77350,CO,CW),(G,GL,GR,0x5a60a50,GO,GW)]:
        if not (len(incoming[hex(root)])==8):
            raise AssertionError()
        if not (incoming[hex(middle)]==links(poll,middle)):
            raise AssertionError()
        if not (incoming[hex(last)]==links(poll,last)):
            raise AssertionError()
        if not (work in calls(poll) and work in calls(outer)):
            raise AssertionError()
    for drop,allowed in [(GW,{G,GL,GR,GO,0x5a60a50}),(CW,{C,CL,CR,CO,0x5a77350})]:
        if not ({a for a,_,_ in into[drop]}==allowed and drop not in img.relative.values()):
            raise AssertionError()
        incoming[hex(drop)]=[edge(a,o,k,drop) for a,o,k in into[drop]]
    branches=[]
    for poll,task,mid,last,work,outer in [(POLL1,0x2aa1640,L,I,X,U),(POLL2,0x2aa3920,R,J,Y,V)]:
        if not (any(r['future'][0]==task and r['poll'][0]==poll for r in rows)):
            raise AssertionError()
        for child in (mid,last):
            if not (incoming[hex(child)]==links(poll,child)):
                raise AssertionError()
        for child in (A,B,T):
            if not ({x[0] for x in incoming[hex(child)]}=={POLL1,POLL2}):
                raise AssertionError()
        for w,o in [(work,outer),(W,O)]:
            branches.append(dict(task=links(task,w)+links(task,o),poll=links(poll,w)+links(poll,o),
                                 report=links(o,w)))
    for drop,allowed in [(X,{POLL1,0x2aa1640,L,I,U}),(Y,{POLL2,0x2aa3920,R,J,V}),
                         (W,{POLL1,POLL2,0x2aa1640,0x2aa3920,A,B,T,O})]:
        if not ({a for a,_,_ in into[drop]}==allowed and drop not in img.relative.values()):
            raise AssertionError()
        incoming[hex(drop)]=[edge(a,o,k,drop) for a,o,k in into[drop]]
    helpers={hex(a):member(a) for a in set(SYMBOLS).union(SLOTS.values()) if a in ends}
    return dict(branches=branches,rows=rows,tables=tables,incoming=incoming,helpers=helpers,slots=SLOTS,
        inner_links=[links(p,w) for p,w in [(0x5a77350,CW),(0x5a60a50,GW),(CO,CW),(GO,GW)]])


def run(root):
    img=Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('node 115',SHA,'snapshot',BASE)
    ends=dict(load_fdes(img.data))
    result=compare(root,img,ends)
    inv.BASE=BASE
    registry,_=inv.registry(img,ends)
    raw=(STAGES/'records.json').read_bytes()
    if not (sha(raw)=='e5bda1d4adebd483497018933097b125267525518a709d7bbed32e1eb5318697'):
        raise AssertionError()
    prior=json.loads(raw)
    if not (prior['target']==SHA):
        raise AssertionError()
    graph=routes(img,ends,registry,prior)
    old=gzip.decompress((HB/'members.tsv.gzip').read_bytes())
    if not (sha(old)==prior['inventory']['members_source']):
        raise AssertionError()
    members={int(r['start'],16):r for r in csv.DictReader(old.decode().splitlines(),delimiter='\t')}
    for a in prior['inventory']['exclude']:
        members.pop(a)
    if not (len(members)==10040 and NAMES.keys() & members.keys()=={CL,CR}):
        raise AssertionError()
    if not (NAMES.keys() & registry.keys()=={CL,CR,I,J,T}):
        raise AssertionError()
    if not (inv.status(registry[T])=='different' and registry[T]['id']=='node115-i3929-hse2-2aac2a0'):
        raise AssertionError()
    if not (all(registry[a]['dependency']=='rust-core' for a in (I,J))):
        raise AssertionError()
    graph['prior_windows']={hex(a):registry[a]['id'] for a in NAMES if a in registry}
    if not (all(registry[a]['id']==members[a]['window'] for a in (CL,CR))):
        raise AssertionError()
    # Only bring in tasks with a node Location, preserving all dependency exclusions.
    additions={'consensus':{}, 'node-runtime':{}}
    def include(group,a,reason):
        if a in members:
            if not (members[a]['component']==group):
                raise AssertionError()
            return
        if not (a not in registry):
            raise AssertionError()
        additions[group][hex(a)]=[a,ends[a],reason,'reloc' if a in LINKS else 'open']
    for row in graph['rows']:
        group=row['scope']
        if group=='dependency':
            continue
        include(group,row['poll'][0],'poll')
        if row['future'][3]=='rust-core':
            if not (row['future'][0]==0x5a3d8e0):
                raise AssertionError()
            continue
        include(group,row['future'][0],'task drop')
    for a in (GL,GR,GW,CL,CR,CW):
        include('consensus' if a in (CL,CR,CW) else 'node-runtime',a,
                'work drop' if a in (GW,CW) else 'nested drop')
    for a in (A,B,L,R):
        include('node-runtime',a,'nested drop')
    for a in (W,X,Y):
        include('node-runtime',a,'work drop')
    if not (not additions['consensus'].keys() & additions['node-runtime'].keys()):
        raise AssertionError()
    summary=prior['inventory']['components']
    for group,extra in additions.items():
        counts=summary[group]
        counts['intervals']+=len(extra)
        for a,end,_,kind in extra.values():
            counts['bytes']+=end-a
            counts['comparisons'][kind]+=1
        if not (counts['intervals']==sum(counts['comparisons'].values())):
            raise AssertionError()
        print(group,'review',counts['intervals'],sorted(counts['comparisons'].items()))
    if not (sum(c['intervals'] for c in summary.values())==10063):
        raise AssertionError()
    return json.dumps(dict(target=SHA,snapshot=BASE,windows=result,graph=graph,
        review=dict(prior_sha256=sha(raw),additions=additions,components=summary)),
        indent=2,sort_keys=True)+'\n'


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    data=run(Path(sys.argv[1]))
    output=HERE/'records.json'
    if sys.argv[2:]==['--write']:
        output.write_text(data)
    else:
        if not (output.read_text()==data):
            raise AssertionError()
