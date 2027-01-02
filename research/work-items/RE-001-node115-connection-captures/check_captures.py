"""RE-001 #3929. Compare the connection task captures in node 115. MIT."""
import csv
import gzip
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-001-node115-connection-task-drops'
sys.path.insert(0, str(PRIOR))
from compare import (Image, SHA, TARGET, sha, read, load_fdes, eh_frame_records,
                     ELFFile, fields, dest, unwind, inv, HB, CACHE_SHA, ref_name,
                     RESUME, CLEAN, W, X, Y, O, U, V, POLL1, POLL2, ARC)

BASE = '48339de1eee13ce2dd46770cdd6cd688e84707ba'
LEFT, RIGHT = 0x2aa1640, 0x2aa3920
FIRST, SECOND = 0x2ac7770, 0x2a94d30
POLICY, AUTH, STREAM = 0x2ac0710, 0x2ab1370, 0x2ab9750
A, B, C = 0x64e7278, 0x64e72d8, 0x64e7280
D, E, F, G = 0x64e71f8, 0x64e7270, 0x64e7200, 0x64e7238
H, I, J, K = 0x64e72b0, 0x64e72b8, 0x2ac62f0, 0x2a96ba0
SLOTS = {A:0x5a8e3c0, B:0x5a8e750, C:0x5a8e230, D:0x5a8bae0, E:0x5a8c9f0,
         F:0x5a8ec60, G:0x5a8c320, H:0x5a8c180, I:0x5a8da20, ARC:0x5a8c110, CLEAN:0x1680cab}
NAMES = {LEFT:'tasks..outer$LT$5_', RIGHT:'tasks..outer$LT$6_',
         FIRST:'tasks..Config$LT$5_', SECOND:'tasks..Config$LT$6_',
         POLICY:'core..option..Option$LT$tasks..Full', AUTH:'tasks..Auth'}
LINKS = {POLICY:[A,B,C,B,C,RESUME,CLEAN], AUTH:[H,I,J,K,I,J,K,RESUME,CLEAN]}
SYMBOLS = {s:'9drop_slow' for s in SLOTS}
SYMBOLS.update({CLEAN:'panic_in_cleanup', RESUME:'_Unwind_Resume', STREAM:'tasks..Stream',
                J:'tasks..Value$LT$3_usize$C$10_', K:'tasks..Value$LT$3_usize$C$11_'})
PAIRS = [(LEFT,FIRST,E,X,U,POLL1,0x2ad5980,0x2a9e0f0,0x2ad5600,0x2acd9ed,0x2ad045d),
         (RIGHT,SECOND,F,Y,V,POLL2,0x2ad6560,0x2a9fca0,0x2ad5280,0x2ad1906,0x2ad4485)]
for task,cfg,peer,work,report,*_ in PAIRS:
    LINKS[cfg] = [D,peer,POLICY,ARC,AUTH,peer,POLICY,ARC,AUTH,RESUME,CLEAN]
    LINKS[task] = [STREAM,cfg,STREAM,ARC,work,ARC,D,peer,POLICY,ARC,AUTH,ARC,G,W,report,O,
                   ARC,D,peer,POLICY,ARC,AUTH,ARC,G,peer,POLICY,ARC,AUTH,STREAM,ARC,G,ARC,G,RESUME,CLEAN]
for work,report,tag in [(W,O,'477_'),(X,U,'480_usize$C$5_'),(Y,V,'480_usize$C$6_')]:
    SYMBOLS[work]='drop_in_place$LT$tasks..Value$LT$'+tag
    SYMBOLS[report]='tasks..Report$LT$tasks..Value$LT$'+tag


def sections(path):
    obj=ELFFile(io.BytesIO(path.read_bytes()))
    result={}
    for a,key in NAMES.items():
        sec,=[s for s in obj.iter_sections() if s.name.startswith('.text.')
              and 'drop_in_place$LT$'+key in s.name]
        idx=obj.get_section_index(sec.name)
        fn,=[s for s in obj.get_section_by_name('.symtab').iter_symbols()
             if s['st_info']['type']=='STT_FUNC' and s['st_shndx']==idx]
        assert fn['st_value']==0 and fn['st_size']==sec.data_size and sec.name=='.text.'+fn.name
        result[a]=sec
    return obj,result


def compare(root,img,ends):
    obj,good=sections(root/'normal.o')
    controls={mode:sections(root/(mode+'.o')) for mode in ('wrong','short')}
    frames={r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
            if r['start'] in NAMES}
    result={}
    names={}
    for a,sec in good.items():
        b=sec.data()
        t=read(img,a,ends[a]-a)
        assert len(t)==len(b)
        mask=set()
        refs=[]
        for (o,k,add,q),d in zip(fields(obj,sec),LINKS[a],strict=True):
            name=ref_name(obj,q)
            if d in good:
                assert good[d].name=='.text.'+name
            else:
                assert SYMBOLS[d] in name
            assert names.setdefault(d,name)==name
            assert add==-4 and b[o:o+4]==bytes(4)
            if d in SLOTS:
                assert k==9 and b[o-2:o] in (b'\xff\x15',b'\xff\x25')
                assert img.relative[d]==SLOTS[d] and SLOTS[d] in ends
            else:
                assert k==4 and b[o-1] in (0xe8,0xe9)
                assert d in ends or (d==RESUME and img.within(d,'.plt'))
            refs.append([o,k,add,name,d])
            mask.update(range(o,o+4))
        assert len(mask)==4*len(refs)

        def fixed(x):
            return len(b)==len(x) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def accepts(x):
            return fixed(x) and all(dest(x,a,o)==d for o,_,_,_,d in refs)

        assert accepts(t) and not accepts(t[:-1]) and not accepts(t+b'\0')
        assert _strict_all(not accepts(t[:i]+bytes([v^1])+t[i+1:]) for i,v in enumerate(t))
        same=[s for s,e in ends.items() if e-s==len(b)]
        hits=[[s,*[dest(x,s,o) for o,*_ in refs]] for s in same if fixed(x:=read(img,s,len(b)))]
        assert [h[0] for h in hits if h[1:]==LINKS[a]]==[a]
        other={LEFT:RIGHT,RIGHT:LEFT,FIRST:SECOND,SECOND:FIRST}.get(a)
        swaps=[]
        if other:
            assert any(h[0]==other for h in hits)
            for (o,_,_,_,d),alt in zip(refs,LINKS[other],strict=True):
                if d==alt:
                    continue
                x=t[:o]+(alt-a-o-4).to_bytes(4,'little',signed=True)+t[o+4:]
                assert fixed(x) and not accepts(x)
                swaps.append([o,d,alt])
            assert len(swaps)==(6 if a in (LEFT,RIGHT) else 2)
        negatives={}
        for mode,(elf,sections_by_va) in controls.items():
            if mode=='short' and a not in (LEFT,RIGHT):
                continue
            s=sections_by_va[a]
            bad=s.data()
            assert not fixed(bad)
            negatives[mode]=dict(source=bad.hex(),size=len(bad),
                fields=[[o,k,ad,ref_name(elf,q)] for o,k,ad,q in fields(elf,s)],
                differences=[i for i,v in enumerate(b) if i not in mask and bad[i]!=v]
                            if len(bad)==len(b) else None)
        r=result[hex(a)]=dict(start=a,end=ends[a],source=b.hex(),target=t.hex(),fields=refs,
            symbol=sec.name,raw=sum(v==u for v,u in zip(b,t)),fixed=len(b)-len(mask),
            controls=negatives,swaps=swaps,same_length=len(same),fixed_hits=hits,
            unwind=unwind(img,obj,sec,frames[a]))
        u=r['unwind']
        print(hex(a),len(b),'raw',r['raw'],'fixed',r['fixed'],'fields',len(refs),
              'size peers',len(same),'fixed hits',len(hits),'FDE fixed',u['same_fixed'],
              'LSDA',len(u['lsda_hex'])//2,'swaps',len(swaps),
              'controls',[(m,v['size'],v['differences']) for m,v in negatives.items()])
    assert len(set(names.values()))==len(names) and set(names)==SYMBOLS.keys()|{FIRST,SECOND,POLICY,AUTH}
    return result


def graph(img,ends,windows,registry,prior):
    assert sha(inv.CACHE.read_bytes())==CACHE_SHA
    inbound=defaultdict(list)
    refs={}
    with inv.CACHE.open() as f:
        assert json.loads(next(f))==[SHA,'5.0.7']
        for line,(a,e) in zip(f,ends.items(),strict=True):
            start,end,_,edges=json.loads(line)
            assert (start,end)==(a,e)
            refs[a]=edges
            for o,k,d in edges:
                if k in ('call','jump','lea'):
                    inbound[d].append((a,o,k))

    def member(a):
        w=registry.get(a,{})
        return [a,ends[a],w.get('id'),w.get('dependency') or w.get('component'),inv.status(w)]

    def edge(a,o,k,d):
        pc=a+o
        b=read(img,pc,7 if k=='lea' else 5)
        assert dest(b,pc,len(b)-4)==d
        if k=='lea':
            assert b[1]==0x8d
        else:
            assert b[0]=={'call':0xe8,'jump':0xe9}[k]
        return [a,ends[a],pc,k,d,b.hex()]

    def direct(a,d):
        sites=[edge(a,o,k,t) for o,k,t in refs[a] if t==d]
        assert sites
        return sites

    def before(d):
        (a,o,k),=inbound[d]
        return edge(a,o,k,d)

    loc=img.locations()

    def locations(a):
        return [[edge(a,o,k,d),loc[d],int.from_bytes(read(img,d+16,4),'little'),
                 int.from_bytes(read(img,d+20,4),'little')]
                for o,k,d in refs[a] if d in loc and loc[d].startswith(('node/src/','base/src/'))]

    incoming={hex(d):[edge(a,o,k,d) for a,o,k in inbound[d]] for d in NAMES}
    assert NAMES.keys().isdisjoint(img.relative.values())
    assert {a for a,_,_ in inbound[POLICY]}=={FIRST,SECOND,LEFT,RIGHT,X,Y,POLL1,POLL2}
    for a in NAMES:
        assert [d for o,k,d in refs[a]]==LINKS[a]
        print(hex(a),'incoming',len(inbound[a]),'distinct',len({s for s,_,_ in inbound[a]}))
    groups=[]
    for task,cfg,peer,work,report,poll,spawn,owner,producer,s3,save in PAIRS:
        row,=[r for r in prior['graph']['rows'] if r['future'][0]==task]
        assert row['scope']=='node-runtime' and row['poll'][0]==poll
        stage,setter=row['stage'][0],row['setter'][0]
        assert len(direct(spawn,task))==4 and len(inbound[task])==8
        assert {a for a,_,_ in inbound[cfg]}=={owner,task,poll,spawn}
        # The outer trait object has separate drop and poll slots.
        table,=[q for q,d in img.relative.items() if d==owner]
        assert [q for q,d in img.relative.items() if d==spawn]==[table+24]
        assert img.within(table,'.data.rel.ro') and ends[owner]-owner==570
        header=read(img,table+8,16)
        assert int.from_bytes(header[:8],'little')==0x340 and int.from_bytes(header[8:],'little')==8
        assert len(inbound[table])==2 and all(a==producer and k=='lea' for a,o,k in inbound[table])
        loads=direct(producer,table)
        launch,=direct(producer,0x15d6730)
        assert loads[0][2]+23==launch[2] and loads[0][5].startswith('4c8d05')
        assert len(direct(owner,cfg))==2 and len(direct(owner,0x2a9dcd0))==1
        assert 0x2a9dcd0 in [d for o,k,d in refs[spawn]]
        print('outer',hex(producer),hex(table),hex(owner),hex(spawn),'size',0x340,'align',8)
        assert before(owner)[0]==producer
        assert {s for s,_,_ in inbound[producer]}=={0x2aeaef0,0x2cb6500}
        assert all(any(s[1]=='node/src/connections.rs' for s in locations(a)) for a in (poll,spawn))
        assert {(s[1],s[2]) for s in locations(producer)}=={('base/src/lu.rs',215)}
        assert all(any(s[1:3]==['node/src/connections.rs',224] for s in locations(a))
                   for a in (spawn,poll))
        assert peer in [d for o,k,d in refs[owner]] and peer in [d for o,k,d in refs[work]]
        chains=[]
        for task_table in row['tables']:
            load=before(task_table)
            schedule=before(load[0])
            launch=before(schedule[0])
            assert load[3]=='lea' and schedule[3]==launch[3]=='call' and launch[0]==spawn
            callback=img.relative[task_table]
            assert prior['graph']['tables'][hex(task_table)]['slots'][0][0]==callback
            chains.append(dict(launch=launch,schedule=schedule,load=load,slot0=member(callback),
                               poll=direct(callback,poll),setter=direct(callback,setter)))
            print('path',*[hex(a) for a in (spawn,schedule[0],load[0],task_table,callback,poll,task)])
        # Pending paths store the tag from cl. The first jumps to the second's store.
        three=read(img,s3,7)
        four=read(img,save-2,8)
        assert poll<s3<save<ends[poll] and three[:3]==bytes.fromhex('b103e9')
        assert dest(three,s3,3)==save and four==bytes.fromhex('b104888b5d010000')
        writes=[]
        body=read(img,poll,ends[poll]-poll)
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        insns={q.address:bytes(q.bytes) for q in Cs(CS_ARCH_X86,CS_MODE_64).disasm(body,poll)}
        assert sum(map(len,insns.values()))==len(body)
        assert insns[s3]+insns[s3+2]==three and insns[save-2]+insns[save]==four
        for pattern in ('c7836101000000000000','66c7835e0100000101','c6836001000001',
                        'c7835e01000000000000','c683f02f000000','c683802f000000'):
            b=bytes.fromhex(pattern)
            sites=[pc for pc,raw in insns.items() if raw==b]
            assert sites
            writes.extend([pc,pattern] for pc in sites)
        assert bytes.fromhex(windows[hex(task)]['target'])[8:15]==bytes.fromhex('0fb6875d010000')
        assert table==loads[0][4]==loads[1][4] and table not in row['tables']
        groups.append(dict(task=member(task),config=member(cfg),chains=chains,
            outer=dict(table=table,drop=member(owner),layout=header.hex(),poll=member(spawn),
                       loads=loads,launch=launch,config=direct(owner,cfg),
                       accept_drop=direct(owner,0x2a9dcd0)+direct(spawn,0x2a9dcd0)),
            stage=direct(stage,task),setter=direct(setter,task),poll=member(poll),
            locations={hex(a):locations(a) for a in (spawn,poll,producer)},
            writes=writes,pending=[[s3,three.hex()],[save-2,four.hex()]],
            work=direct(poll,work),report=direct(poll,report),
            boundary=[edge(s,o,k,producer) for s,o,k in inbound[producer]]+[before(owner)],
            peer_slot=peer,peer_uses=[[a,a+o,k] for a in (task,cfg,work,owner)
                                    for o,k,d in refs[a] if d==peer]))
    helpers={hex(a):member(a) for a in set(SYMBOLS)|set(SLOTS.values()) if a in ends}
    return dict(groups=groups,incoming=incoming,helpers=helpers,slots=SLOTS)


def inventory(root,ends,members,review,registry):
    """Materialize the inherited review sets without crediting other owners."""
    stage=(PRIOR.parent/'RE-001-node115-task-stage-owners'/'records.json').read_bytes()
    assert sha(stage)==review['prior_sha256']
    base=json.loads(stage)['inventory']
    for a in base['exclude']:
        del members[a]
    assert len(members)==10040
    for group,extra in review['additions'].items():
        for key,(a,e,reason,kind) in extra.items():
            assert key==hex(a) and a not in members and ends[a]==e
            packet=HERE if a in NAMES or reason=="outer task drop" else PRIOR
            members[a]=dict(start=key,end=hex(e),component=group,basis=reason,
                            comparison=kind,window=packet.name+'/records.json')
    assert len(members)==10066
    output=io.StringIO()
    writer=csv.writer(output,delimiter='\t',lineterminator='\n')
    writer.writerow(['start','end','component','basis','review_status','window_or_packet',
                     'snapshot_id','snapshot_owner','snapshot_status'])
    for a,r in sorted(members.items()):
        w=registry.get(a,{})
        assert int(r['end'],16)==ends[a]
        writer.writerow([r[k] for k in ('start','end','component','basis','comparison','window')]
                        +[w.get('id','-'),w.get('dependency') or w.get('component','-'),inv.status(w)])
    for group,summary in sorted(review['components'].items()):
        rows=[a for a,r in members.items() if r['component']==group]
        assert len(rows)==summary['intervals']
        assert sum(ends[a]-a for a in rows)==summary['bytes']
        counts=Counter(members[a]['comparison'] for a in rows)
        assert counts==Counter(summary['comparisons'])
        print(group,len(rows),sorted(counts.items()))
    body=output.getvalue().encode()
    (root/'members.tsv').write_bytes(body)
    return sha(body)


def run(root):
    img=Image(TARGET.read_bytes())
    assert sha(img.data)==SHA
    print('node 115',SHA,'snapshot',BASE)
    ends=dict(load_fdes(img.data))
    windows=compare(root,img,ends)
    assert _strict_all(r['unwind']['same_fixed'] for r in windows.values())
    inv.BASE=BASE
    registry,_=inv.registry(img,ends)
    raw=(PRIOR/'records.json').read_bytes()
    assert sha(raw)=='d6f46246f86a2788aaedbd8dc7e8cf9a6037277152500a6f0780578184b9e19e'
    prior=json.loads(raw)
    assert prior['target']==SHA
    routes=graph(img,ends,windows,registry,prior)
    old=gzip.decompress((HB/'members.tsv.gzip').read_bytes())
    assert sha(old)=='1fe2a45a556b3e0587cfa8f262700ab64d7e8ea7693f85bb0d20779798808745'
    members={int(r['start'],16):r for r in csv.DictReader(old.decode().splitlines(),delimiter='\t')}
    assert members.keys() & NAMES.keys()==registry.keys() & NAMES.keys()=={FIRST,SECOND,AUTH}
    for a in (FIRST,SECOND,AUTH):
        assert members[a]['window']==registry[a]['id'] and members[a]['component']=='node-runtime'
        assert members[a]['comparison']=='reloc'
        windows[hex(a)]['prior']=registry[a]['id']
    for _,_,_,_,_,_,spawn,owner,producer,*_ in PAIRS:
        assert members[spawn]['component']=='node-runtime'
        assert members[producer]['component']=='foundation'
        assert owner not in members and owner not in registry
    review=prior['review']
    changes=review['additions']['node-runtime']
    comp=review['components']['node-runtime']
    split=comp['comparisons']
    for a in (LEFT,RIGHT):
        assert changes[hex(a)]==[a,ends[a],'task drop','open']
        changes[hex(a)][3]='reloc'
        split['open']-=1
    assert _strict_all(hex(POLICY) not in v for v in review['additions'].values())
    changes[hex(POLICY)]=[POLICY,ends[POLICY],'shared configuration field','reloc']
    for row in routes['groups']:
        a,e,*_=row['outer']['drop']
        assert _strict_all(hex(a) not in v for v in review['additions'].values())
        changes[hex(a)]=[a,e,'outer task drop','open']
        comp['intervals']+=1
        comp['bytes']+=e-a
        split['open']+=1
    comp['intervals']+=1
    comp['bytes']+=ends[POLICY]-POLICY
    split['reloc']+=3
    assert sum(split.values())==comp['intervals']==766
    assert sum(c['intervals'] for c in review['components'].values())==10066
    print('node-runtime',comp)
    for group in (list(NAMES),[LEFT,RIGHT,POLICY]):
        rows=[windows[hex(a)] for a in group]
        print('starts',len(rows),'bytes',sum(r['end']-r['start'] for r in rows),
              'raw',sum(r['raw'] for r in rows),'fixed',sum(r['fixed'] for r in rows),
              'LSDA',sum(len(r['unwind']['lsda_hex'])//2 for r in rows))
    review['tsv_sha256']=inventory(root,ends,members,review,registry)
    return json.dumps(dict(target=SHA,snapshot=BASE,previous=sha(raw),windows=windows,
                           routes=routes,review=review),indent=2,sort_keys=True)+'\n'


if __name__=='__main__':
    assert __debug__
    data=run(Path(sys.argv[1]))
    output=HERE/'records.json'
    if sys.argv[2:]==['--write']:
        output.write_text(data)
    else:
        assert output.read_text()==data
