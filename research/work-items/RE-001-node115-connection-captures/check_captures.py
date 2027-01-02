"""RE-001 #3929. Compare the connection task captures in node 115. MIT."""
import csv
import gzip
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
import sys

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
        if not (fn['st_value']==0 and fn['st_size']==sec.data_size and sec.name=='.text.'+fn.name):
            raise AssertionError()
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
        if not (len(t)==len(b)):
            raise AssertionError()
        mask=set()
        refs=[]
        for (o,k,add,q),d in zip(fields(obj,sec),LINKS[a],strict=True):
            name=ref_name(obj,q)
            if d in good:
                if not (good[d].name=='.text.'+name):
                    raise AssertionError()
            else:
                if not (SYMBOLS[d] in name):
                    raise AssertionError()
            if not (names.setdefault(d,name)==name):
                raise AssertionError()
            if not (add==-4 and b[o:o+4]==bytes(4)):
                raise AssertionError()
            if d in SLOTS:
                if not (k==9 and b[o-2:o] in (b'\xff\x15',b'\xff\x25')):
                    raise AssertionError()
                if not (img.relative[d]==SLOTS[d] and SLOTS[d] in ends):
                    raise AssertionError()
            else:
                if not (k==4 and b[o-1] in (0xe8,0xe9)):
                    raise AssertionError()
                if not (d in ends or (d==RESUME and img.within(d,'.plt'))):
                    raise AssertionError()
            refs.append([o,k,add,name,d])
            mask.update(range(o,o+4))
        if not (len(mask)==4*len(refs)):
            raise AssertionError()

        def fixed(x):
            return len(b)==len(x) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def accepts(x):
            return fixed(x) and all(dest(x,a,o)==d for o,_,_,_,d in refs)

        if not (accepts(t) and not accepts(t[:-1]) and not accepts(t+b'\0')):
            raise AssertionError()
        if not (all(not accepts(t[:i]+bytes([v^1])+t[i+1:]) for i,v in enumerate(t))):
            raise AssertionError()
        same=[s for s,e in ends.items() if e-s==len(b)]
        hits=[[s,*[dest(x,s,o) for o,*_ in refs]] for s in same if fixed(x:=read(img,s,len(b)))]
        if not ([h[0] for h in hits if h[1:]==LINKS[a]]==[a]):
            raise AssertionError()
        other={LEFT:RIGHT,RIGHT:LEFT,FIRST:SECOND,SECOND:FIRST}.get(a)
        swaps=[]
        if other:
            if not (any(h[0]==other for h in hits)):
                raise AssertionError()
            for (o,_,_,_,d),alt in zip(refs,LINKS[other],strict=True):
                if d==alt:
                    continue
                x=t[:o]+(alt-a-o-4).to_bytes(4,'little',signed=True)+t[o+4:]
                if not (fixed(x) and not accepts(x)):
                    raise AssertionError()
                swaps.append([o,d,alt])
            if not (len(swaps)==(6 if a in (LEFT,RIGHT) else 2)):
                raise AssertionError()
        negatives={}
        for mode,(elf,sections_by_va) in controls.items():
            if mode=='short' and a not in (LEFT,RIGHT):
                continue
            s=sections_by_va[a]
            bad=s.data()
            if not (not fixed(bad)):
                raise AssertionError()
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
    if not (len(set(names.values()))==len(names) and set(names)==SYMBOLS.keys()|{FIRST,SECOND,POLICY,AUTH}):
        raise AssertionError()
    return result


def graph(img,ends,windows,registry,prior):
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    inbound=defaultdict(list)
    refs={}
    with inv.CACHE.open() as f:
        if not (json.loads(next(f))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,e) in zip(f,ends.items(),strict=True):
            start,end,_,edges=json.loads(line)
            if not ((start,end)==(a,e)):
                raise AssertionError()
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
        if not (dest(b,pc,len(b)-4)==d):
            raise AssertionError()
        if k=='lea':
            if not (b[1]==0x8d):
                raise AssertionError()
        else:
            if not (b[0]=={'call':0xe8,'jump':0xe9}[k]):
                raise AssertionError()
        return [a,ends[a],pc,k,d,b.hex()]

    def direct(a,d):
        sites=[edge(a,o,k,t) for o,k,t in refs[a] if t==d]
        if not (sites):
            raise AssertionError()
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
    if not (NAMES.keys().isdisjoint(img.relative.values())):
        raise AssertionError()
    if not ({a for a,_,_ in inbound[POLICY]}=={FIRST,SECOND,LEFT,RIGHT,X,Y,POLL1,POLL2}):
        raise AssertionError()
    for a in NAMES:
        if not ([d for o,k,d in refs[a]]==LINKS[a]):
            raise AssertionError()
        print(hex(a),'incoming',len(inbound[a]),'distinct',len({s for s,_,_ in inbound[a]}))
    groups=[]
    for task,cfg,peer,work,report,poll,spawn,owner,producer,s3,save in PAIRS:
        row,=[r for r in prior['graph']['rows'] if r['future'][0]==task]
        if not (row['scope']=='node-runtime' and row['poll'][0]==poll):
            raise AssertionError()
        stage,setter=row['stage'][0],row['setter'][0]
        if not (len(direct(spawn,task))==4 and len(inbound[task])==8):
            raise AssertionError()
        if not ({a for a,_,_ in inbound[cfg]}=={owner,task,poll,spawn}):
            raise AssertionError()
        # The outer trait object has separate drop and poll slots.
        table,=[q for q,d in img.relative.items() if d==owner]
        if not ([q for q,d in img.relative.items() if d==spawn]==[table+24]):
            raise AssertionError()
        if not (img.within(table,'.data.rel.ro') and ends[owner]-owner==570):
            raise AssertionError()
        header=read(img,table+8,16)
        if not (int.from_bytes(header[:8],'little')==0x340 and int.from_bytes(header[8:],'little')==8):
            raise AssertionError()
        if not (len(inbound[table])==2 and all(a==producer and k=='lea' for a,o,k in inbound[table])):
            raise AssertionError()
        loads=direct(producer,table)
        launch,=direct(producer,0x15d6730)
        if not (loads[0][2]+23==launch[2] and loads[0][5].startswith('4c8d05')):
            raise AssertionError()
        if not (len(direct(owner,cfg))==2 and len(direct(owner,0x2a9dcd0))==1):
            raise AssertionError()
        if not (0x2a9dcd0 in [d for o,k,d in refs[spawn]]):
            raise AssertionError()
        print('outer',hex(producer),hex(table),hex(owner),hex(spawn),'size',0x340,'align',8)
        if not (before(owner)[0]==producer):
            raise AssertionError()
        if not ({s for s,_,_ in inbound[producer]}=={0x2aeaef0,0x2cb6500}):
            raise AssertionError()
        if not (all(any(s[1]=='node/src/connections.rs' for s in locations(a)) for a in (poll,spawn))):
            raise AssertionError()
        if not ({(s[1],s[2]) for s in locations(producer)}=={('base/src/lu.rs',215)}):
            raise AssertionError()
        if not (all(any(s[1:3]==['node/src/connections.rs',224] for s in locations(a))
                   for a in (spawn,poll))):
            raise AssertionError()
        if not (peer in [d for o,k,d in refs[owner]] and peer in [d for o,k,d in refs[work]]):
            raise AssertionError()
        chains=[]
        for task_table in row['tables']:
            load=before(task_table)
            schedule=before(load[0])
            launch=before(schedule[0])
            if not (load[3]=='lea' and schedule[3]==launch[3]=='call' and launch[0]==spawn):
                raise AssertionError()
            callback=img.relative[task_table]
            if not (prior['graph']['tables'][hex(task_table)]['slots'][0][0]==callback):
                raise AssertionError()
            chains.append(dict(launch=launch,schedule=schedule,load=load,slot0=member(callback),
                               poll=direct(callback,poll),setter=direct(callback,setter)))
            print('path',*[hex(a) for a in (spawn,schedule[0],load[0],task_table,callback,poll,task)])
        # Pending paths store the tag from cl. The first jumps to the second's store.
        three=read(img,s3,7)
        four=read(img,save-2,8)
        if not (poll<s3<save<ends[poll] and three[:3]==bytes.fromhex('b103e9')):
            raise AssertionError()
        if not (dest(three,s3,3)==save and four==bytes.fromhex('b104888b5d010000')):
            raise AssertionError()
        writes=[]
        body=read(img,poll,ends[poll]-poll)
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        insns={q.address:bytes(q.bytes) for q in Cs(CS_ARCH_X86,CS_MODE_64).disasm(body,poll)}
        if not (sum(map(len,insns.values()))==len(body)):
            raise AssertionError()
        if not (insns[s3]+insns[s3+2]==three and insns[save-2]+insns[save]==four):
            raise AssertionError()
        for pattern in ('c7836101000000000000','66c7835e0100000101','c6836001000001',
                        'c7835e01000000000000','c683f02f000000','c683802f000000'):
            b=bytes.fromhex(pattern)
            sites=[pc for pc,raw in insns.items() if raw==b]
            if not (sites):
                raise AssertionError()
            writes.extend([pc,pattern] for pc in sites)
        if not (bytes.fromhex(windows[hex(task)]['target'])[8:15]==bytes.fromhex('0fb6875d010000')):
            raise AssertionError()
        if not (table==loads[0][4]==loads[1][4] and table not in row['tables']):
            raise AssertionError()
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
    if not (sha(stage)==review['prior_sha256']):
        raise AssertionError()
    base=json.loads(stage)['inventory']
    for a in base['exclude']:
        del members[a]
    if not (len(members)==10040):
        raise AssertionError()
    for group,extra in review['additions'].items():
        for key,(a,e,reason,kind) in extra.items():
            if not (key==hex(a) and a not in members and ends[a]==e):
                raise AssertionError()
            packet=HERE if a in NAMES or reason=="outer task drop" else PRIOR
            members[a]=dict(start=key,end=hex(e),component=group,basis=reason,
                            comparison=kind,window=packet.name+'/records.json')
    if not (len(members)==10066):
        raise AssertionError()
    output=io.StringIO()
    writer=csv.writer(output,delimiter='\t',lineterminator='\n')
    writer.writerow(['start','end','component','basis','review_status','window_or_packet',
                     'snapshot_id','snapshot_owner','snapshot_status'])
    for a,r in sorted(members.items()):
        w=registry.get(a,{})
        if not (int(r['end'],16)==ends[a]):
            raise AssertionError()
        writer.writerow([r[k] for k in ('start','end','component','basis','comparison','window')]
                        +[w.get('id','-'),w.get('dependency') or w.get('component','-'),inv.status(w)])
    for group,summary in sorted(review['components'].items()):
        rows=[a for a,r in members.items() if r['component']==group]
        if not (len(rows)==summary['intervals']):
            raise AssertionError()
        if not (sum(ends[a]-a for a in rows)==summary['bytes']):
            raise AssertionError()
        counts=Counter(members[a]['comparison'] for a in rows)
        if not (counts==Counter(summary['comparisons'])):
            raise AssertionError()
        print(group,len(rows),sorted(counts.items()))
    body=output.getvalue().encode()
    (root/'members.tsv').write_bytes(body)
    return sha(body)


def run(root):
    img=Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('node 115',SHA,'snapshot',BASE)
    ends=dict(load_fdes(img.data))
    windows=compare(root,img,ends)
    if not (all(r['unwind']['same_fixed'] for r in windows.values())):
        raise AssertionError()
    inv.BASE=BASE
    registry,_=inv.registry(img,ends)
    raw=(PRIOR/'records.json').read_bytes()
    if not (sha(raw)=='d6f46246f86a2788aaedbd8dc7e8cf9a6037277152500a6f0780578184b9e19e'):
        raise AssertionError()
    prior=json.loads(raw)
    if not (prior['target']==SHA):
        raise AssertionError()
    routes=graph(img,ends,windows,registry,prior)
    old=gzip.decompress((HB/'members.tsv.gzip').read_bytes())
    if not (sha(old)=='1fe2a45a556b3e0587cfa8f262700ab64d7e8ea7693f85bb0d20779798808745'):
        raise AssertionError()
    members={int(r['start'],16):r for r in csv.DictReader(old.decode().splitlines(),delimiter='\t')}
    if not (members.keys() & NAMES.keys()==registry.keys() & NAMES.keys()=={FIRST,SECOND,AUTH}):
        raise AssertionError()
    for a in (FIRST,SECOND,AUTH):
        if not (members[a]['window']==registry[a]['id'] and members[a]['component']=='node-runtime'):
            raise AssertionError()
        if not (members[a]['comparison']=='reloc'):
            raise AssertionError()
        windows[hex(a)]['prior']=registry[a]['id']
    for _,_,_,_,_,_,spawn,owner,producer,*_ in PAIRS:
        if not (members[spawn]['component']=='node-runtime'):
            raise AssertionError()
        if not (members[producer]['component']=='foundation'):
            raise AssertionError()
        if not (owner not in members and owner not in registry):
            raise AssertionError()
    review=prior['review']
    changes=review['additions']['node-runtime']
    comp=review['components']['node-runtime']
    split=comp['comparisons']
    for a in (LEFT,RIGHT):
        if not (changes[hex(a)]==[a,ends[a],'task drop','open']):
            raise AssertionError()
        changes[hex(a)][3]='reloc'
        split['open']-=1
    if not (all(hex(POLICY) not in v for v in review['additions'].values())):
        raise AssertionError()
    changes[hex(POLICY)]=[POLICY,ends[POLICY],'shared configuration field','reloc']
    for row in routes['groups']:
        a,e,*_=row['outer']['drop']
        if not (all(hex(a) not in v for v in review['additions'].values())):
            raise AssertionError()
        changes[hex(a)]=[a,e,'outer task drop','open']
        comp['intervals']+=1
        comp['bytes']+=e-a
        split['open']+=1
    comp['intervals']+=1
    comp['bytes']+=ends[POLICY]-POLICY
    split['reloc']+=3
    if not (sum(split.values())==comp['intervals']==766):
        raise AssertionError()
    if not (sum(c['intervals'] for c in review['components'].values())==10066):
        raise AssertionError()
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
    if not (__debug__):
        raise AssertionError()
    data=run(Path(sys.argv[1]))
    output=HERE/'records.json'
    if sys.argv[2:]==['--write']:
        output.write_text(data)
    else:
        if not (output.read_text()==data):
            raise AssertionError()
