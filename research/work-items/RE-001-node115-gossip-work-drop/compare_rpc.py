"""RE-001 #3929. Gossip RPC work cancellation. Static only. MIT."""
from collections import Counter
import csv
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
sys.path.insert(0,str(ROOT/'RE-001-node115-consensus-task-drop'))
from compare_server import (Image,SHA,TARGET,sha,ELFFile,read,fields,ref_name,dest,
    load_fdes,eh_frame_records,unwind,inv,CACHE_SHA,CLEAN,RESUME,raw)


TASK,CLIENT,POLL,OUTER = 0x5a5ae00,0x5a4c110,0x5a60a50,0x5a41860
HEAD,BODY,WRITE,REPLY,STREAM = 0x5a47120,0x5a462f0,0x5a59590,0x5a4fa00,0x5a50650
FREE,A,B,WRITER,COUNTER = 0x64df4a0,0x64e7220,0x64e7278,0x64e7208,0x64e72d8
SLOTS = {FREE:0x635de30,A:0x5a8eef0,B:0x5a8e3c0,WRITER:0x5a8c110,COUNTER:0x5a8e750,CLEAN:0x1680cab}
LINKS = {TASK:[WRITE,FREE,FREE,REPLY,HEAD,CLIENT,STREAM,BODY,FREE,FREE,STREAM,CLIENT,
               FREE,FREE,FREE,REPLY,FREE,STREAM,STREAM,CLIENT,RESUME,CLEAN],
         CLIENT:[A,B,WRITER,COUNTER,B,WRITER,COUNTER,RESUME,CLEAN]}
NAMES = {d:'9drop_slow' for d in SLOTS}
NAMES.update({d:'3rpc7release' for d in (HEAD,BODY,WRITE,REPLY)})
NAMES.update({STREAM:'rpc..Stream$u20$as',FREE:'_rjem_sdallocx',
              RESUME:'_Unwind_Resume',CLEAN:'panic_in_cleanup'})
KEYS = {TASK:'work..',CLIENT:'Handles'}


def collect(root,mode):
    obj = ELFFile(io.BytesIO((root/(mode+'.o')).read_bytes()))
    secs = {}
    for a,key in KEYS.items():
        sym, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
                if s['st_info']['type']=='STT_FUNC' and 'drop_in_place$LT$rpc..'+key in s.name]
        sec = secs[a] = obj.get_section(sym['st_shndx'])
        assert sec.name=='.text.'+sym.name and sym['st_value']==0 and sym['st_size']==sec.data_size
    return obj,secs


def compare(root,img,ends):
    obj,secs = collect(root,'normal')
    names,rows = {},{}
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in LINKS}
    for a,sec in secs.items():
        row = raw(obj,sec)
        t = read(img,a,ends[a]-a)
        b = sec.data()
        assert len(b)==len(t)
        mask = set()
        for (o,k,ad,q),d in zip(fields(obj,sec),LINKS[a],strict=True):
            n = ref_name(obj,q)
            assert ad==-4 and b[o:o+4]==bytes(4)
            assert names.setdefault(d,n)==n
            if d in secs:
                assert secs[d].name=='.text.'+n==obj.get_section(q['st_shndx']).name
            else:
                assert NAMES[d] in n
            if d in SLOTS:
                assert k==9 and b[o-2:o] in (b'\xff\x15',b'\xff\x25')
                assert img.relative[d]==SLOTS[d] and SLOTS[d] in ends
            else:
                assert k==4 and b[o-1] in (232,233)
                if d==RESUME:
                    assert img.within(d,'.plt')
                else:
                    assert d in ends and obj.get_section(q['st_shndx']).name=='.text.'+n
            lengths = {HEAD:63,BODY:56,WRITE:93,REPLY:6}
            if d in lengths:
                # The probe's const-generic release checks its own word count.
                part = obj.get_section(q['st_shndx'])
                assert part.data()[12:16]==bytes.fromhex('488338')+bytes([lengths[d]])
            mask.update(range(o,o+4))
        assert len(mask)==4*len(LINKS[a])

        def fixed(x):
            return len(x)==len(t) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def vector(x,p):
            return [dest(x,p,o) for o,*_ in row['fields']]

        def good(x):
            return fixed(x) and vector(x,a)==LINKS[a]

        assert good(t) and not good(t[:-1]) and not good(t+b'\0')
        for i,v in enumerate(t):
            assert not good(t[:i]+bytes([v^1])+t[i+1:])
        swaps = []
        for (o,*_),d in zip(row['fields'],LINKS[a],strict=True):
            alt = {A:B,B:A,WRITER:COUNTER,COUNTER:WRITER,HEAD:BODY,BODY:HEAD,WRITE:REPLY,REPLY:WRITE}.get(d)
            if alt:
                x = t[:o]+struct.pack('<i',alt-a-o-4)+t[o+4:]
                assert fixed(x) and not good(x)
                swaps.append([o,d,alt])
        same = [p for p,e in ends.items() if e-p==len(b)]
        hits = [[p,*vector(x,p)] for p in same if fixed(x:=read(img,p,len(t)))]
        full = [p for p,*ds in hits if ds==LINKS[a]]
        assert full==[a]
        assert [p for p,*_ in hits]==([a] if a==TASK else [0x2a96c30,0x2c84be0,a])
        u = unwind(img,obj,sec,frames[a])
        assert u['same_fixed']
        row.update(start=a,end=ends[a],target=t.hex(),links=LINKS[a],same_size=len(same),
                   fixed_hits=hits,full=full,unwind=u,swaps=swaps,raw=sum(v==w for v,w in zip(b,t)),
                   fixed=len(t)-len(mask))
        rows[hex(a)] = row
        print(hex(a),len(t),'raw',row['raw'],'fixed',row['fixed'],'fields',len(LINKS[a]),
              'same size',len(same),'fixed hits',len(hits),'bound',len(full),'swaps',len(swaps),
              'LSDA',len(u['lsda_hex'])//2,'FDE fixed',u['same_fixed'])
    assert len(names)==len(set(names.values()))

    # Cross-check the shared writer symbol in the independent server object.
    server = json.loads((ROOT/'RE-001-node115-consensus-task-drop/records.json').read_bytes())
    assert server['target']==SHA
    r = server['windows']['0x2a998b0']
    assert {f[3] for d,f in zip(r['links'],r['fields'],strict=True) if d==WRITER}=={names[WRITER]}
    controls = {}
    clear = bytes.fromhex('c683a901000000')
    for mode in ('wrong','write_state','swap','borrow_only'):
        other,neg = collect(root,mode)
        a = CLIENT if mode=='swap' else TASK
        b,bad = secs[a].data(),neg[a].data()
        record = raw(other,neg[a])
        alt = {A:B,B:A} if mode=='swap' else {}
        changed = sum(d in alt for d in LINKS[a])
        assert [f[3] for f in record['fields']]==[names[alt.get(d,d)] for d in LINKS[a]]
        diffs = [i for i,(x,y) in enumerate(zip(b,bad)) if x!=y]
        if mode=='swap':
            assert b==bad and changed==3 and secs[TASK].data()==neg[TASK].data()
        elif mode=='borrow_only':
            assert len(bad)==517 and b.count(clear)==2 and clear not in bad
        else:
            assert diffs==([159] if mode=='wrong' else [51]) and len(bad)==len(b)
            assert bad[diffs[0]]==4
        controls[mode] = record
        print(mode,hex(a),len(bad),'first change',diffs[:1],'changed bindings',changed)
    return rows,controls


def graph(img,ends):
    assert sha(inv.CACHE.read_bytes())==CACHE_SHA
    incoming,shared,locations = [],[],[]
    paths = img.locations()
    expected = {HEAD:1,BODY:1,WRITE:3,REPLY:2,CLIENT:2,STREAM:2,OUTER:2}
    with inv.CACHE.open() as fp:
        assert json.loads(next(fp))==[SHA,'5.0.7']
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            p,q,_,refs = json.loads(line)
            assert (p,q)==(a,e)
            for o,k,d in refs:
                pc = a+o
                if a==POLL and d in paths and paths[d].startswith(('node/','net_utils/')):
                    b = read(img,pc,7)
                    assert dest(b,pc,3)==d
                    locations.append([pc,b.hex(),d,paths[d],*struct.unpack('<II',read(img,d+16,8))])
                if d==TASK or (a==POLL and d in expected):
                    b = read(img,pc,5)
                    assert b[0]=={'call':232,'jump':233}[k] and dest(b,pc,1)==d
                    (incoming if d==TASK else shared).append([a,e,pc,b.hex(),d])
    assert Counter(x[-1] for x in shared)==Counter(expected)
    assert Counter(x[0] for x in incoming)==Counter({0x5a40910:1,OUTER:1,0x5a445b0:2,0x5a44a10:1,POLL:2})
    assert TASK not in img.relative.values()
    assert Counter(tuple(r[-3:]) for r in locations)==Counter({
        ('node/src/gossip_rpc.rs',107,38):2,('node/src/gossip_rpc.rs',130,80):2,
        ('net_utils/src/tcp/read.rs',19,110):2,('net_utils/src/tcp/write.rs',11,17):2})
    # Relate poll's outer report and inner work bases. Check each argument
    # formation independently and require a matching direct destination.
    assert read(img,OUTER+7,4)==bytes.fromhex('4883c770')
    base = 0xc00+0x70
    offsets = {0x5a61763:(OUTER,-0x70),0x5a6115a:(WRITE,0x230),0x5a61301:(HEAD,0x230),
               0x5a6140f:(BODY,0x268),0x5a6171b:(REPLY,0x538),0x5a61742:(STREAM,0xd8),
               0x5a6174e:(CLIENT,0xb8)}
    for pc,(d,offset) in offsets.items():
        assert (pc,d) in {(r[2],r[4]) for r in shared}
        assert read(img,pc-7,7)==bytes.fromhex('488dbb')+struct.pack('<i',base+offset)
    states = {0x5a60e71:0x1a8,0x5a60f90:0x429,0x5a6102f:0x530,0x5a612e5:0x228}
    for pc,offset in states.items():
        assert read(img,pc,7)==bytes.fromhex('0fb683')+struct.pack('<i',base+offset)
    for pc,v in [(0x5a61915,1),(0x5a6170d,0),(0x5a60e94,0)]:
        assert read(img,pc,7)==bytes.fromhex('c683190e0000')+bytes([v])
    for pc in (0x5a60bd2,0x5a60c25,0x5a60c95,0x5a60d6c):
        assert read(img,pc,5)==bytes.fromhex('ba68050000')
    print('incoming',len(incoming),'poll',hex(POLL),'helper edges',len(shared),'locations',len(locations))
    return dict(incoming=incoming,shared=shared,locations=locations,slots=SLOTS,
                base=base,arguments=offsets,states=states)


def review(root,previous,ends):
    digest = sha(previous.read_bytes())
    assert digest=='8d04d1aaeda230c8cc4afbe75d851a5a450107ce062f5a8ba21ff8f4f88773c6'
    with previous.open() as fp:
        src = csv.DictReader(fp,delimiter='\t')
        columns = src.fieldnames
        rows = {int(r['start'],16):r for r in src}
    assert len(rows)==10075 and rows[REPLY]["review_status"]=="reloc"
    assert rows[CLIENT]['component']=='node-runtime' and rows[CLIENT]['review_status']=='reloc'
    row = rows[TASK]
    assert (row['basis'],row['component'],row['review_status'])==('work drop','node-runtime','open')
    row.update(review_status='reloc',window_or_packet='RE-001-node115-gossip-work-drop/records.json')
    stream = io.StringIO()
    writer = csv.DictWriter(stream,fieldnames=columns,delimiter='\t',lineterminator='\n')
    writer.writeheader()
    last = 0
    counts = Counter()
    n = 0
    for a,row in sorted(rows.items()):
        assert a>=last and int(row['end'],16)==ends[a]
        last = ends[a]
        writer.writerow(row)
        if row['component']=='node-runtime':
            counts[row['review_status']]+=1
            n+=ends[a]-a
    assert counts==Counter(raw=167,reloc=564,extent=3,placed=1,open=36) and n==569595
    data = stream.getvalue().encode()
    (root/'members.tsv').write_bytes(data)
    print('review',len(rows),'node-runtime',sum(counts.values()),n,sorted(counts.items()),sha(data))
    return dict(previous=digest,tsv_sha256=sha(data),intervals=len(rows),node_runtime=counts,bytes=n)


if __name__=='__main__':
    assert __debug__
    root = Path(sys.argv[1])
    img = Image(TARGET.read_bytes())
    assert sha(img.data)==SHA
    print('node 115',SHA)
    ends = dict(load_fdes(img.data))
    windows,controls = compare(root,img,ends)
    routes = graph(img,ends)
    inventory = review(root,Path(sys.argv[2]),ends)
    data = json.dumps(dict(target=SHA,windows=windows,controls=controls,routes=routes,
                           review=inventory),indent=2,sort_keys=True)+'\n'
    path = HERE/'records.json'
    if sys.argv[3:]==['--write']:
        path.write_text(data)
    else:
        assert data==path.read_text()
