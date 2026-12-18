"""RE-001 #3929. Outbound worker cancellation. Static only. MIT."""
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

TASK,CLIENT,RX = 0x5a59630,0x5a505e0,0x5a3f4e0
TABLE,DRAIN,CONNECT,WRITE,STREAM = 0x9393d0,0x5aab270,0x5a5b2e0,0x5a47f20,0x5a50650
FREE,ITEM,CHANNEL = 0x64df4a0,0x64e4cb8,0x64e5b80
SLOTS = {FREE:0x635de30,ITEM:0x5a8e7c0,CHANNEL:0x5a8bd00,CLEAN:0x1680cab}
LINKS = {TASK:[TABLE,FREE,DRAIN,CONNECT,WRITE,FREE,ITEM,STREAM,FREE,DRAIN,CHANNEL,
               FREE,CHANNEL,CLEAN,ITEM,CLIENT,FREE,RX,CLEAN,CHANNEL,RESUME,CLEAN],
         CLIENT:[STREAM,FREE,FREE,RESUME],RX:[DRAIN,CHANNEL,CHANNEL,RESUME,CLEAN]}
NAMES = {DRAIN:'sub..Receiver$u20$as',STREAM:'sub..Stream$u20$as',WRITE:'3sub6cancel',
         CONNECT:'3sub6cancel',FREE:'_rjem_sdallocx',ITEM:'release_payload',
         CHANNEL:'drop_slow',RESUME:'_Unwind_Resume',CLEAN:'panic_in_cleanup'}
KEYS = {TASK:'run..',CLIENT:'Client',RX:'Receiver'}


def collect(root,mode):
    obj = ELFFile(io.BytesIO((root/(mode+'.o')).read_bytes()))
    secs = {}
    for a,key in KEYS.items():
        if mode!='normal' and a!=TASK:
            continue
        sym, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
                if s['st_info']['type']=='STT_FUNC' and 'drop_in_place$LT$sub..'+key in s.name]
        sec = secs[a] = obj.get_section(sym['st_shndx'])
        assert sec.name=='.text.'+sym.name and sym['st_value']==0 and sym['st_size']==sec.data_size
    return obj,secs


def table(img,obj,sec,q):
    tab = obj.get_section(q['st_shndx'])
    assert tab.name=='.rodata.'+sec.name[6:] and tab.data()==bytes(24)
    offsets = []
    for j,(o,k,ad,sym) in enumerate(fields(obj,tab)):
        assert o==4*j and k==2 and obj.get_section(sym['st_shndx']).name==sec.name
        offsets.append(sym['st_value']+ad-o)
    assert offsets==[40,253,253,174,77,91]
    b = read(img,TABLE,24)

    def valid(x):
        return len(x)==24 and [TABLE+r-TASK for r in struct.unpack('<6i',x)]==offsets

    assert valid(b) and not valid(b[:16]+b[20:]+b[16:20])
    for j,v in enumerate(b):
        assert not valid(b[:j]+bytes([v^1])+b[j+1:])
    print('state table',hex(TABLE),[hex(TASK+x) for x in offsets])
    return dict(start=TABLE,target=b.hex(),source=tab.data().hex(),offsets=offsets,fields=raw(obj,tab)['fields'])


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
            if d==TABLE:
                assert k==2 and b[o-3:o]==bytes.fromhex('488d0d')
                row['table'] = table(img,obj,sec,q)
                mask.update(range(o,o+4))
                continue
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
            alt = {TABLE:0x939a0c,ITEM:CHANNEL,CHANNEL:ITEM,CONNECT:WRITE,WRITE:CONNECT}.get(d)
            if alt:
                x = t[:o]+struct.pack('<i',alt-a-o-4)+t[o+4:]
                assert fixed(x) and not good(x)
                swaps.append([o,d,alt])
        same = [p for p,e in ends.items() if e-p==len(b)]
        hits = [[p,*vector(x,p)] for p in same if fixed(x:=read(img,p,len(t)))]
        full = [p for p,*ds in hits if ds==LINKS[a]]
        assert a in full
        if a==TASK:
            assert full==[a]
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
    controls = {}
    for mode,size in [('wrong',451),('may_unwind',456),('typed',369)]:
        other,neg = collect(root,mode)
        b,bad = secs[TASK].data(),neg[TASK].data()
        assert len(bad)==size and b!=bad
        diffs = [i for i,(x,y) in enumerate(zip(b,bad)) if x!=y]
        if mode=='wrong':
            assert len(diffs)==1 and b[diffs[0]]==3 and bad[diffs[0]]==4
        record = raw(other,neg[TASK])
        record['lsda'] = other.get_section_by_name('.gcc_except_table.'+record['symbol']).data().hex()
        if mode=='may_unwind':
            assert record['lsda']!=rows[hex(TASK)]['unwind']['lsda_hex']
        controls[mode] = record
        print(mode,size,'first difference',diffs[0])
    return rows,controls


def graph(img,ends):
    poll = 0x5a7f6f0
    assert read(img,poll+22,7)==read(img,TASK+4,7)==bytes.fromhex('0fb687e9010000')
    assert sha(inv.CACHE.read_bytes())==CACHE_SHA
    incoming,shared,locations = [],[],[]
    paths = img.locations()
    expected = {CONNECT:2,WRITE:1,DRAIN:1,STREAM:1,CLIENT:1,RX:1,ITEM:3,CHANNEL:2}
    with inv.CACHE.open() as fp:
        assert json.loads(next(fp))==[SHA,'5.0.7']
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            p,q,_,refs = json.loads(line)
            assert (p,q)==(a,e)
            for o,k,d in refs:
                pc = a+o
                if a==poll and d in paths and paths[d]=='node/src/consensus/network.rs':
                    locations.append([pc,d,paths[d],*struct.unpack('<II',read(img,d+16,8))])
                if d==TASK or (a==poll and d in expected):
                    n = 6 if d in SLOTS else 5
                    b = read(img,pc,n)
                    if n==6:
                        assert k=='branch_slot' and b[:2]==b'\xff\x15'
                    else:
                        assert b[0]=={'call':232,'jump':233}[k]
                    assert dest(b,pc,n-4)==d
                    (incoming if d==TASK else shared).append([a,e,pc,b.hex(),d])
    assert locations and Counter(x[-1] for x in shared)==Counter(expected)
    assert Counter(x[0] for x in incoming)==Counter({0x5a41470:1,0x5a46180:1,0x5a46530:1,0x5a8fd20:4,0x5a99380:1})
    a = SLOTS[ITEM]
    assert ends[a]-a==57
    payload = read(img,a,57)
    assert payload[19:21]==b'\xff\x15' and payload[49:51]==b'\xff\x25'
    assert dest(payload,a,21)==dest(payload,a,51)==FREE
    assert payload[38:43]==bytes.fromhex('be28000000')
    print('incoming',len(incoming),'poll',hex(poll),'shared',len(shared),'locations',len(locations))
    return dict(incoming=incoming,shared=shared,locations=locations,slots=SLOTS,payload=payload.hex())


def review(root,previous,ends):
    digest = sha(previous.read_bytes())
    assert digest=='cf816d9724dffe2af63488dc5dbd682d4108ab2d1eb52afe50c800a35e29adcc'
    with previous.open() as fp:
        src = csv.DictReader(fp,delimiter='\t')
        columns = src.fieldnames
        rows = {int(r['start'],16):r for r in src}
    assert len(rows)==10075 and RX not in rows
    assert rows[CLIENT]['component']=='node-runtime' and rows[CLIENT]['review_status']=='reloc'
    row = rows[TASK]
    assert (row['basis'],row['component'],row['review_status'])==('task drop','consensus','open')
    row.update(review_status='reloc',window_or_packet='RE-001-node115-outbound-worker-drop/records.json')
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
        if row['component']=='consensus':
            counts[row['review_status']]+=1
            n+=ends[a]-a
    assert counts==Counter(raw=170,reloc=498,extent=1,open=38) and n==480136
    data = stream.getvalue().encode()
    (root/'members.tsv').write_bytes(data)
    print('review',len(rows),'consensus',sum(counts.values()),n,sorted(counts.items()),sha(data))
    return dict(previous=digest,tsv_sha256=sha(data),intervals=len(rows),consensus=counts,bytes=n)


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
