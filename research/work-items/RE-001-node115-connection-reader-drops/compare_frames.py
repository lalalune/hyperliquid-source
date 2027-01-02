"""RE-001 #3929. Server connection cancellation. Static only, MIT."""
from collections import Counter,defaultdict
import csv
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
SERVER = ROOT/'RE-001-node115-consensus-task-drop'
sys.path.insert(0,str(SERVER))
from compare_server import (Image,SHA,TARGET,sha,ELFFile,read,fields,ref_name,dest,
    load_fdes,eh_frame_records,unwind,inv,CACHE_SHA,CLEAN,RESUME,raw,POLL,LOCAL,PEER,
    LINK,HANDLES,SEND,WORK,SLOTS as SERVER_SLOTS)

NET,EXT,INFO = 0x2aa96b0,0x2aac510,0x2ac9270
HEAD,BODY,STREAM,FREE = 0x2aaa0e0,0x2aa8ca0,0x2ab9750,0x64df4a0
SLOTS = {FREE:0x635de30,**{d:SERVER_SLOTS[d] for d in (LINK,PEER,LOCAL,CLEAN)}}
N = [STREAM,FREE,LINK,HANDLES,WORK,PEER]
E = [STREAM,HANDLES,SEND,PEER]
NP = [INFO,WORK,PEER,LOCAL]
EP = [HANDLES,SEND,PEER,LOCAL]
FIRST = [HEAD,FREE]
PAYLOAD = [LOCAL,BODY,FREE,FREE,FREE,STREAM]
END = [RESUME,CLEAN]
LINKS = {NET:FIRST+N*2+PAYLOAD+NP+[HANDLES,CLEAN]*2+NP*2+END,
         EXT:FIRST+E*2+PAYLOAD+EP*3+END, INFO:[FREE,LINK,HANDLES,HANDLES]+END}
KEYS = {NET:'network..',EXT:'external..',INFO:'Info$GT$'}
NAMES = {FREE:'_rjem_sdallocx',HEAD:'6frames4stop',BODY:'6frames4stop',STREAM:'frames..Stream',
         HANDLES:'frames..Handles',SEND:'3_usize$C$3_usize',WORK:'3_usize$C$4_usize',
         CLEAN:'panic_in_cleanup',RESUME:'_Unwind_Resume',LINK:'drop_slow',PEER:'drop_slow',LOCAL:'drop_slow'}


def collect(root,mode):
    obj = ELFFile(io.BytesIO((root/(mode+'.o')).read_bytes()))
    result = {}
    for a,key in KEYS.items():
        sym, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
                if s['st_info']['type']=='STT_FUNC' and 'frames..'+key in s.name]
        sec = result[a] = obj.get_section(sym['st_shndx'])
        if not (sec.name=='.text.'+sym.name and sym['st_value']==0 and sym['st_size']==sec.data_size):
            raise AssertionError()
    return obj,result


def compare(root,img,ends):
    obj,secs = collect(root,'normal')
    prior = (SERVER/'records.json').read_bytes()
    if not (sha(prior)=='88d2669f41dcdd824e1d4904f5cc77bbc7c039921000c89314efb3938c45b310'):
        raise AssertionError()
    server = json.loads(prior)['windows']
    task = server['0x2a998b0']
    names = {d:f[3] for d,f in zip(task['links'],task['fields']) if d in SLOTS}
    frames = {r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
              if r['start'] in LINKS}
    rows = {}
    for a,sec in secs.items():
        row = raw(obj,sec)
        t = read(img,a,ends[a]-a)
        b = sec.data()
        if not (len(b)==len(t)):
            raise AssertionError()
        mask = set()
        for (o,k,ad,q),d in zip(fields(obj,sec),LINKS[a],strict=True):
            n = ref_name(obj,q)
            if not (ad==-4 and b[o:o+4]==bytes(4)):
                raise AssertionError()
            if not (names.setdefault(d,n)==n):
                raise AssertionError()
            if d in secs:
                if not (secs[d].name=='.text.'+n==obj.get_section(q['st_shndx']).name):
                    raise AssertionError()
            else:
                if not (NAMES[d] in n):
                    raise AssertionError()
            if d in SLOTS:
                if not (k==9 and b[o-2:o] in (b'\xff\x15',b'\xff\x25')):
                    raise AssertionError()
                if not (img.relative[d]==SLOTS[d] and SLOTS[d] in ends):
                    raise AssertionError()
            else:
                if not (k==4 and b[o-1] in (232,233)):
                    raise AssertionError()
                if d==RESUME:
                    if not (img.within(d,'.plt')):
                        raise AssertionError()
                else:
                    if not (d in ends):
                        raise AssertionError()
                    part = obj.get_section(q['st_shndx'])
                    if not (part.name=='.text.'+n):
                        raise AssertionError()
                    if d==HANDLES:
                        if not (part.data().hex()==server[hex(d)]['source']):
                            raise AssertionError()
            mask.update(range(o,o+4))
        if not (len(mask)==4*len(LINKS[a])):
            raise AssertionError()

        def fixed(x):
            return len(x)==len(t) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def vector(x,p):
            return [dest(x,p,o) for o,*_ in row['fields']]

        def good(x):
            return fixed(x) and vector(x,a)==LINKS[a]

        if not (good(t) and not good(t[:-1]) and not good(t+b'\0')):
            raise AssertionError()
        for i,v in enumerate(t):
            if not (not good(t[:i]+bytes([v^1])+t[i+1:])):
                raise AssertionError()
        swaps = []
        for (o,*_),d in zip(row['fields'],LINKS[a],strict=True):
            alt = {HEAD:BODY,BODY:HEAD,WORK:SEND,SEND:WORK,PEER:LOCAL,LOCAL:PEER,LINK:PEER}.get(d)
            if alt:
                x = t[:o]+struct.pack('<i',alt-a-o-4)+t[o+4:]
                if not (fixed(x) and not good(x)):
                    raise AssertionError()
                swaps.append([o,d,alt])
        same = [p for p,e in ends.items() if e-p==len(b)]
        hits = [[p,*vector(x,p)] for p in same if fixed(x:=read(img,p,len(t)))]
        full = [p for p,*ds in hits if ds==LINKS[a]]
        if not (a in full):
            raise AssertionError()
        if a!=INFO:
            if not (full==[a]):
                raise AssertionError()
        u = unwind(img,obj,sec,frames[a])
        if not (u['same_fixed']):
            raise AssertionError()
        row.update(start=a,end=ends[a],target=t.hex(),links=LINKS[a],same_size=len(same),
                   fixed_hits=hits,full=full,unwind=u,swaps=swaps,raw=sum(v==w for v,w in zip(b,t)),
                   fixed=len(t)-len(mask))
        rows[hex(a)] = row
        print(hex(a),len(t),'raw',row['raw'],'fixed',row['fixed'],'fields',len(LINKS[a]),
              'same size',len(same),'fixed hits',len(hits),'bound',len(full),'swaps',len(swaps),
              'LSDA',len(u['lsda_hex'])//2,'FDE fixed',u['same_fixed'])
    if not (len(names)==len(set(names.values()))):
        raise AssertionError()
    controls = {}
    for mode in ('wrong','swap'):
        other,neg = collect(root,mode)
        records = {}
        for a in (NET,EXT):
            record = raw(other,neg[a])
            b,bad = secs[a].data(),neg[a].data()
            if not (len(b)==len(bad)):
                raise AssertionError()
            diffs = [i for i,v in enumerate(b) if v!=bad[i]]
            alt = {PEER:LOCAL,LOCAL:PEER} if mode=='swap' else {}
            if not ([f[3] for f in record['fields']]==[names[alt.get(d,d)] for d in LINKS[a]]):
                raise AssertionError()
            changed = sum(d in alt for d in LINKS[a])
            print(mode,hex(a),'changed bytes',diffs,'changed bindings',changed)
            if mode=='wrong':
                if not (len(diffs)==1 and b[diffs[0]]==5 and bad[diffs[0]]==4):
                    raise AssertionError()
            else:
                if not (not diffs and changed==9):
                    raise AssertionError()
            records[hex(a)] = record
        controls[mode] = records
    return rows,controls


def graph(img,ends):
    pairs = [
        (NET,0x29f7280,0x2b13a30,0x2af8be0,0x2af8bfc,0x3a4,WORK),
        (EXT,0x29f7780,0x2b13c40,0x2af9c10,0x2af9c24,0x394,SEND)]
    links = defaultdict(list)
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    with inv.CACHE.open() as fp:
        if not (json.loads(next(fp))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,e) in zip(fp,ends.items(),strict=True):
            p,q,_,refs = json.loads(line)
            if not ((p,q)==(a,e)):
                raise AssertionError()
            for off,kind,d in refs:
                if d not in (NET,EXT) and a not in (POLL,0x29f7280,0x29f7780,0x2af8be0,0x2af9c10):
                    continue
                if kind not in ('call','jump'):
                    continue
                pc = p+off
                b = read(img,pc,5)
                if not (b[0]=={'call':232,'jump':233}[kind] and dest(b,pc,1)==d):
                    raise AssertionError()
                links[a,d].append([p,q,pc,b.hex(),d])
    paths = img.locations()
    if not (paths[0x6448238]=='node/src/consensus/server.rs'):
        raise AssertionError()
    if not (struct.unpack('<II',read(img,0x6448248,8))==(605,18)):
        raise AssertionError()
    branches = {}
    for body,builder,spawn,poll,pc,off,channel in pairs:
        incoming = [edge for (a,d),edges in links.items() if d==body for edge in edges]
        if not (len(incoming)==8 and len(links[spawn,body])==4):
            raise AssertionError()
        if not (len(links[POLL,builder])==len(links[builder,spawn])==1):
            raise AssertionError()
        if not (read(img,pc,7)==read(img,body+7,7)==b'\x0f\xb6\x87'+struct.pack('<I',off)):
            raise AssertionError()
        loc = pc+23
        lea = read(img,loc,7)
        if not (lea[:3]==b'\x48\x8d\x3d' and dest(lea,loc,3)==0x6448238):
            raise AssertionError()
        expected = [HEAD,BODY,STREAM,HANDLES,channel,0x2b788e0]
        if not (all(links[poll,d] for d in expected)):
            raise AssertionError()
        if not (not links[poll,SEND if channel==WORK else WORK]):
            raise AssertionError()
        branches[hex(body)] = dict(incoming=incoming,root=links[POLL,builder]+links[builder,spawn],
            poll=poll,state=[pc,off],location=[loc,0x6448238,paths[0x6448238],605,18],
            shared=[edge for d in expected for edge in links[poll,d]])
        print(hex(body),'builder',hex(builder),'spawn',hex(spawn),'incoming',len(incoming),
              'poll',hex(poll),'state',hex(off),'sender',hex(channel))
    return branches


def review(root,previous,ends):
    digest = sha(previous.read_bytes())
    if not (digest=='2c37727631804539f7647aef4d0527d853c537b30570694dbbaf702b71e1dfde'):
        raise AssertionError()
    with previous.open() as fp:
        src = csv.DictReader(fp,delimiter='\t')
        columns = src.fieldnames
        rows = {int(r['start'],16):r for r in src}
    if not (len(rows)==10075 and rows[INFO]['window_or_packet']=='node115-fp-re008-nested-future-drop-2ac9270'):
        raise AssertionError()
    for a in (NET,EXT):
        row = rows[a]
        if not ((row['basis'],row['component'],row['review_status'])==('task drop','consensus','open')):
            raise AssertionError()
        row.update(review_status='reloc',window_or_packet='RE-001-node115-connection-reader-drops/records.json')
    stream = io.StringIO()
    writer = csv.DictWriter(stream,fieldnames=columns,delimiter='\t',lineterminator='\n')
    writer.writeheader()
    last = 0
    counts = Counter()
    n = 0
    for a,row in sorted(rows.items()):
        if not (a>=last and int(row['end'],16)==ends[a]):
            raise AssertionError()
        last = ends[a]
        writer.writerow(row)
        if row['component']=='consensus':
            counts[row['review_status']]+=1
            n+=ends[a]-a
    if not (counts==Counter(raw=170,reloc=497,extent=1,open=39) and n==480136):
        raise AssertionError()
    data = stream.getvalue().encode()
    (root/'members.tsv').write_bytes(data)
    print('review',len(rows),'consensus',sum(counts.values()),n,sorted(counts.items()),sha(data))
    return dict(previous=digest,tsv_sha256=sha(data),intervals=len(rows),consensus=counts,bytes=n)


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    root = Path(sys.argv[1])
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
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
        if not (data==path.read_text()):
            raise AssertionError()
